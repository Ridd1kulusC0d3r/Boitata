"""python -m unittest discover -s testes  ·  confere a inferência em NumPy contra o JAX e as saídas da CLI."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI.parent))
import boitata  # noqa: E402
import numpy as np  # noqa: E402

REF = json.loads((AQUI / "referencia.json").read_text())
RELATORIO = """The attackers sent spearphishing emails with a malicious Word attachment.
Once opened, a macro launched PowerShell to download a second-stage payload from a remote server.
The implant created a scheduled task to maintain persistence and used Mimikatz to dump credentials from LSASS memory."""


class TestBoitata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = boitata.Boitata()

    def test_tokenizador(self):
        self.assertEqual(self.b.tok.codificar(REF["frase"]), REF["ids"])
        for f in ["ACTOR used cmd.exe /c whoami", "C:\\Windows\\System32\\rundll32.exe\nT1059.001"]:
            self.assertEqual(self.b.tok.decodificar(self.b.tok.codificar(f)), f)

    def test_notas_iguais_ao_jax(self):
        self.assertLess(np.abs(self.b.notas_texto(list(REF["ids"])) - np.array(REF["notas"])).max(), 5e-4)
        notas, surpresa = self.b.analisar([REF["frase"]])
        self.assertLess(np.abs(notas[0] - np.array(REF["cls"])).max(), 5e-4)
        self.assertAlmostEqual(float(surpresa[0]), REF["surpresa"], places=3)

    def test_lote_nao_muda_resultado(self):
        frases = [REF["frase"], "ACTOR has used RAR to compress collected files before exfiltration.", "short text here ok"]
        junto = self.b.notas_tecnica(frases)
        sozinho = np.stack([self.b.notas_tecnica([f])[0] for f in frases])
        self.assertLess(np.abs(junto - sozinho).max(), 1e-4)

    def test_classificar_probabilidades(self):
        r = self.b.classificar(["APT28 used Mimikatz to dump credentials from LSASS memory."], k=5)[0]
        self.assertFalse(r["fora"])
        top = r["top"]
        self.assertEqual(len(top), 5)
        self.assertTrue(all(t["tecnica"] in self.b.classes for t in top))
        self.assertEqual([t["prob"] for t in top], sorted((t["prob"] for t in top), reverse=True))

    def test_relatorio_e_navigator(self):
        res = boitata.mapear(self.b, RELATORIO, 0.0, k=1, dominio=False)
        self.assertEqual(res["frases"], 3)
        lista = res["tecnicas"]
        self.assertEqual(sum(a["frases"] for a in lista), 3)
        camada = boitata.navigator(lista, "teste")
        self.assertEqual(camada["domain"], "enterprise-attack")
        self.assertTrue(all(t["techniqueID"].startswith("T") for t in camada["techniques"]))
        with tempfile.TemporaryDirectory() as d:
            arq, saida = Path(d) / "r.txt", Path(d) / "layer.json"
            arq.write_text(RELATORIO, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                boitata.main(["relatorio", str(arq), "--json", "--limiar", "0", "--navigator", str(saida)])
            self.assertEqual(json.loads(out.getvalue())["frases"], 3)
            self.assertIn("techniques", json.loads(saida.read_text()))

    def test_fora_do_dominio(self):
        pt = "A reunião de condomínio foi adiada para a próxima semana por causa da chuva forte."
        r = self.b.classificar([pt, "APT29 has used PowerShell to execute malicious scripts on the victim host."], k=1)
        self.assertTrue(r[0]["fora"])
        self.assertFalse(r[1]["fora"])
        self.assertEqual(boitata.mapear(self.b, pt, 0.0)["fora_do_dominio"], 1)

    def test_frases_e_html(self):
        self.assertEqual(boitata.frases("Short. " + "A" * 30 + ". Then the actor ran whoami on the host."), ["A" * 30 + ".", "Then the actor ran whoami on the host."])
        self.assertNotIn("alert", boitata.sem_html("<p>ok text</p><script>alert(1)</script>"))

    def test_gerar_reprodutivel(self):
        self.assertEqual(self.b.gerar("ACTOR has used", 10, semente=3), self.b.gerar("ACTOR has used", 10, semente=3))


if __name__ == "__main__":
    unittest.main()
