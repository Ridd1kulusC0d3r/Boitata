"""Pacote de conhecimento, leitura de texto, IOCs, relatório completo e saídas do DeTT&CT."""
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
import conhecimento  # noqa: E402
import relatorio  # noqa: E402

CASO = """Operation Ember: technical analysis

The intrusion began with spearphishing emails carrying a malicious Excel attachment. When opened, the macro launched
powershell.exe with an encoded command that downloaded a second-stage loader from hxxps://cdn-update[.]top/a.bin.
- The loader created a scheduled task named "OneDriveSync" to persist across reboots.
- It injected shellcode into explorer.exe.
The actors then dumped LSASS memory using comsvcs.dll MiniDump (e.g. on FS01) and exfiltrated data to 185.220.101[.]4.
They also exploited CVE-2023-23397 in Outlook."""


def rodar(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        codigo = boitata.main(list(args))
    return codigo, out.getvalue()


class TestPacote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k = conhecimento.Conhecimento()
        cls.info = json.loads((AQUI.parent / "modelo" / "modelo.json").read_text())

    def test_toda_classe_do_modelo_tem_ficha(self):
        for t in self.info["classes"]:
            ficha = self.k.tecnica(t)
            self.assertTrue(ficha, t)
            self.assertEqual(ficha["nome"], self.info["tecnicas"][t]["nome"])

    def test_regras_tem_query_e_fonte(self):
        dados = self.k.dados
        self.assertGreater(len(dados["regras"]), 500)
        for r in dados["regras"]:
            self.assertTrue(r["q"], r["titulo"])
            self.assertTrue(r["url"].startswith("https://github.com/SigmaHQ/sigma/blob/master/"))
            self.assertTrue(set(r["q"]) <= set(conhecimento.SIEMS))
        for siem in conhecimento.SIEMS:
            self.assertTrue(self.k.regras("T1059", siem), siem)

    def test_subtecnica_cai_no_pai_e_kev(self):
        self.assertEqual(self.k.tecnica("t1003.001")["nome"], "OS Credential Dumping")
        self.assertTrue(self.k.tecnica("T1003")["d3fend"])
        self.assertTrue(self.k.tecnica("T1003")["react"])
        self.assertIn("T1203", self.k.cve("cve-2023-23397"))
        self.assertEqual(self.k.cve("CVE-1999-0000"), [])

    def test_wazuh_usa_campos_do_decoder(self):
        r = self.k.regras("T1059", "wazuh", 1)[0]
        self.assertIn("data.win.", r["q"]["wazuh"])


class TestLeitura(unittest.TestCase):
    def test_junta_linha_partida_e_separa_lista(self):
        fs = relatorio.frases(CASO)
        self.assertTrue(any(f.startswith("When opened, the macro launched powershell.exe with an encoded") for f in fs))
        self.assertIn('The loader created a scheduled task named "OneDriveSync" to persist across reboots.', fs)
        self.assertTrue(any("(e.g. on FS01)" in f for f in fs), "abreviação não pode quebrar a frase")
        self.assertFalse(any("analysis The intrusion" in f for f in fs), "título não se junta ao parágrafo seguinte")

    def test_frase_longa_e_cortada(self):
        longa = "The actor " + ", and ".join(f"ran tool number {i} against the domain controller" for i in range(12)) + "."
        self.assertTrue(all(len(f) <= 360 for f in relatorio.frases(longa)))

    def test_iocs_desofuscados(self):
        i = relatorio.iocs(CASO + " Contact bad[at]evil[.]ru. Hash d41d8cd98f00b204e9800998ecf8427e. Private 10.0.0.1 and T1059.001.")
        self.assertEqual(i["urls"], ["https://cdn-update.top/a.bin"])
        self.assertEqual(i["ips"], ["185.220.101.4"])
        self.assertIn("bad@evil.ru", i["emails"])
        self.assertEqual(i["md5"], ["d41d8cd98f00b204e9800998ecf8427e"])
        self.assertEqual(i["cves"], ["CVE-2023-23397"])
        self.assertIn("T1059.001", i["tecnicas_citadas"])
        self.assertNotIn("comsvcs.dll", i.get("dominios", []))
        self.assertNotIn("explorer.exe", i.get("dominios", []))


class TestRelatorio(unittest.TestCase):
    def test_markdown_html_dettect(self):
        with tempfile.TemporaryDirectory() as d:
            fonte = Path(d, "caso.txt"); fonte.write_text(CASO, encoding="utf-8")
            md, html, nav, pre = (str(Path(d, n)) for n in ("r.md", "r.html", "nav.json", "caso"))
            self.assertEqual(rodar("relatorio", str(fonte), "--formato", "md", "--saida", md, "--navigator", nav, "--dettect", pre)[0], 0)
            texto = Path(md).read_text(encoding="utf-8")
            for trecho in ("## Cadeia de ataque", "### T1566 · Phishing", "#### Hunting", "```spl", "D3FEND", "RE&CT",
                           "CVE-2023-23397` está no CISA KEV", "caso-tecnicas.yaml"):
                self.assertIn(trecho, texto)
            camada = json.loads(Path(nav).read_text(encoding="utf-8"))
            self.assertIn("T1566", {t["techniqueID"] for t in camada["techniques"]})
            tec = Path(pre + "-tecnicas.yaml").read_text(encoding="utf-8")
            self.assertTrue(tec.startswith("version: 1.2\nfile_type: technique-administration\n"))
            self.assertIn("- technique_id: T1566\n  technique_name: 'Phishing'", tec)
            fon = Path(pre + "-fontes.yaml").read_text(encoding="utf-8")
            self.assertTrue(fon.startswith("version: 1.1\nfile_type: data-source-administration\n"))
            self.assertIn("  - data_source_name: 'Process Creation'", fon)
            self.assertEqual(rodar("relatorio", str(fonte), "--formato", "html", "--saida", html, "--siem", "kql")[0], 0)
            pagina = Path(html).read_text(encoding="utf-8")
            self.assertTrue(pagina.startswith("<!DOCTYPE html>"))
            self.assertIn("<pre><code>", pagina)
            self.assertNotIn("<script", pagina.lower())

    def test_html_escapa_texto_do_relatorio(self):
        pagina = relatorio.html("# t\n\n> <script>alert(1)</script> [x](javascript:alert(1))", "t")
        self.assertNotIn("<script>", pagina)
        self.assertNotIn('href="javascript', pagina)

    def test_caca_json(self):
        codigo, out = rodar("caca", "T1003.001", "--siem", "splunk", "-n", "1", "--json")
        self.assertEqual(codigo, 0)
        d = json.loads(out)[0]
        self.assertEqual(d["tecnica"], "T1003")
        self.assertEqual(len(d["regras"]["splunk"]), 1)

    def test_iocs_cli(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
            fh.write(CASO)
        codigo, out = rodar("iocs", fh.name, "--json")
        Path(fh.name).unlink()
        self.assertEqual(json.loads(out)["ips"], ["185.220.101.4"])


if __name__ == "__main__":
    unittest.main()
