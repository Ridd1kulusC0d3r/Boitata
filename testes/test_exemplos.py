"""Os casos de exemplos/ precisam continuar dando o que o guia mostra, inclusive os erros conhecidos."""
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from abrir import servidor  # noqa: E402
from boitata import Boitata, mapear  # noqa: E402

ESPERADO = {
    "1-phishing.txt": (6, 0, {"T1566", "T1059", "T1053", "T1003", "T1560", "T1041"}),
    # T1078 e T1135 são erros do modelo (o certo seria T1136 e T1486): ficam aqui de propósito, o guia ensina a achá-los
    "2-ransomware.txt": (8, 1, {"T1190", "T1685", "T1021", "T1003", "T1490", "T1078", "T1135"}),
    "3-fora-do-assunto.txt": (3, 3, set()),
}


class Exemplos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = Boitata()

    def test_casos_do_guia(self):
        for nome, (frases, fora, tecnicas) in ESPERADO.items():
            with self.subTest(nome):
                m = mapear(self.b, (RAIZ / "exemplos" / nome).read_text(encoding="utf-8"), limiar=0.35)
                self.assertEqual((m["frases"], m["fora_do_dominio"]), (frases, fora))
                self.assertEqual({t["tecnica"] for t in m["tecnicas"]}, tecnicas)

    def test_frase_descartada_tem_palpite_certo(self):
        r = self.b.classificar(["Files were exfiltrated to MEGA cloud storage using Rclone."])[0]
        self.assertTrue(r["fora"])
        self.assertEqual(r["top"][0]["tecnica"], "T1567")


class Abrir(unittest.TestCase):
    def test_servidor_entrega_a_pagina(self):
        s = servidor(0)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close); self.addCleanup(s.shutdown)
        for caminho, tipo in {"": "text/html", "js/modelo.js": "text/javascript", "modelo/modelo.json": "application/json",
                              "modelo/modelo.bin": "application/octet-stream", "modelo/conhecimento.json.gz": "application/octet-stream",
                              "exemplos/1-phishing.txt": "text/plain", "docs/guia.html": "text/html"}.items():
            with self.subTest(caminho), urllib.request.urlopen(f"http://127.0.0.1:{s.server_port}/{caminho}", timeout=10) as r:
                self.assertEqual(r.status, 200)
                self.assertTrue(r.headers["Content-Type"].startswith(tipo), r.headers["Content-Type"])

    def test_porta_ocupada_usa_a_proxima(self):
        a = servidor(8000); self.addCleanup(a.server_close)
        b = servidor(a.server_port); self.addCleanup(b.server_close)
        self.assertGreater(b.server_port, a.server_port)


if __name__ == "__main__":
    unittest.main()
