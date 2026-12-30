"""python -m unittest discover -s wazuh/testes -v  ·  só precisa de NumPy.

Confere: inferência NumPy = JAX; serialização; conversor; conector contra um OpenSearch falso (paginação, Basic auth,
erros, somente leitura, credenciais fora de logs); agrupamento de incidentes; leitura offline; a CLI de ponta a ponta.
"""
import contextlib
import gzip
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

AQUI = Path(__file__).resolve().parent
sys.path[:0] = [str(AQUI), str(AQUI.parent), str(AQUI.parent / "treino")]
import numpy as np  # noqa: E402

import boitata_wazuh as bw  # noqa: E402
from converter import de_nxlog, de_xml  # noqa: E402
from falso_opensearch import Falso  # noqa: E402
from serializar import serializar  # noqa: E402

REF = json.loads((AQUI / "referencia.json").read_text())
EXEMPLO = AQUI.parent / "exemplos" / "otrf_validacao.ndjson.gz"
EXEMPLO_META = AQUI.parent / "exemplos" / "otrf_validacao.json"
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def alerta(ts, host, eid, eventdata, canal=SYSMON, regra=None):
    a = {"timestamp": ts, "agent": {"id": "001", "name": host}, "id": f"{ts}-{eid}",
         "rule": regra or {"id": "61603", "level": 3, "description": "Sysmon - evento"},
         "data": {"win": {"system": {"eventID": str(eid), "channel": canal, "computer": f"{host}.corp.local"}, "eventdata": eventdata}}}
    return a


def evento(ts, host, tecnica=None, prob=0.9, regra=(), nivel=3, anomalo=False):
    """Evento já classificado (sem passar pelo modelo), para testar só o agrupamento."""
    return {"timestamp": ts, "host": host, "id": ts, "texto": f"evento {ts}", "classe": tecnica or "normal", "prob": prob,
            "tecnica": tecnica, "surpresa": 3.0, "anomalo": anomalo, "top": [],
            "regra": {"id": "1", "nivel": nivel, "descricao": "r", "tecnicas": list(regra)}}


class TestModelo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = bw.Modelo()

    def test_tokenizador_igual_ao_treino(self):
        for t, ids in zip(REF["textos"], REF["ids"]):
            self.assertEqual(self.m.tok.codificar(t)[: self.m.cfg["contexto"]], ids)

    def test_notas_e_surpresa_iguais_ao_jax(self):
        notas, sur = self.m.analisar(REF["textos"])
        self.assertLess(np.abs(notas - np.array(REF["notas"])).max(), 5e-4)
        self.assertLess(np.abs(sur - np.array(REF["surpresa"])).max(), 1e-3)

    def test_lote_e_cache_nao_mudam_resultado(self):
        junto, _ = bw.Modelo().analisar(REF["textos"] + REF["textos"][:1])
        sozinho = np.stack([bw.Modelo().analisar([t])[0][0] for t in REF["textos"]])
        self.assertLess(np.abs(junto[:3] - sozinho).max(), 1e-4)
        self.assertLess(np.abs(junto[3] - junto[0]).max(), 1e-6)

    def test_classes_e_metadados(self):
        self.assertEqual(self.m.classes[0], "normal")
        self.assertTrue(all(c.startswith("T") for c in self.m.classes[1:]))
        self.assertIn("fontes", self.m.info)
        self.assertIn("sha256", self.m.info["fontes"]["otrf"])
        self.assertLess(self.m.info["bytes"], 3.5e6)

    def test_classificar_alerta(self):
        a = alerta("2026-12-29T10:00:00.000+0000", "WS01", 1, {
            "image": "C:\\Windows\\System32\\rundll32.exe", "parentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "commandLine": "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\temp\\lsass.dmp full"})
        r = bw.classificar(self.m, [a])[0]
        self.assertEqual(r["host"], "WS01")
        self.assertAlmostEqual(sum(x["prob"] for x in r["top"]) <= 1.0001, True)
        self.assertIn(r["classe"], self.m.classes)
        self.assertEqual(r["regra"]["nivel"], 3)


class TestSerializar(unittest.TestCase):
    def test_apaga_o_que_e_do_ambiente(self):
        a = alerta("2026-12-29T10:00:00.000+0000", "WS01", 1, {
            "image": "C:\\Users\\maria.silva\\AppData\\Local\\Temp\\x.exe", "user": "CORP\\maria.silva",
            "commandLine": "x.exe --guid {5770385F-C22A-43E0-BF4C-06F5698FFBD9} --ip 203.0.113.7 --sid S-1-5-21-1-2-3-500",
            "processGuid": "{b34bc01c-369c-5f69-7901-000000000900}", "processId": "4242"})
        t = serializar(a)
        self.assertTrue(t.startswith("sysmon 1 | img c:\\users\\u\\appdata"))
        for proibido in ("maria", "5770385f", "203.0.113.7", "4242", "s-1-5-21-1"):
            self.assertNotIn(proibido, t)
        self.assertIn("<ip:externo>", t)
        self.assertIn("usuario <u>", t)
        self.assertEqual(t, serializar(json.loads(json.dumps(a))))  # determinístico

    def test_linux_e_regra_fora_da_entrada(self):
        a = {"timestamp": "2026-12-29T10:00:00.000+0000", "agent": {"name": "web-01"}, "decoder": {"name": "sshd"},
             "full_log": "Failed password for invalid user admin from 198.51.100.23 port 51234 ssh2",
             "rule": {"description": "sshd: brute force", "mitre": {"id": ["T1110"]}}, "data": {"srcuser": "admin"}}
        t = serializar(a)
        self.assertTrue(t.startswith("linux sshd"))
        self.assertNotIn("brute force", t)  # rule.* nunca entra no texto do modelo
        self.assertLessEqual(len(t), 420)

    def test_powershell(self):
        a = alerta("2026-12-29T10:00:00.000+0000", "WS01", 4103, {
            "contextInfo": "Host Application = powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA\r\nCommand Name = IEX",
            "payload": "CommandInvocation(Invoke-Expression): \"Invoke-Expression\""}, canal="Microsoft-Windows-PowerShell/Operational")
        t = serializar(a)
        self.assertIn("psop 4103", t)
        self.assertIn("-enc <b64>", t)
        self.assertIn("invoca invoke-expression", t)


class TestConversor(unittest.TestCase):
    def test_nxlog_para_wazuh(self):
        e = {"EventID": 1, "Channel": SYSMON, "Hostname": "WORKSTATION5.theshire.local", "@timestamp": "2020-09-21T23:26:21.517Z",
             "CommandLine": "net user", "Image": "C:\\Windows\\System32\\net.exe", "ProcessGuid": "{x}", "Keywords": -1, "port": 1}
        a = de_nxlog(e)
        self.assertEqual(a["agent"]["name"], "WORKSTATION5")
        self.assertEqual(a["timestamp"], "2020-09-21T23:26:21.517+0000")
        self.assertEqual(a["data"]["win"]["system"]["eventID"], "1")
        self.assertEqual(a["data"]["win"]["eventdata"]["commandLine"], "net user")
        self.assertNotIn("keywords", a["data"]["win"]["eventdata"])
        self.assertEqual(a["rule"]["level"], 0)

    def test_xml_para_wazuh(self):
        x = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/>"
             "<EventID>10</EventID><TimeCreated SystemTime='2020-11-03T15:50:18.664395100Z'/><Execution ProcessID='5112' ThreadID='1'/>"
             f"<Channel>{SYSMON}</Channel><Computer>win-dc-1.attackrange.local</Computer></System><EventData>"
             "<Data Name='SourceImage'>C:\\x.exe</Data><Data Name='TargetImage'>C:\\Windows\\system32\\lsass.exe</Data>"
             "<Data Name='GrantedAccess'>0x1010</Data></EventData></Event>")
        a = de_xml(x)
        self.assertEqual(a["data"]["win"]["eventdata"]["targetImage"], "C:\\Windows\\system32\\lsass.exe")
        self.assertEqual(a["data"]["win"]["system"]["processID"], "5112")
        self.assertIn("acesso 0x1010", serializar(a))


class TestConector(unittest.TestCase):
    DOCS = [alerta(f"2026-12-29T10:{i:02d}:00.000+0000", "WS01" if i % 2 else "SRV01", 1,
                   {"image": "C:\\Windows\\System32\\whoami.exe", "commandLine": "whoami"}, regra={"id": "1", "level": i % 13, "description": "d"})
            for i in range(7)]

    def test_paginacao_search_after(self):
        with Falso(self.DOCS) as f:
            idx = bw.Indexador(f.url, "leitor", "s3gr3d0", pagina=3)
            ini, fim = bw.periodo("2026-12-29T00:00:00+00:00", "2026-12-30T00:00:00+00:00")
            docs = list(idx.buscar(idx.consulta(ini, fim)))
            self.assertEqual([d["timestamp"] for d in docs], [d["timestamp"] for d in self.DOCS])
            buscas = [r for r in f.log if r["caminho"].endswith("/_search")]
            self.assertEqual(len(buscas), 3)
            self.assertNotIn("search_after", buscas[0]["corpo"])
            self.assertIn("search_after", buscas[1]["corpo"])
            self.assertEqual(buscas[0]["corpo"]["sort"][0], {"timestamp": {"order": "asc", "unmapped_type": "date"}})

    def test_filtros_e_limite(self):
        with Falso(self.DOCS) as f:
            idx = bw.Indexador(f.url, "leitor", "s3gr3d0", pagina=2)
            ini, fim = bw.periodo("2026-12-29T00:00:00+00:00", "2026-12-30T00:00:00+00:00")
            self.assertTrue(all(d["agent"]["name"] == "WS01" for d in idx.buscar(idx.consulta(ini, fim, agentes=["WS01"]))))
            self.assertEqual(len(list(idx.buscar(idx.consulta(ini, fim, nivel_min=4)))), 3)
            self.assertEqual(len(list(idx.buscar(idx.consulta(ini, fim), limite=5))), 5)
            ini2, fim2 = bw.periodo("2026-12-29T10:02:00+00:00", "2026-12-29T10:04:00+00:00")
            self.assertEqual(len(list(idx.buscar(idx.consulta(ini2, fim2)))), 3)

    def test_basic_auth_e_erro_401(self):
        with Falso(self.DOCS) as f:
            self.assertEqual(bw.Indexador(f.url, "leitor", "s3gr3d0").testar()["documentos"], 7)
            self.assertTrue(f.log[0]["auth"].startswith("Basic "))
            with self.assertRaises(bw.ErroIndexador) as e:
                bw.Indexador(f.url, "leitor", "errada").testar()
            self.assertIn("401", str(e.exception))
            self.assertNotIn("errada", str(e.exception))

    def test_tentativas_em_503_e_404(self):
        with Falso(self.DOCS) as f, mock.patch.object(bw.time, "sleep"):
            f.falhas = [503, 503]
            self.assertTrue(bw.Indexador(f.url, "leitor", "s3gr3d0", tentativas=3).testar()["ok"])
            f.falhas = [503, 503, 503]
            with self.assertRaises(bw.ErroIndexador):
                bw.Indexador(f.url, "leitor", "s3gr3d0", tentativas=3).testar()
            with self.assertRaises(bw.ErroIndexador) as e:
                bw.Indexador(f.url, "leitor", "s3gr3d0", indice="nao-existe-*").testar()
            self.assertIn("404", str(e.exception))

    def test_somente_leitura(self):
        with Falso(self.DOCS) as f:
            idx = bw.Indexador(f.url, "leitor", "s3gr3d0")
            for metodo, caminho in [("DELETE", "/wazuh-alerts-*"), ("PUT", "/wazuh-alerts-*/_doc/1"), ("POST", "/wazuh-alerts-*/_doc"),
                                    ("POST", "/_bulk"), ("POST", "/wazuh-alerts-*/_delete_by_query"), ("GET", "/_cat/indices")]:
                with self.assertRaises(bw.ErroIndexador):
                    idx._chamar(metodo, caminho, {})
            self.assertEqual(f.log, [])  # nada chegou ao servidor
            idx.testar(); list(idx.buscar(idx.consulta(*bw.periodo("30d", None))))
            self.assertTrue(all(r["metodo"] in ("GET", "POST") and (r["caminho"] == "/" or r["caminho"].endswith(("/_search", "/_count"))) for r in f.log))

    def test_credencial_nunca_aparece(self):
        idx = bw.Indexador("https://indexador:9200", "leitor", "s3gr3d0", inseguro=True)
        self.assertNotIn("s3gr3d0", repr(idx))
        with self.assertRaises(bw.ErroIndexador):
            bw.Indexador("https://leitor:s3gr3d0@indexador:9200")
        with mock.patch.dict(os.environ, {"BOITATA_WAZUH_USUARIO": "u", "BOITATA_WAZUH_SENHA": "p"}):
            self.assertEqual(bw.credenciais(perguntar=False), ("u", "p"))

    def test_sem_conexao(self):
        with mock.patch.object(bw.time, "sleep"), self.assertRaises(bw.ErroIndexador) as e:
            bw.Indexador("http://127.0.0.1:9", tentativas=2, timeout=2).testar()
        self.assertIn("sem conexão", str(e.exception))


class TestIncidentes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = bw.Modelo()

    def test_agrupa_por_host_e_janela(self):
        evs = [evento("2026-12-29T10:00:00.000+0000", "WS01", "T1003"),
               evento("2026-12-29T09:50:00.000+0000", "WS01", "T1059"),
               evento("2026-12-29T10:05:00.000+0000", "WS01"),  # normal no meio não abre nem fecha nada
               evento("2026-12-29T10:20:00.000+0000", "WS01", "T1021", anomalo=True),
               evento("2026-12-29T13:00:00.000+0000", "WS01", "T1053"),  # 2h40 depois: outro incidente
               evento("2026-12-29T10:01:00.000+0000", "SRV01", regra=["T1110"], nivel=10)]
        incs = bw.incidentes(self.m, evs, janela_min=30)
        self.assertEqual(len(incs), 3)
        ws = next(i for i in incs if i["host"] == "WS01" and i["eventos"] == 3)
        self.assertEqual(ws["inicio"], "2026-12-29T09:50:00.000+0000")
        self.assertEqual(ws["anomalos"], 1)
        # cadeia na ordem das táticas: execução -> credenciais -> movimento lateral
        self.assertEqual(ws["cadeia"], "T1059 → T1003 → T1021")
        srv = next(i for i in incs if i["host"] == "SRV01")
        self.assertEqual(srv["tecnicas"][0]["fontes"], ["regra"])
        self.assertIn(ws["severidade"], bw.NIVEIS)
        self.assertGreaterEqual(ws["pontos"], next(i for i in incs if i["cadeia"] == "T1053")["pontos"])

    def test_sem_regra_e_min_eventos(self):
        evs = [evento("2026-12-29T10:01:00.000+0000", "SRV01", regra=["T1110"]), evento("2026-12-29T10:02:00.000+0000", "WS01", "T1003")]
        self.assertEqual([i["host"] for i in bw.incidentes(self.m, evs, usar_regra=False)], ["WS01"])
        self.assertEqual(bw.incidentes(self.m, evs, min_eventos=2), [])

    def test_severidade_cresce_com_a_cadeia(self):
        pouco = bw.incidentes(self.m, [evento("2026-12-29T10:00:00.000+0000", "A", "T1082", prob=0.6)])[0]
        muito = bw.incidentes(self.m, [evento(f"2026-12-29T10:0{k}:00.000+0000", "B", t, nivel=12) for k, t in enumerate(["T1059", "T1003", "T1021", "T1486"])])[0]
        self.assertEqual(pouco["severidade"], "baixa")
        self.assertEqual(muito["severidade"], "crítica")

    def test_saidas(self):
        incs = bw.incidentes(self.m, [evento("2026-12-29T10:00:00.000+0000", "WS01", "T1003"), evento("2026-12-29T10:01:00.000+0000", "WS01", "T1059")])
        res = bw.resumo([], incs)
        camada = bw.navigator(incs)
        self.assertEqual(camada["domain"], "enterprise-attack")
        self.assertEqual({t["techniqueID"] for t in camada["techniques"]}, {"T1003", "T1059"})
        md = bw.markdown(incs, res, "teste")
        self.assertIn("## BW-0001 · WS01", md)
        self.assertIn("https://attack.mitre.org/techniques/T1003/", md)
        self.assertIn("BW-0001", bw.terminal(incs, res))


class TestOffline(unittest.TestCase):
    def test_formatos(self):
        docs = [alerta("2026-12-29T10:00:00.000+0000", "WS01", 1, {"image": "c:\\a.exe"}), alerta("2026-12-29T10:01:00.000+0000", "WS02", 1, {"image": "c:\\b.exe"})]
        with tempfile.TemporaryDirectory() as d:
            casos = {"lista.json": json.dumps(docs), "alerts.json": "\n".join(json.dumps(x) for x in docs) + "\n",
                     "busca.json": json.dumps({"hits": {"hits": [{"_id": "1", "_source": x} for x in docs]}}), "um.json": json.dumps(docs[0])}
            for nome, conteudo in casos.items():
                (Path(d) / nome).write_text(conteudo)
            (Path(d) / "alerts.json.gz").write_bytes(gzip.compress(casos["alerts.json"].encode()))
            for nome in ["lista.json", "alerts.json", "busca.json", "alerts.json.gz"]:
                self.assertEqual([a["agent"]["name"] for a in bw.ler_alertas(str(Path(d) / nome))], ["WS01", "WS02"], nome)
            self.assertEqual(len(bw.ler_alertas(str(Path(d) / "um.json"))), 1)

    @unittest.skipUnless(EXEMPLO.exists(), "exemplo não gerado")
    def test_exemplo_real_vira_incidente(self):
        """Gravação real do OTRF que ficou na validação (o modelo nunca a viu): a técnica dos metadados tem de aparecer.
        Escolhida entre as que o modelo acerta, para servir de demonstração; não prova generalização (veja o README)."""
        meta = json.loads(EXEMPLO_META.read_text())
        m = bw.Modelo()
        evs = bw.classificar(m, bw.ler_alertas(str(EXEMPLO)))
        incs = bw.incidentes(m, evs, usar_regra=False)
        self.assertTrue(incs)
        self.assertTrue(set(meta["tecnicas"]) & {x["tecnica"] for i in incs for x in i["tecnicas"]})


class TestCLI(unittest.TestCase):
    def _rodar(self, argv):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            codigo = bw.main(argv)
        return codigo, out.getvalue(), err.getvalue()

    def test_analisar_offline(self):
        docs = [alerta(f"2026-12-29T10:0{i}:00.000+0000", "WS01", 1, {
            "image": "C:\\Windows\\System32\\rundll32.exe", "parentImage": "C:\\Windows\\System32\\cmd.exe",
            "commandLine": f"rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 6{i}4 C:\\temp\\lsass.dmp full"},
            regra={"id": "92900", "level": 12, "description": "lsass dump", "mitre": {"id": ["T1003.001"]}}) for i in range(3)]
        with tempfile.TemporaryDirectory() as d:
            arq = Path(d) / "alerts.json"
            arq.write_text("\n".join(json.dumps(x) for x in docs))
            codigo, out, _ = self._rodar(["analisar", str(arq), "--json", f"{d}/i.json", "--markdown", f"{d}/r.md", "--navigator", f"{d}/n.json", "--eventos"])
            self.assertEqual(codigo, 0)
            res = json.loads(Path(f"{d}/i.json").read_text())
            self.assertEqual(res["resumo"]["eventos"], 3)
            self.assertEqual(len(res["eventos"]), 3)
            self.assertGreaterEqual(res["resumo"]["incidentes"], 1)
            self.assertIn("T1003", Path(f"{d}/n.json").read_text())
            self.assertIn("Boitatá Wazuh", Path(f"{d}/r.md").read_text())
            self.assertIn("incidente", out)
            codigo, out, _ = self._rodar(["classificar", str(arq)])
            self.assertEqual(len(out.strip().splitlines()), 3)

    def test_buscar_e_testar_contra_o_falso(self):
        docs = TestConector.DOCS
        env = {"BOITATA_WAZUH_USUARIO": "leitor", "BOITATA_WAZUH_SENHA": "s3gr3d0"}
        with Falso(docs) as f, mock.patch.dict(os.environ, env), tempfile.TemporaryDirectory() as d:
            codigo, out, _ = self._rodar(["testar", "--url", f.url])
            self.assertEqual(codigo, 0)
            self.assertEqual(json.loads(out)["documentos"], 7)
            codigo, out, err = self._rodar(["buscar", "--url", f.url, "--desde", "2026-12-29T00:00:00+00:00", "--ate", "2026-12-30T00:00:00+00:00",
                                            "--pagina", "2", "--json", f"{d}/i.json", "-q"])
            self.assertEqual(codigo, 0)
            self.assertIn("7 alertas lidos", err)
            self.assertEqual(json.loads(Path(f"{d}/i.json").read_text())["resumo"]["eventos"], 7)
            self.assertNotIn("s3gr3d0", out + err + Path(f"{d}/i.json").read_text())
        with Falso(docs) as f, mock.patch.dict(os.environ, {"BOITATA_WAZUH_USUARIO": "leitor", "BOITATA_WAZUH_SENHA": "x"}):
            codigo, _, err = self._rodar(["testar", "--url", f.url])
            self.assertEqual(codigo, 2)
            self.assertIn("401", err)

    def test_info(self):
        codigo, out, _ = self._rodar(["info"])
        self.assertEqual(codigo, 0)
        self.assertIn("parametros", json.loads(out))


if __name__ == "__main__":
    unittest.main()
