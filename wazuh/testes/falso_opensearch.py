"""Um Wazuh indexer (OpenSearch) de mentira, em processo, para testar o conector sem rede nem servidor de verdade.

Implementa só o que o Boitatá Wazuh usa: GET /, POST /<índice>/_count e POST /<índice>/_search com `sort` +
`search_after`, filtro de intervalo em `timestamp`, `terms` em agent.name e `range` em rule.level. Exige Basic auth
quando recebe usuário/senha e anota cada requisição para os testes conferirem (inclusive que nada foi escrito).
Ideia herdada dos fakes do Curupira (MIT, mesmo autor), refeita com http.server da biblioteca padrão.
"""
from __future__ import annotations

import base64
import json
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _t(s: str) -> float:
    s = str(s).replace("Z", "+00:00")
    if len(s) > 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    return datetime.fromisoformat(s).timestamp()


class Falso:
    def __init__(self, docs: list[dict], usuario: str | None = "leitor", senha: str | None = "s3gr3d0", indice: str = "wazuh-alerts-4.x-2026.12.29"):
        self.docs = [{"_index": indice, "_id": f"d{i:05d}", "_source": d} for i, d in enumerate(docs)]
        self.usuario, self.senha = usuario, senha
        self.log: list[dict] = []
        self.falhas: list[int] = []  # códigos HTTP a devolver nas próximas requisições (ex.: [503])
        falso = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silêncio nos testes
                pass

            def _responder(self, codigo: int, corpo: dict):
                dados = json.dumps(corpo).encode()
                self.send_response(codigo)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(dados)))
                self.end_headers()
                self.wfile.write(dados)

            def _tratar(self, metodo: str):
                tamanho = int(self.headers.get("Content-Length") or 0)
                corpo = json.loads(self.rfile.read(tamanho) or b"{}") if tamanho else None
                caminho = self.path.split("?")[0]
                falso.log.append({"metodo": metodo, "caminho": caminho, "corpo": corpo, "auth": self.headers.get("Authorization")})
                if falso.falhas:
                    return self._responder(falso.falhas.pop(0), {"error": {"reason": "falha simulada"}})
                if falso.usuario:
                    esperado = "Basic " + base64.b64encode(f"{falso.usuario}:{falso.senha}".encode()).decode()
                    if self.headers.get("Authorization") != esperado:
                        return self._responder(401, {"error": {"reason": "unauthorized"}})
                if metodo not in ("GET", "POST"):
                    return self._responder(405, {"error": {"reason": "somente leitura neste falso"}})
                if caminho == "/" and metodo == "GET":
                    return self._responder(200, {"version": {"number": "2.19.1", "distribution": "opensearch"}, "tagline": "falso"})
                partes = caminho.strip("/").split("/")
                if len(partes) == 2 and partes[0].startswith("nao-existe"):
                    return self._responder(404, {"error": {"reason": "no such index"}})
                if len(partes) == 2 and partes[1] == "_count":
                    return self._responder(200, {"count": len(falso._filtrar((corpo or {}).get("query")))})
                if len(partes) == 2 and partes[1] == "_search":
                    return self._responder(200, falso._buscar(corpo or {}))
                return self._responder(400, {"error": {"reason": f"caminho não suportado: {caminho}"}})

            def do_GET(self):
                self._tratar("GET")

            def do_POST(self):
                self._tratar("POST")

            def do_PUT(self):
                self._tratar("PUT")

            def do_DELETE(self):
                self._tratar("DELETE")

        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.servidor.server_address[1]}"
        self._fio = threading.Thread(target=self.servidor.serve_forever, daemon=True)

    def __enter__(self):
        self._fio.start()
        return self

    def __exit__(self, *a):
        self.servidor.shutdown()
        self.servidor.server_close()

    def _filtrar(self, q: dict | None) -> list[dict]:
        out = []
        filtros = ((q or {}).get("bool") or {}).get("filter") or []
        for d in self.docs:
            s, ok = d["_source"], True
            for f in filtros:
                if "range" in f and "timestamp" in f["range"]:
                    r = f["range"]["timestamp"]
                    t = _t(s.get("timestamp", "1970-01-01T00:00:00+00:00"))
                    ok &= ("gte" not in r or t >= _t(r["gte"])) and ("lte" not in r or t <= _t(r["lte"]))
                elif "range" in f and "rule.level" in f["range"]:
                    ok &= int((s.get("rule") or {}).get("level", 0)) >= f["range"]["rule.level"]["gte"]
                elif "terms" in f and "agent.name" in f["terms"]:
                    ok &= (s.get("agent") or {}).get("name") in f["terms"]["agent.name"]
            if ok:
                out.append(d)
        return out

    def _buscar(self, corpo: dict) -> dict:
        docs = sorted(self._filtrar(corpo.get("query")), key=lambda d: (_t(d["_source"]["timestamp"]), d["_id"]))
        depois = corpo.get("search_after")
        if depois:
            docs = [d for d in docs if (_t(d["_source"]["timestamp"]) * 1000, d["_id"]) > (float(depois[0]), str(depois[1]))]
        docs = docs[: int(corpo.get("size", 10))]
        return {"hits": {"hits": [{**d, "sort": [int(_t(d["_source"]["timestamp"]) * 1000), d["_id"]]} for d in docs]}}
