#!/usr/bin/env python3
"""Boitatá Wazuh · lê alertas do Wazuh, aponta a técnica MITRE ATT&CK de cada evento e junta tudo em incidentes.

Só precisa de NumPy e da biblioteca padrão. Lê modelo/modelo.bin (int8) e modelo/modelo.json, ao lado deste arquivo.
SOMENTE LEITURA: só faz GET / e POST _search/_count no indexador; nunca escreve no SIEM.

    # offline: alertas exportados (JSON, NDJSON, resposta do _search ou o alerts.json do manager; .gz também)
    python wazuh/boitata_wazuh.py analisar alertas.json --markdown relatorio.md --navigator camada.json

    # online: Wazuh indexer (OpenSearch), credenciais por variável de ambiente ou pergunta no terminal
    export BOITATA_WAZUH_USUARIO=leitor BOITATA_WAZUH_SENHA='...'
    python wazuh/boitata_wazuh.py buscar --url https://wazuh-indexer:9200 --desde 24h --insecure --json incidentes.json

    python wazuh/boitata_wazuh.py testar --url https://wazuh-indexer:9200 --insecure
    python wazuh/boitata_wazuh.py info
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import getpass
import gzip
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI))
from serializar import serializar  # noqa: E402

VERSAO = "1.0"
PEDACOS = re.compile(r" ?[A-Za-zÀ-ÿ]+| ?[0-9]+| ?[^\sA-Za-zÀ-ÿ0-9]+|\n| +")
NORMAL = "normal"
ORDEM_TATICAS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
                 "defense-evasion", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
                 "command-and-control", "exfiltration", "impact"]
TATICAS_GRAVES = {"credential-access", "lateral-movement", "exfiltration", "impact", "defense-impairment"}
NIVEIS = ["baixa", "média", "alta", "crítica"]


# ---------------------------------------------------------------- modelo (mesma conta de treino/modelo.py do Boitatá)

class Tokenizador:
    def __init__(self, vocab, fusoes):
        self.vocab = vocab
        self.id = {t: i for i, t in enumerate(vocab)}
        self.ordem = {tuple(f): i for i, f in enumerate(fusoes)}
        self.cache: dict[str, list[int]] = {}

    def _pedaco(self, p):
        if p in self.cache:
            return self.cache[p]
        s = [c for c in p if c in self.id]
        while len(s) > 1:
            k = min(range(len(s) - 1), key=lambda k: self.ordem.get((s[k], s[k + 1]), 1e9))
            if (s[k], s[k + 1]) not in self.ordem:
                break
            a, b, junto, i = s[k], s[k + 1], [], 0
            while i < len(s):
                if i + 1 < len(s) and s[i] == a and s[i + 1] == b:
                    junto.append(a + b); i += 2
                else:
                    junto.append(s[i]); i += 1
            s = junto
        if len(self.cache) < 200_000:
            self.cache[p] = [self.id[t] for t in s]
        return [self.id[t] for t in s]

    def codificar(self, texto):
        return [i for p in PEDACOS.findall(texto) for i in self._pedaco(p)]


def abrir_pesos(mapa, bruto: bytes):
    p = {}
    for m in mapa:
        n = int(np.prod(m["forma"]))
        if m["tipo"] == "f32":
            p[m["nome"]] = np.frombuffer(bruto, np.float32, n, m["inicio"]).reshape(m["forma"])
        else:
            linhas = m["forma"][0]
            escala = np.frombuffer(bruto, np.float32, linhas, m["inicio"])
            q = np.frombuffer(bruto, np.int8, n, m["inicio"] + 4 * linhas).reshape(m["forma"])
            p[m["nome"]] = q.astype(np.float32) * escala[:, None]
    return p


def _norma(x, g, b):
    m = x.mean(-1, keepdims=True)
    v = ((x - m) ** 2).mean(-1, keepdims=True)
    return (x - m) / np.sqrt(v + 1e-5) * g + b


def _gelu(x):
    return 0.5 * x * (1 + np.tanh(0.7978845608028654 * (x + 0.044715 * x ** 3)))


class Modelo:
    def __init__(self, pasta: Path = AQUI / "modelo"):
        self.info = json.loads((pasta / "modelo.json").read_text(encoding="utf-8"))
        self.cfg = self.info["config"]
        self.p = abrir_pesos(self.info["mapa"], (pasta / "modelo.bin").read_bytes())
        self.tok = Tokenizador(self.info["vocab"], self.info["fusoes"])
        self.classes = self.info["classes"]
        self.tecnicas = self.info["tecnicas"]
        self.limite_surpresa = float(self.info.get("surpresa_limite", 99.0))
        self._cache: dict[str, tuple] = {}

    def corpo(self, ids):
        p, H = self.p, self.cfg["cabecas"]
        B, T = ids.shape
        x = p["ficha"][ids] + p["posicao"][:T]
        futuro = np.triu(np.ones((T, T), bool), 1)
        for c in range(self.cfg["camadas"]):
            b = lambda n: p[f"b{c}.{n}"]  # noqa: E731
            h = _norma(x, b("n1g"), b("n1b")) @ b("qkv") + b("qkvb")
            q, k, v = (y.reshape(B, T, H, -1).transpose(0, 2, 1, 3) for y in np.split(h, 3, -1))
            a = q @ k.transpose(0, 1, 3, 2) / np.sqrt(q.shape[-1])
            a = np.where(futuro, -1e9, a)
            a = np.exp(a - a.max(-1, keepdims=True)); a /= a.sum(-1, keepdims=True)
            x = x + (a @ v).transpose(0, 2, 1, 3).reshape(B, T, -1) @ b("proj") + b("projb")
            x = x + _gelu(_norma(x, b("n2g"), b("n2b")) @ b("sobe") + b("sobeb")) @ b("desce") + b("desceb")
        return _norma(x, p["nfg"], p["nfb"])

    def analisar(self, textos: list[str], lote: int = 64):
        """Textos serializados -> (notas de classe (N, C), surpresa (N,)). Textos repetidos são calculados uma vez só."""
        novos = [t for t in dict.fromkeys(textos) if t not in self._cache]
        T = self.cfg["contexto"]
        cods = [self.tok.codificar(t)[:T] or [0] for t in novos]
        ordem = sorted(range(len(cods)), key=lambda i: len(cods[i]))  # lotes de tamanho parecido: menos enchimento
        for k in range(0, len(ordem), lote):
            parte = [cods[i] for i in ordem[k:k + lote]]
            L = max(len(c) for c in parte)
            ids = np.zeros((len(parte), L), np.int64); n = np.array([len(c) for c in parte])
            for i, c in enumerate(parte):
                ids[i, :len(c)] = c
            h = self.corpo(ids)
            m = (np.arange(L)[None, :] < n[:, None]).astype(np.float32)
            notas = (h * m[..., None]).sum(1) / m.sum(1, keepdims=True) @ self.p["cls"].T + self.p["clsb"]
            z = h[:, :-1] @ self.p["ficha"].T
            z = z - z.max(-1, keepdims=True)
            nll = np.log(np.exp(z).sum(-1)) - np.take_along_axis(z, ids[:, 1:, None], -1)[..., 0]
            mm = m[:, 1:]
            sur = (nll * mm).sum(1) / np.maximum(mm.sum(1), 1)
            for j, i in enumerate(ordem[k:k + lote]):
                self._cache[novos[i]] = (notas[j], float(sur[j]))
        if not textos:
            return np.zeros((0, len(self.classes))), np.zeros(0)
        return np.stack([self._cache[t][0] for t in textos]), np.array([self._cache[t][1] for t in textos])

    def descrever(self, t: str) -> dict:
        d = self.tecnicas.get(t, {"nome": t, "taticas": []})
        return {"tecnica": t, "nome": d["nome"], "taticas": d["taticas"]}


# ---------------------------------------------------------------- classificação de alertas

def _pega(d: dict, caminho: str):
    for k in caminho.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def tecnicas_da_regra(alerta: dict) -> list[str]:
    ids = _pega(alerta, "rule.mitre.id") or []
    ids = [ids] if isinstance(ids, str) else ids
    return sorted({str(i).split(".")[0].upper() for i in ids if str(i).upper().startswith("T")})


def classificar(m: Modelo, alertas: list[dict], limiar: float = 0.5) -> list[dict]:
    """Para cada alerta: classe prevista, probabilidade, top-3, surpresa e o que a regra do Wazuh já dizia."""
    textos = [serializar(a) for a in alertas]
    notas, sur = m.analisar(textos)
    if len(textos) == 0:
        return []
    pr = np.exp(notas - notas.max(1, keepdims=True)); pr /= pr.sum(1, keepdims=True)
    out = []
    for a, texto, linha, s in zip(alertas, textos, pr, sur):
        ordem = np.argsort(-linha)[:3]
        c = m.classes[int(ordem[0])]
        tec_modelo = c if c != NORMAL and linha[ordem[0]] >= limiar else None
        out.append({
            "timestamp": a.get("timestamp") or a.get("@timestamp") or "",
            "host": _pega(a, "agent.name") or _pega(a, "data.win.system.computer") or "desconhecido",
            "id": a.get("id") or "",
            "texto": texto,
            "classe": c, "prob": round(float(linha[ordem[0]]), 4),
            "top": [{"classe": m.classes[int(i)], "prob": round(float(linha[i]), 4)} for i in ordem],
            "tecnica": tec_modelo,
            "surpresa": round(float(s), 3), "anomalo": bool(s > m.limite_surpresa),
            "regra": {"id": _pega(a, "rule.id"), "nivel": _pega(a, "rule.level"), "descricao": _pega(a, "rule.description"),
                      "tecnicas": tecnicas_da_regra(a)},
        })
    return out


# ---------------------------------------------------------------- incidentes

def _tempo(ts: str) -> datetime:
    s = str(ts).strip().replace(" ", "T")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s.replace("Z", "+00:00"))
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _ordem_tatica(taticas: list[str]) -> int:
    return min((ORDEM_TATICAS.index(t) for t in taticas if t in ORDEM_TATICAS), default=len(ORDEM_TATICAS))


def severidade(inc: dict) -> tuple[str, int]:
    """Pontos -> baixa/média/alta/crítica. Simples e explicável: quantas táticas, quais, confiança, nível da regra."""
    taticas = {t for x in inc["tecnicas"] for t in x["taticas"]}
    pontos = len(taticas) * 2 + len(inc["tecnicas"])
    pontos += 3 * len(taticas & TATICAS_GRAVES)
    pontos += 2 if max((x["prob_max"] for x in inc["tecnicas"]), default=0) >= 0.9 else 0
    nivel = inc.get("nivel_wazuh_max") or 0
    pontos += 4 if nivel >= 12 else 2 if nivel >= 10 else 0
    pontos += 1 if inc["anomalos"] >= 5 else 0
    pontos += 2 if any("regra" in x["fontes"] and "modelo" in x["fontes"] for x in inc["tecnicas"]) else 0
    idx = 0 if pontos < 6 else 1 if pontos < 11 else 2 if pontos < 17 else 3
    return NIVEIS[idx], pontos


def incidentes(m: Modelo, eventos: list[dict], janela_min: int = 30, usar_regra: bool = True, min_eventos: int = 1) -> list[dict]:
    """Agrupa por host: eventos com técnica (do modelo ou da regra do Wazuh) separados por menos de `janela_min`
    minutos caem no mesmo incidente. A cadeia de técnicas sai na ordem das táticas do ATT&CK."""
    por_host = defaultdict(list)
    for e in eventos:
        por_host[e["host"]].append(e)
    out = []
    for host, evs in por_host.items():
        evs.sort(key=lambda e: _tempo(e["timestamp"]))
        atual, ultimo = None, None
        for e in evs:
            sinais = []
            if e["tecnica"]:
                sinais.append((e["tecnica"], "modelo", e["prob"]))
            if usar_regra:
                sinais += [(t, "regra", 1.0) for t in e["regra"]["tecnicas"]]
            t = _tempo(e["timestamp"])
            if atual is not None and t - ultimo > timedelta(minutes=janela_min):
                out.append(atual); atual = None
            if not sinais:
                if atual is not None and e["anomalo"]:
                    atual["anomalos"] += 1
                continue
            if atual is None:
                atual = {"host": host, "inicio": e["timestamp"], "fim": e["timestamp"], "eventos": 0, "anomalos": 0,
                         "nivel_wazuh_max": 0, "_tec": {}}
            atual["fim"] = e["timestamp"]; atual["eventos"] += 1; atual["anomalos"] += int(e["anomalo"])
            atual["nivel_wazuh_max"] = max(atual["nivel_wazuh_max"], int(e["regra"]["nivel"] or 0))
            ultimo = t
            for tec, fonte, prob in sinais:
                x = atual["_tec"].setdefault(tec, {**m.descrever(tec), "eventos": 0, "prob_max": 0.0, "fontes": set(), "primeiro": e["timestamp"], "evidencias": []})
                x["eventos"] += 1; x["prob_max"] = max(x["prob_max"], prob); x["fontes"].add(fonte)
                if len(x["evidencias"]) < 3 and e["texto"] not in [v["texto"] for v in x["evidencias"]]:
                    x["evidencias"].append({"timestamp": e["timestamp"], "texto": e["texto"][:300], "prob": e["prob"],
                                            "regra": e["regra"]["descricao"], "id": e["id"]})
        if atual is not None:
            out.append(atual)
    finais = []
    for n, inc in enumerate(sorted(out, key=lambda i: _tempo(i["inicio"]))):
        tecs = sorted(inc.pop("_tec").values(), key=lambda x: (_ordem_tatica(x["taticas"]), _tempo(x["primeiro"])))
        for x in tecs:
            x["fontes"] = sorted(x["fontes"]); x["prob_max"] = round(x["prob_max"], 4)
        inc["tecnicas"] = tecs
        if inc["eventos"] < min_eventos:
            continue
        inc["severidade"], inc["pontos"] = severidade(inc)
        inc["cadeia"] = " → ".join(x["tecnica"] for x in tecs)
        inc["id"] = f"BW-{n + 1:04d}"
        finais.append(inc)
    return sorted(finais, key=lambda i: (-i["pontos"], i["inicio"]))


def resumo(eventos: list[dict], incs: list[dict]) -> dict:
    return {"eventos": len(eventos), "hosts": len({e["host"] for e in eventos}),
            "com_tecnica_modelo": sum(1 for e in eventos if e["tecnica"]),
            "com_tecnica_regra": sum(1 for e in eventos if e["regra"]["tecnicas"]),
            "anomalos": sum(1 for e in eventos if e["anomalo"]), "incidentes": len(incs),
            "por_severidade": dict(Counter(i["severidade"] for i in incs))}


# ---------------------------------------------------------------- saídas

def navigator(incs: list[dict], nome: str = "Boitatá Wazuh") -> dict:
    """Camada do ATT&CK Navigator: nota = em quantos incidentes a técnica apareceu."""
    conta, comentario = Counter(), defaultdict(list)
    for i in incs:
        for x in i["tecnicas"]:
            conta[x["tecnica"]] += 1
            if len(comentario[x["tecnica"]]) < 5:
                comentario[x["tecnica"]].append(f"{i['id']} {i['host']} ({i['severidade']})")
    return {"name": nome, "domain": "enterprise-attack", "versions": {"layer": "4.5", "navigator": "5.1.0"},
            "description": "Gerada pelo Boitatá Wazuh a partir de alertas do Wazuh (classificação automática: revise as evidências).",
            "techniques": [{"techniqueID": t, "score": n, "enabled": True, "comment": "; ".join(comentario[t])} for t, n in conta.most_common()],
            "gradient": {"colors": ["#fff3c4", "#ffb36b", "#e8590c"], "minValue": 0, "maxValue": max(conta.values() or [1])}}


def markdown(incs: list[dict], res: dict, origem: str) -> str:
    agora = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    L = [f"# Boitatá Wazuh · relatório de incidentes", "",
         f"Origem: `{origem}` · gerado em {agora} · modelo v{VERSAO}", "",
         "| Eventos lidos | Hosts | Com técnica (modelo) | Com técnica (regra Wazuh) | Anômalos | Incidentes |",
         "|---:|---:|---:|---:|---:|---:|",
         f"| {res['eventos']:,} | {res['hosts']} | {res['com_tecnica_modelo']:,} | {res['com_tecnica_regra']:,} | {res['anomalos']:,} | {res['incidentes']} |", ""]
    if not incs:
        L += ["Nenhum incidente: nenhum evento passou do limiar de técnica.", ""]
    for i in incs:
        L += [f"## {i['id']} · {i['host']} · severidade **{i['severidade']}**", "",
              f"{i['inicio']} → {i['fim']} · {i['eventos']} evento(s) com técnica · {i['anomalos']} anômalo(s) · "
              f"nível máximo da regra Wazuh: {i['nivel_wazuh_max']}", "",
              f"Cadeia: {i['cadeia']}", "",
              "| Técnica | Nome | Táticas | Eventos | Confiança máx. | Fonte |", "|---|---|---|---:|---:|---|"]
        for x in i["tecnicas"]:
            L.append(f"| [{x['tecnica']}](https://attack.mitre.org/techniques/{x['tecnica']}/) | {x['nome']} | {', '.join(x['taticas'])} | "
                     f"{x['eventos']} | {x['prob_max']:.0%} | {', '.join(x['fontes'])} |")
        L += ["", "<details><summary>Evidências</summary>", ""]
        for x in i["tecnicas"]:
            for ev in x["evidencias"]:
                regra = f" · regra: {ev['regra']}" if ev.get("regra") else ""
                L.append(f"- `{x['tecnica']}` {ev['timestamp']}{regra}  \n  `{ev['texto'][:220].replace('`', '´')}`")
        L += ["", "</details>", ""]
    L += ["---", "Classificação automática para triagem: confira as evidências antes de agir. "
          "ATT&CK® é marca registrada da The MITRE Corporation."]
    return "\n".join(L) + "\n"


def terminal(incs: list[dict], res: dict) -> str:
    L = [f"{res['eventos']:,} eventos · {res['hosts']} host(s) · {res['com_tecnica_modelo']:,} com técnica pelo modelo · "
         f"{res['com_tecnica_regra']:,} pela regra do Wazuh · {res['anomalos']:,} anômalos · {res['incidentes']} incidente(s)", ""]
    for i in incs:
        L.append(f"[{i['severidade'].upper():7s}] {i['id']} {i['host']}  {i['inicio']} → {i['fim']}  ({i['eventos']} eventos)")
        L.append(f"          {i['cadeia']}")
        for x in i["tecnicas"][:8]:
            L.append(f"          {x['tecnica']:6s} {x['nome'][:45]:45s} {x['eventos']:5d} ev  máx {x['prob_max']:.0%}  [{', '.join(x['taticas'][:2])}]")
    return "\n".join(L)


# ---------------------------------------------------------------- entrada offline

def ler_alertas(caminho: str) -> list[dict]:
    """JSON (lista ou resposta do _search), NDJSON (alerts.json do manager) ou .gz de qualquer um deles."""
    if caminho == "-":
        bruto = sys.stdin.read()
    else:
        dados = Path(caminho).read_bytes()
        if dados[:2] == b"\x1f\x8b":
            dados = gzip.decompress(dados)
        bruto = dados.decode("utf-8", "replace")
    bruto = bruto.strip()
    if not bruto:
        return []
    try:
        obj = json.loads(bruto)
    except ValueError:
        obj = None
    if obj is None:  # NDJSON
        out = []
        for n, linha in enumerate(bruto.splitlines(), 1):
            linha = linha.strip()
            if linha:
                try:
                    out.append(json.loads(linha))
                except ValueError:
                    print(f"aviso: linha {n} não é JSON, ignorada", file=sys.stderr)
        return [x.get("_source", x) for x in out if isinstance(x, dict)]
    if isinstance(obj, dict) and "hits" in obj:
        obj = obj["hits"].get("hits", [])
    if isinstance(obj, dict):
        obj = [obj]
    return [x.get("_source", x) for x in obj if isinstance(x, dict)]


# ---------------------------------------------------------------- conector do Wazuh indexer (OpenSearch)

class ErroIndexador(Exception):
    pass


class Indexador:
    """Cliente mínimo, só leitura, do Wazuh indexer. Credenciais ficam na memória; nunca vão para log nem arquivo."""

    CAMINHOS_PERMITIDOS = re.compile(r"^/$|^/[^/]+/_(search|count)$")

    def __init__(self, url: str, usuario: str | None = None, senha: str | None = None, indice: str = "wazuh-alerts-*",
                 inseguro: bool = False, ca: str | None = None, timeout: int = 30, tentativas: int = 3, pagina: int = 500,
                 desempate: str = "_id"):
        partes = urllib.parse.urlsplit(url.rstrip("/"))
        if partes.scheme not in ("http", "https") or not partes.netloc:
            raise ErroIndexador("URL do indexador inválida (use https://host:9200)")
        if partes.username or partes.password:
            raise ErroIndexador("não coloque usuário/senha na URL: use BOITATA_WAZUH_USUARIO e BOITATA_WAZUH_SENHA")
        self.base, self.indice, self.timeout, self.tentativas, self.pagina, self.desempate = url.rstrip("/"), indice, timeout, tentativas, pagina, desempate
        self._auth = ("Basic " + base64.b64encode(f"{usuario}:{senha or ''}".encode()).decode()) if usuario else None
        self.ctx = None
        if partes.scheme == "https":
            self.ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
            if inseguro:
                self.ctx.check_hostname = False
                self.ctx.verify_mode = ssl.CERT_NONE
        self.consultas = 0

    def __repr__(self):  # nunca mostra a credencial
        return f"Indexador({self.base!r}, indice={self.indice!r}, auth={'sim' if self._auth else 'não'})"

    def _chamar(self, metodo: str, caminho: str, corpo: dict | None = None) -> dict:
        if metodo not in ("GET", "POST") or not self.CAMINHOS_PERMITIDOS.match(caminho):
            raise ErroIndexador(f"operação recusada (somente leitura): {metodo} {caminho}")
        url = self.base + urllib.parse.quote(caminho, safe="/*,_-.") + ("?ignore_unavailable=true" if caminho != "/" else "")
        dados = json.dumps(corpo).encode() if corpo is not None else None
        cab = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": f"boitata-wazuh/{VERSAO}"}
        if self._auth:
            cab["Authorization"] = self._auth
        espera = 1.0
        for tentativa in range(1, self.tentativas + 1):
            self.consultas += 1
            try:
                req = urllib.request.Request(url, data=dados, headers=cab, method=metodo)
                with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
                    return json.loads(r.read().decode("utf-8") or "{}")
            except urllib.error.HTTPError as e:
                with contextlib.suppress(Exception):
                    corpo_erro = e.read().decode("utf-8", "replace")
                e.close()
                if e.code in (401, 403):
                    raise ErroIndexador(f"HTTP {e.code}: credencial recusada ou sem permissão de leitura em {self.indice}") from None
                if e.code == 404:
                    raise ErroIndexador(f"HTTP 404: índice {self.indice} não encontrado") from None
                if e.code in (429, 500, 502, 503, 504) and tentativa < self.tentativas:
                    time.sleep(espera); espera *= 2
                    continue
                detalhe = ""
                with contextlib.suppress(Exception):
                    detalhe = json.loads(corpo_erro).get("error", {}).get("reason", "")
                raise ErroIndexador(f"HTTP {e.code} {detalhe}".strip()) from None
            except ssl.SSLError as e:
                raise ErroIndexador(f"TLS: {e.reason or e} (certificado autoassinado? use --ca ARQ ou --insecure)") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
                if tentativa < self.tentativas:
                    time.sleep(espera); espera *= 2
                    continue
                motivo = getattr(e, "reason", e)
                if isinstance(motivo, ssl.SSLError):
                    raise ErroIndexador(f"TLS: {motivo.reason or motivo} (certificado autoassinado? use --ca ARQ ou --insecure)") from None
                raise ErroIndexador(f"sem conexão com o indexador: {motivo}") from None
        raise ErroIndexador("falhou depois de várias tentativas")

    def testar(self) -> dict:
        info = self._chamar("GET", "/")
        conta = self._chamar("POST", f"/{self.indice}/_count", {"query": {"match_all": {}}})
        v = info.get("version") or {}
        return {"ok": True, "produto": v.get("distribution", "elasticsearch"), "versao": v.get("number"), "indice": self.indice,
                "documentos": conta.get("count")}

    def consulta(self, inicio: datetime, fim: datetime, agentes: list[str] | None = None, nivel_min: int | None = None, extra: str | None = None) -> dict:
        filtros: list[dict] = [{"range": {"timestamp": {"gte": inicio.isoformat(), "lte": fim.isoformat()}}}]
        if agentes:
            filtros.append({"terms": {"agent.name": agentes}})
        if nivel_min is not None:
            filtros.append({"range": {"rule.level": {"gte": nivel_min}}})
        if extra:
            filtros.append({"query_string": {"query": extra}})
        return {"bool": {"filter": filtros}}

    def buscar(self, consulta: dict, limite: int = 50000):
        """Pagina com search_after (ordenado por timestamp e desempate), até `limite` alertas."""
        corpo = {"size": min(self.pagina, limite), "query": consulta, "track_total_hits": False,
                 "sort": [{"timestamp": {"order": "asc", "unmapped_type": "date"}}, {self.desempate: {"order": "asc"}}]}
        vistos = 0
        while vistos < limite:
            hits = self._chamar("POST", f"/{self.indice}/_search", corpo).get("hits", {}).get("hits", [])
            if not hits:
                return
            for h in hits:
                yield h.get("_source") or {}
                vistos += 1
                if vistos >= limite:
                    return
            if len(hits) < corpo["size"] or "sort" not in hits[-1]:
                return
            corpo["search_after"] = hits[-1]["sort"]


def credenciais(perguntar: bool = True) -> tuple[str | None, str | None]:
    """Só de variáveis de ambiente ou do terminal (sem eco). Nunca de arquivo, nunca de argumento de linha de comando."""
    u, s = os.environ.get("BOITATA_WAZUH_USUARIO"), os.environ.get("BOITATA_WAZUH_SENHA")
    if u and s is None and perguntar and sys.stdin.isatty():
        s = getpass.getpass(f"senha do indexador para {u}: ")
    if not u and perguntar and sys.stdin.isatty():
        u = input("usuário do indexador (vazio = sem autenticação): ").strip() or None
        if u:
            s = getpass.getpass("senha: ")
    return u, s


def periodo(desde: str | None, ate: str | None) -> tuple[datetime, datetime]:
    agora = datetime.now(timezone.utc)
    def um(v, padrao):
        if not v:
            return padrao
        m = re.fullmatch(r"(\d+)\s*([mhd])", v.strip())
        if m:
            n, u = int(m.group(1)), m.group(2)
            return agora - timedelta(minutes=n) * (1 if u == "m" else 60 if u == "h" else 1440)
        return _tempo(v)
    return um(desde, agora - timedelta(hours=24)), um(ate, agora)


# ---------------------------------------------------------------- CLI

def _saidas(a, m: Modelo, alertas: list[dict], origem: str) -> int:
    evs = classificar(m, alertas, a.limiar)
    incs = incidentes(m, evs, a.janela, usar_regra=not a.sem_regra, min_eventos=a.min_eventos)
    res = resumo(evs, incs)
    if a.json:
        Path(a.json).write_text(json.dumps({"origem": origem, "resumo": res, "incidentes": incs,
                                            **({"eventos": evs} if a.eventos else {})}, ensure_ascii=False, indent=1), encoding="utf-8")
    if a.markdown:
        Path(a.markdown).write_text(markdown(incs, res, origem), encoding="utf-8")
    if a.navigator:
        Path(a.navigator).write_text(json.dumps(navigator(incs, f"Boitatá Wazuh · {origem[:60]}"), ensure_ascii=False, indent=1), encoding="utf-8")
    if not a.quieto:
        print(terminal(incs, res))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def comuns(p):
        p.add_argument("--limiar", type=float, default=0.5, help="probabilidade mínima para o modelo apontar técnica (0.5)")
        p.add_argument("--janela", type=int, default=30, help="minutos sem sinal que fecham um incidente (30)")
        p.add_argument("--min-eventos", type=int, default=1, help="eventos com técnica para abrir incidente (1)")
        p.add_argument("--sem-regra", action="store_true", help="ignora rule.mitre.id do Wazuh; só o modelo")
        p.add_argument("--json", metavar="ARQ"); p.add_argument("--markdown", metavar="ARQ"); p.add_argument("--navigator", metavar="ARQ")
        p.add_argument("--eventos", action="store_true", help="inclui cada evento classificado no --json")
        p.add_argument("-q", "--quieto", action="store_true")

    def conexao(p):
        p.add_argument("--url", required=True, help="Wazuh indexer, ex.: https://wazuh-indexer:9200")
        p.add_argument("--indice", default="wazuh-alerts-*")
        p.add_argument("--insecure", action="store_true", help="aceita certificado autoassinado (não verifica TLS)")
        p.add_argument("--ca", metavar="ARQ", help="CA para verificar o certificado do indexador")
        p.add_argument("--timeout", type=int, default=30)

    an = sub.add_parser("analisar", help="lê alertas exportados (JSON/NDJSON/.gz) e monta incidentes"); an.add_argument("arquivo"); comuns(an)
    bu = sub.add_parser("buscar", help="lê alertas do Wazuh indexer (somente leitura) e monta incidentes"); conexao(bu); comuns(bu)
    bu.add_argument("--desde", default="24h", help="24h, 90m, 7d ou data ISO (padrão 24h)")
    bu.add_argument("--ate", help="fim do período (padrão: agora)")
    bu.add_argument("--agente", action="append", help="só estes agent.name (pode repetir)")
    bu.add_argument("--nivel-min", type=int, help="só alertas com rule.level >= N")
    bu.add_argument("--consulta", help="filtro extra em query_string do OpenSearch")
    bu.add_argument("--max-eventos", type=int, default=50000)
    bu.add_argument("--pagina", type=int, default=500)
    bu.add_argument("--desempate", default="_id", help="campo de desempate na ordenação (padrão _id; use 'id' se o _id não for ordenável)")
    te = sub.add_parser("testar", help="confere conexão, versão e quantos documentos há no índice"); conexao(te)
    cl = sub.add_parser("classificar", help="classifica alertas (JSON/NDJSON) e mostra a técnica de cada um"); cl.add_argument("arquivo")
    cl.add_argument("--limiar", type=float, default=0.5)
    sub.add_parser("info", help="tamanho, origem dos dados e medidas do modelo")
    a = ap.parse_args(argv)

    if a.cmd == "info":
        i = json.loads((AQUI / "modelo" / "modelo.json").read_text(encoding="utf-8"))
        print(json.dumps({k: i[k] for k in ("versao", "config", "bytes", "parametros", "passos", "classes", "surpresa_limite", "fontes", "medidas") if k in i},
                         ensure_ascii=False, indent=1))
        return 0
    try:
        if a.cmd in ("buscar", "testar"):
            u, s = credenciais()
            idx = Indexador(a.url, u, s, a.indice, inseguro=a.insecure, ca=a.ca, timeout=a.timeout,
                            **({"pagina": a.pagina, "desempate": a.desempate} if a.cmd == "buscar" else {}))
            if a.cmd == "testar":
                print(json.dumps(idx.testar(), ensure_ascii=False, indent=1))
                return 0
            ini, fim = periodo(a.desde, a.ate)
            alertas = list(idx.buscar(idx.consulta(ini, fim, a.agente, a.nivel_min, a.consulta), a.max_eventos))
            print(f"{len(alertas):,} alertas lidos de {a.indice} ({ini:%Y-%m-%d %H:%M} → {fim:%Y-%m-%d %H:%M} UTC) em {idx.consultas} consulta(s)", file=sys.stderr)
            return _saidas(a, Modelo(), alertas, f"{a.url}/{a.indice}")
    except ErroIndexador as e:
        print(f"erro: {e}", file=sys.stderr)
        return 2
    m = Modelo()
    alertas = ler_alertas(a.arquivo)
    if a.cmd == "classificar":
        for e in classificar(m, alertas, a.limiar):
            marca = e["tecnica"] or ("normal" if e["classe"] == NORMAL else f"({e['classe']}?)")
            extra = " · ANÔMALO" if e["anomalo"] else ""
            print(f"{e['timestamp'][:19]} {e['host'][:16]:16s} {marca:8s} {e['prob']:5.0%} sur {e['surpresa']:5.2f}{extra}  {e['texto'][:110]}")
        return 0
    return _saidas(a, m, alertas, a.arquivo)


if __name__ == "__main__":
    sys.exit(main())
