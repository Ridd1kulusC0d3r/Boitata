#!/usr/bin/env python3
"""Boitatá · um GPT de 2 MB que lê texto de CTI e aponta as técnicas MITRE ATT&CK descritas nele.

Só precisa de NumPy. Lê modelo/modelo.bin (int8) e modelo/modelo.json; nada sai da sua máquina,
exceto quando você mesmo pede para baixar uma URL ou ler feeds.

    python boitata.py classificar "The actor dumped LSASS memory with procdump"
    python boitata.py relatorio relatorio.txt --navigator camada.json
    python boitata.py relatorio https://exemplo.org/analise.html --json
    python boitata.py feeds feeds/osint.txt --limit 3
    python boitata.py gerar "APT29 has used"
    python boitata.py relatorio analise.pdf.txt --formato html --saida relatorio.html --dettect caso
    python boitata.py caca T1059 --siem splunk wazuh
    python boitata.py iocs analise.txt
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

import numpy as np

from conhecimento import NOME_SIEM, SIEMS, Conhecimento, dettect_fontes, dettect_tecnicas
from relatorio import frases as _frases_relatorio
from relatorio import html as html_relatorio
from relatorio import iocs, markdown, montar

AQUI = Path(__file__).resolve().parent
PEDACOS = re.compile(r" ?[A-Za-zÀ-ÿ]+| ?[0-9]+| ?[^\sA-Za-zÀ-ÿ0-9]+|\n| +")
MAX_BYTES = 5 * 1024 * 1024
UA = {"User-Agent": "boitata/1.0"}
FEED_TAGS = {"rss", "{http://www.w3.org/2005/Atom}feed", "{http://purl.org/atom/ns#}feed",
             "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}RDF"}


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
        self.cache[p] = [self.id[t] for t in s]
        return self.cache[p]

    def codificar(self, texto):
        return [i for p in PEDACOS.findall(texto) for i in self._pedaco(p)]

    def decodificar(self, ids):
        return "".join(self.vocab[i] for i in ids)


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
            p[m["nome"]] = (q.astype(np.float32) * escala[:, None])
    return p


def norma(x, g, b):
    m = x.mean(-1, keepdims=True)
    v = ((x - m) ** 2).mean(-1, keepdims=True)
    return (x - m) / np.sqrt(v + 1e-5) * g + b


def gelu(x):
    return 0.5 * x * (1 + np.tanh(0.7978845608028654 * (x + 0.044715 * x ** 3)))


class Boitata:
    def __init__(self, pasta: Path = AQUI / "modelo"):
        self.info = json.loads((pasta / "modelo.json").read_text(encoding="utf-8"))
        self.cfg = self.info["config"]
        self.p = abrir_pesos(self.info["mapa"], (pasta / "modelo.bin").read_bytes())
        self.tok = Tokenizador(self.info["vocab"], self.info["fusoes"])
        self.classes = self.info["classes"]
        self.tecnicas = self.info["tecnicas"]

    def corpo(self, ids):
        """ids (lote, tempo) -> estado final normalizado (lote, tempo, largura). Mesma conta de treino/modelo.py."""
        p, H = self.p, self.cfg["cabecas"]
        B, T = ids.shape
        x = p["ficha"][ids] + p["posicao"][:T]
        futuro = np.triu(np.ones((T, T), bool), 1)
        for c in range(self.cfg["camadas"]):
            b = lambda n: p[f"b{c}.{n}"]
            h = norma(x, b("n1g"), b("n1b")) @ b("qkv") + b("qkvb")
            q, k, v = (y.reshape(B, T, H, -1).transpose(0, 2, 1, 3) for y in np.split(h, 3, -1))
            a = q @ k.transpose(0, 1, 3, 2) / np.sqrt(q.shape[-1])
            a = np.where(futuro, -1e9, a)
            a = np.exp(a - a.max(-1, keepdims=True)); a /= a.sum(-1, keepdims=True)
            x = x + (a @ v).transpose(0, 2, 1, 3).reshape(B, T, -1) @ b("proj") + b("projb")
            x = x + gelu(norma(x, b("n2g"), b("n2b")) @ b("sobe") + b("sobeb")) @ b("desce") + b("desceb")
        return norma(x, p["nfg"], p["nfb"])

    def analisar(self, textos: list[str], lote: int = 64):
        """Para cada texto: notas de cada técnica (antes do softmax) e a surpresa, a perda média de próxima ficha.

        A surpresa diz se o texto parece CTI: quanto maior, menos ele se parece com o que o modelo leu no treino."""
        T, notas, surpresa = self.cfg["contexto"], [], []
        cods = [self.tok.codificar(t)[:T] or [0] for t in textos]
        for k in range(0, len(cods), lote):
            parte = cods[k:k + lote]; L = max(len(c) for c in parte)
            ids = np.zeros((len(parte), L), np.int64); n = np.array([len(c) for c in parte])
            for i, c in enumerate(parte):
                ids[i, :len(c)] = c
            h = self.corpo(ids)
            m = (np.arange(L)[None, :] < n[:, None]).astype(np.float32)
            media = (h * m[..., None]).sum(1) / m.sum(1, keepdims=True)
            notas.append(media @ self.p["cls"].T + self.p["clsb"])
            z = h[:, :-1] @ self.p["ficha"].T
            z = z - z.max(-1, keepdims=True)
            nll = np.log(np.exp(z).sum(-1)) - np.take_along_axis(z, ids[:, 1:, None], -1)[..., 0]
            mm = m[:, 1:]
            surpresa.append((nll * mm).sum(1) / np.maximum(mm.sum(1), 1))
        if not notas:
            return np.zeros((0, len(self.classes))), np.zeros(0)
        return np.concatenate(notas), np.concatenate(surpresa)

    def notas_tecnica(self, textos: list[str]) -> np.ndarray:
        return self.analisar(textos)[0]

    def classificar(self, textos: list[str], k: int = 3):
        s, sur = self.analisar(textos)
        pr = np.exp(s - s.max(1, keepdims=True)); pr /= pr.sum(1, keepdims=True)
        limite = self.info.get("surpresa_limite", float("inf"))
        out = []
        for linha, u in zip(pr, sur):
            o = np.argsort(-linha)[:k]
            out.append({"surpresa": round(float(u), 3), "fora": bool(u > limite),
                        "top": [self.descrever(self.classes[i], float(linha[i])) for i in o]})
        return out

    def descrever(self, t, prob):
        d = self.tecnicas[t]
        return {"tecnica": t, "nome": d["nome"], "taticas": d["taticas"], "prob": round(prob, 4)}

    def notas_texto(self, ids):
        T = self.cfg["contexto"]
        return (self.corpo(np.array([ids[-T:]])) @ self.p["ficha"].T)[0, -1]

    def gerar(self, comeco: str, n: int = 40, ousadia: float = 0.7, corte: float = 0.9, semente: int | None = None):
        rng, ids = np.random.default_rng(semente), self.tok.codificar(comeco)
        novos = []
        for _ in range(n):
            q = self.notas_texto(ids).astype(np.float64) / ousadia
            q = np.exp(q - q.max()); q /= q.sum()
            o = np.argsort(-q); k = int(np.searchsorted(np.cumsum(q[o]), corte)) + 1
            f = int(rng.choice(o[:k], p=q[o[:k]] / q[o[:k]].sum()))
            ids.append(f); novos.append(f)
        return self.tok.decodificar(novos)


# ---------- entrada: texto, arquivo, URL, feeds ----------

def baixar(url: str, timeout: int = 20) -> bytes:
    """Baixa até 5 MiB; só HTTP(S)."""
    if urllib.parse.urlsplit(url).scheme not in {"http", "https"}:
        raise ValueError("só URLs http(s)")
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        dados = r.read(MAX_BYTES + 1)
    if len(dados) > MAX_BYTES:
        raise ValueError("resposta excede 5 MiB")
    return dados


def sem_html(texto: str) -> str:
    texto = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", texto)
    texto = re.sub(r"(?i)<br\s*/?>|</(p|div|li|h\d|tr)>", "\n", texto)
    return html.unescape(re.sub(r"<[^>]+>", " ", texto))


def frases(texto: str, minimo: int = 25) -> list[str]:
    """Frases de um relatório: junta linhas partidas (texto de PDF), separa listas e respeita abreviações (ver relatorio.py)."""
    return _frases_relatorio(texto, minimo)


def ler_fonte(fonte: str) -> str:
    if fonte == "-":
        return sys.stdin.read()
    if re.match(r"https?://", fonte):
        bruto = baixar(fonte).decode("utf-8", "replace")
        return sem_html(bruto) if "<" in bruto[:2000] else bruto
    texto = Path(fonte).read_text(encoding="utf-8", errors="replace")
    return sem_html(texto) if fonte.lower().endswith((".html", ".htm")) else texto


def mapear(b: Boitata, texto: str, limiar: float, k: int = 3, dominio: bool = True):
    """Classifica frase a frase e junta por técnica: quantas frases, melhor confiança e as evidências.

    Uma frase pode apontar até k técnicas (todas as que passam do limiar). Com dominio=True, frases que
    surpreendem demais o modelo (não parecem CTI) ficam de fora em vez de ganhar um rótulo forçado."""
    fs = frases(texto)
    achados = defaultdict(lambda: {"frases": 0, "prob": 0.0, "evidencias": []})
    fora = 0
    for f, r in zip(fs, b.classificar(fs, k=k)):
        if dominio and r["fora"]:
            fora += 1
            continue
        for t in r["top"]:
            if t["prob"] < limiar:
                continue
            a = achados[t["tecnica"]]
            a.update(nome=t["nome"], taticas=t["taticas"]); a["frases"] += 1; a["prob"] = max(a["prob"], t["prob"])
            a["evidencias"].append({"frase": f, "prob": t["prob"]})
    lista = sorted(({"tecnica": t, **v} for t, v in achados.items()), key=lambda a: (-a["frases"], -a["prob"]))
    for a in lista:
        a["evidencias"] = sorted(a["evidencias"], key=lambda e: -e["prob"])[:3]
    return {"frases": len(fs), "fora_do_dominio": fora, "tecnicas": lista}


def navigator(lista, nome: str):
    """Camada para o ATT&CK Navigator: nota = número de frases que apontam para a técnica."""
    return {"name": nome, "domain": "enterprise-attack", "versions": {"layer": "4.5", "navigator": "5.1.0"},
            "description": "Gerada pelo Boitatá (classificação automática; revise as evidências antes de usar).",
            "techniques": [{"techniqueID": a["tecnica"], "score": a["frases"], "enabled": True,
                            "comment": " | ".join(e["frase"][:200] for e in a["evidencias"])} for a in lista],
            "gradient": {"colors": ["#fff3c4", "#e8590c"], "minValue": 0, "maxValue": max([a["frases"] for a in lista] or [1])}}


def ler_lista(caminhos: list[str]) -> list[str]:
    """URLs HTTP(S) de arquivos de texto, uma por linha; linhas com # e o resto são ignorados."""
    urls = []
    for c in caminhos:
        for linha in Path(c).read_text(encoding="utf-8-sig").splitlines():
            u = linha.strip()
            if urllib.parse.urlsplit(u).scheme in {"http", "https"} and not any(ch.isspace() for ch in u):
                urls.append(u)
    return sorted(set(urls))


def itens_feed(url: str, n: int, timeout: int):
    raiz = ET.fromstring(baixar(url, timeout))
    if raiz.tag not in FEED_TAGS:
        raise ValueError("XML não reconhecido como RSS/Atom/RDF")
    out = []
    for item in raiz.iter():
        if item.tag.split("}")[-1] not in {"item", "entry"}:
            continue
        campo = {c.tag.split("}")[-1]: c for c in item}
        titulo = "".join(campo["title"].itertext()).strip() if "title" in campo else ""
        corpo = next(("".join(campo[k].itertext()) for k in ("description", "summary", "content", "encoded") if k in campo), "")
        link = campo.get("link")
        href = ((link.get("href") or link.text or "").strip()) if link is not None else ""
        out.append((titulo, sem_html(corpo), href))
        if len(out) >= n:
            break
    return out


def mostrar(top, recuo="  "):
    for t in top:
        print(f"{recuo}{t['tecnica']:6s} {t['prob']*100:5.1f}%  {t['nome']}  [{', '.join(t['taticas'])}]")


def caca(base: Conhecimento, a) -> int:
    """Hunting por técnica, sem o modelo: o que o pacote de conhecimento tem para cada ID."""
    saida = []
    for t in a.tecnicas:
        k = base.tecnica(t)
        if not k:
            print(f"{t}: técnica não está no pacote (só técnicas ativas do ATT&CK Enterprise)", file=sys.stderr); continue
        regras = {s: base.regras(t, s, a.n) for s in a.siem}
        if a.json:
            saida.append({"tecnica": t.upper().split(".")[0], **{c: k[c] for c in ("nome", "taticas", "d3fend", "react", "componentes", "mitigacoes")},
                          "regras": {s: [{"titulo": r["titulo"], "nivel": r["nivel"], "url": r["url"], "query": r["q"][s]} for r in rs] for s, rs in regras.items()}})
            continue
        print(f"\n## {t.upper().split('.')[0]} · {k['nome']}  [{', '.join(k['taticas'])}]")
        for s, rs in regras.items():
            for r in rs:
                print(f"\n# {NOME_SIEM[s]} · {r['titulo']} ({r['nivel']}) · {r['url']}")
                print(r["q"][s])
            if not rs:
                print(f"\n# {NOME_SIEM[s]}: nenhuma regra Sigma convertida para esta técnica")
        if k["componentes"]:
            print(f"\nTelemetria: {', '.join(k['componentes'])}")
        if k["d3fend"]:
            print("D3FEND: " + ", ".join(f"{d['id']} {d['nome']} ({d['tatica']})" for d in k["d3fend"][:10]))
        if k["react"]:
            print("RE&CT: " + ", ".join(f"{x['id']} {x['nome']}" for x in k["react"][:10]))
    if a.json:
        print(json.dumps(saida, ensure_ascii=False, indent=1))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("classificar", help="técnicas prováveis para uma frase (ou '-' para ler linhas do stdin)")
    c.add_argument("texto"); c.add_argument("-k", type=int, default=3); c.add_argument("--json", action="store_true")
    r = sub.add_parser("relatorio", help="mapeia um relatório (arquivo, URL ou '-') para ATT&CK, com evidências")
    r.add_argument("fonte"); r.add_argument("--limiar", type=float, default=0.35)
    r.add_argument("--todas", action="store_true", help="não descarta frases fora do domínio")
    r.add_argument("--json", action="store_true", help="o mapeamento cru, em JSON (o mesmo que --formato json sem o pacote)")
    r.add_argument("--navigator", metavar="ARQ", help="salva camada do ATT&CK Navigator")
    r.add_argument("--formato", choices=["texto", "md", "html", "completo"], default="texto",
                   help="md/html: relatório completo com hunting, regras, D3FEND, RE&CT e telemetria; completo: o mesmo em JSON")
    r.add_argument("--saida", metavar="ARQ", help="grava o relatório num arquivo em vez de imprimir")
    r.add_argument("--siem", nargs="+", choices=SIEMS, default=["splunk", "elastic", "kql", "wazuh"], help="SIEMs das queries de hunting")
    r.add_argument("--regras", type=int, default=2, help="regras por técnica e SIEM no relatório")
    r.add_argument("--dettect", metavar="PREFIXO", help="grava PREFIXO-tecnicas.yaml e PREFIXO-fontes.yaml no formato do DeTT&CT")
    h = sub.add_parser("caca", help="queries de hunting, detecção e resposta para técnicas (ex.: T1059 T1003.001)")
    h.add_argument("tecnicas", nargs="+"); h.add_argument("--siem", nargs="+", choices=SIEMS, default=list(SIEMS))
    h.add_argument("-n", type=int, default=3, help="regras por SIEM"); h.add_argument("--json", action="store_true")
    o = sub.add_parser("iocs", help="extrai indicadores (IPs, domínios, URLs, hashes, CVEs), inclusive ofuscados")
    o.add_argument("fonte"); o.add_argument("--json", action="store_true")
    f = sub.add_parser("feeds", help="lê feeds RSS/Atom e marca cada item com técnicas")
    f.add_argument("files", nargs="*", default=[str(AQUI / "feeds" / "osint.txt")])
    f.add_argument("--limit", type=int, default=3); f.add_argument("--timeout", type=int, default=15)
    f.add_argument("--limiar", type=float, default=0.35)
    g = sub.add_parser("gerar", help="continua uma frase no estilo dos relatórios do ATT&CK")
    g.add_argument("comeco"); g.add_argument("-n", type=int, default=40); g.add_argument("--ousadia", type=float, default=0.7)
    g.add_argument("--semente", type=int)
    sub.add_parser("info", help="tamanho, origem dos dados e medidas do modelo")
    a = ap.parse_args(argv)
    if a.cmd == "caca":
        return caca(Conhecimento(), a)
    if a.cmd == "iocs":
        achados = iocs(ler_fonte(a.fonte))
        if a.json:
            print(json.dumps(achados, ensure_ascii=False, indent=1))
        else:
            for k, v in achados.items():
                print(f"{k} ({len(v)})"); [print(f"  {x}") for x in v]
        return 0
    b = Boitata()

    if a.cmd == "classificar":
        textos = [l for l in sys.stdin.read().splitlines() if l.strip()] if a.texto == "-" else [a.texto]
        res = b.classificar(textos, a.k)
        if a.json:
            print(json.dumps([{"texto": t, **r} for t, r in zip(textos, res)], ensure_ascii=False, indent=1))
        else:
            for t, r in zip(textos, res):
                aviso = "  (fora do domínio: o texto não parece CTI, desconfie)" if r["fora"] else ""
                print(f"> {t[:160]}  · surpresa {r['surpresa']:.2f}{aviso}"); mostrar(r["top"])
    elif a.cmd == "relatorio" and (a.formato != "texto" or a.dettect):
        texto = ler_fonte(a.fonte)
        base = Conhecimento()
        rel = montar(b, base, texto, a.fonte[:120], a.limiar, a.siem, a.regras, dominio=not a.todas)
        if a.navigator:
            Path(a.navigator).write_text(json.dumps(navigator(rel["tecnicas"], f"Boitatá · {a.fonte[:80]}"), ensure_ascii=False, indent=1), encoding="utf-8")
        anexos = []
        if a.dettect:
            nome = f"Boitatá · {a.fonte[:80]}"
            for sufixo, conteudo in (("tecnicas", dettect_tecnicas([(s["tecnica"], s["nome"]) for s in rel["tecnicas"]], nome)),
                                     ("fontes", dettect_fontes(rel["componentes"], nome))):
                arq = f"{a.dettect}-{sufixo}.yaml"; Path(arq).write_text(conteudo, encoding="utf-8"); anexos.append(arq)
        if a.formato == "completo":
            saida = json.dumps(rel, ensure_ascii=False, indent=1)
        else:
            md = markdown(rel, a.navigator, anexos)
            saida = html_relatorio(md, f"Boitatá · {a.fonte[:80]}") if a.formato == "html" else md
        if a.saida:
            Path(a.saida).write_text(saida, encoding="utf-8")
            print(f"{a.saida}: {len(rel['tecnicas'])} técnicas, {rel['frases']} frases"
                  + (f" · DeTT&CT: {', '.join(anexos)}" if anexos else ""), file=sys.stderr)
        else:
            print(saida)
    elif a.cmd == "relatorio":
        res = mapear(b, ler_fonte(a.fonte), a.limiar, dominio=not a.todas)
        if a.navigator:
            Path(a.navigator).write_text(json.dumps(navigator(res["tecnicas"], f"Boitatá · {a.fonte[:80]}"), ensure_ascii=False, indent=1), encoding="utf-8")
        if a.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print(f"{res['frases']} frases lidas · {res['fora_do_dominio']} fora do domínio · "
                  f"{len(res['tecnicas'])} técnicas com confiança ≥ {a.limiar:.0%}\n")
            for t in res["tecnicas"]:
                print(f"{t['tecnica']:6s} {t['nome']}  [{', '.join(t['taticas'])}]  · {t['frases']} frase(s), máx {t['prob']*100:.0f}%")
                for e in t["evidencias"]:
                    print(f"       “{e['frase'][:150]}”")
    elif a.cmd == "feeds":
        urls = ler_lista(a.files)
        for url in urls:
            try:
                itens = itens_feed(url, a.limit, a.timeout)
            except Exception as exc:  # noqa: BLE001 - um feed quebrado não para os outros
                print(f"REVISAR {url}: {type(exc).__name__}: {exc}", file=sys.stderr); continue
            for titulo, corpo, href in itens:
                lista = mapear(b, f"{titulo}.\n{corpo}", a.limiar)["tecnicas"]
                marca = ", ".join(f"{t['tecnica']} {t['nome']}" for t in lista[:4]) or "sem técnica acima do limiar"
                print(f"- {titulo}\n  {href}\n  ATT&CK: {marca}")
    elif a.cmd == "gerar":
        print(a.comeco + b.gerar(a.comeco, a.n, a.ousadia, semente=a.semente))
    else:
        i = b.info
        print(json.dumps({k: i[k] for k in ("config", "bytes", "parametros", "passos", "validacao", "surpresa_limite", "fonte", "medidas") if k in i}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
