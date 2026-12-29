"""Leitura de texto de CTI e relatório do Boitatá (só biblioteca padrão).

- frases(): quebra um relatório em frases, aguentando texto colado de PDF (linhas partidas), listas e abreviações
- iocs(): IPs, domínios, URLs, hashes, e-mails, CVEs e IDs ATT&CK citados, inclusive ofuscados (hxxp, [.], [at])
- montar(): junta modelo + pacote de conhecimento num relatório estruturado
- markdown() / html(): o mesmo relatório para ler, versionar ou mandar adiante
"""
from __future__ import annotations

import html as H
import ipaddress
import re
from collections import defaultdict
from datetime import date

from conhecimento import LINGUAGEM, NOME_SIEM, TATICA_PT, Conhecimento, ordem_tatica

# ---------------------------------------------------------------- leitura
ABREV = r"(?:e\.g|i\.e|etc|vs|Fig|fig|No|Inc|Ltd|Corp|Co|Mr|Ms|Dr|al|approx|U\.S)"
MARCADOR = re.compile(r"^\s*(?:[-*•▪◦‣–]|\d{1,2}[.)]|\(?[a-z]\))\s+")
FIM = re.compile(r"[.!?:;)\]\"'”]$")


def _juntar_linhas(texto: str) -> list[str]:
    """Texto colado de PDF quebra a frase no meio; junta a linha com a seguinte quando a frase claramente continua."""
    blocos, atual = [], ""
    for linha in texto.replace("\r", "").split("\n"):
        l = linha.strip()
        if not l:
            if atual:
                blocos.append(atual); atual = ""
            continue
        if MARCADOR.match(l):
            if atual:
                blocos.append(atual)
            atual = MARCADOR.sub("", l)
            continue
        if atual and (atual.endswith("-") and l[:1].islower()):
            atual = atual[:-1] + l
        elif atual and not FIM.search(atual) and (l[:1].islower() or l[:1].isdigit() or len(atual) > 60):
            atual += " " + l
        else:
            if atual:
                blocos.append(atual)
            atual = l
    if atual:
        blocos.append(atual)
    return blocos


def frases(texto: str, minimo: int = 25, maximo: int = 360) -> list[str]:
    out = []
    for bloco in _juntar_linhas(texto):
        bloco = re.sub(r"[ \t]+", " ", bloco)
        protegido = re.sub(rf"\b({ABREV})\.", lambda m: m.group(1) + "\x00", bloco)
        for p in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(“])", protegido):
            p = p.replace("\x00", ".").strip()
            if len(p) > maximo:  # frase longa demais para 128 fichas: corta em ; e em ", and"/", then"
                partes = re.split(r";\s+|,\s+(?:and then|then|and|while|after which)\s+", p)
                out += [x.strip() for x in partes if x.strip()]
            else:
                out.append(p)
    return [p for p in out if len(p) >= minimo]


# ---------------------------------------------------------------- IOCs
TLDS = set("""com net org io info biz xyz top online site club live app dev cloud tech ru cn ir kp su ua br de uk fr nl it es pl jp kr
in tk ml ga cf gq pw cc ws me co us ca au ch se no fi dk be at cz ro hu gr pt tr il sa ae eg za ng ke mx ar cl pe ve vn th my sg id ph
hk tw onion shop store work space website icu bid win vip link click download gov edu mil int""".split())
EXTENSOES = set("exe dll sys bat cmd ps1 vbs js jse hta lnk zip rar 7z doc docx docm xls xlsx xlsm ppt pptx pdf rtf txt log tmp dat bin iso img msi scr cpl ocx jar py sh elf so dylib plist conf ini xml json yml yaml html htm php asp aspx jsp".split())


def desofuscar(t: str) -> str:
    t = re.sub(r"hxxp", "http", t, flags=re.I)
    t = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", t, flags=re.I)
    t = re.sub(r"\[:\]", ":", t)
    return re.sub(r"\[at\]|\(at\)|\[@\]", "@", t, flags=re.I)


def iocs(texto: str) -> dict[str, list[str]]:
    t = desofuscar(texto)
    achados: dict[str, set] = defaultdict(set)
    for u in re.findall(r"\b(?:https?|ftp)://[^\s<>\"'`)\]]+", t, flags=re.I):
        achados["urls"].add(u.rstrip(".,;:"))
    for e in re.findall(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b", t):
        achados["emails"].add(e)
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", t):
        try:
            if not ipaddress.ip_address(ip).is_private and not ipaddress.ip_address(ip).is_loopback:
                achados["ips"].add(ip)
        except ValueError:
            pass
    sem_url = re.sub(r"\b(?:https?|ftp)://\S+|\b[\w.+-]+@\S+", " ", t)
    for d in re.findall(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,10}\b", sem_url, flags=re.I):
        tld = d.rsplit(".", 1)[-1].lower()
        if tld in TLDS and tld not in EXTENSOES and not re.match(r"^\d+(\.\d+)+$", d):
            achados["dominios"].add(d.lower())
    for h, n in (("sha256", 64), ("sha1", 40), ("md5", 32)):
        for x in re.findall(rf"\b[a-fA-F0-9]{{{n}}}\b", t):
            achados[h].add(x.lower())
    for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", t, flags=re.I):
        achados["cves"].add(c.upper())
    for a in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", t):
        achados["tecnicas_citadas"].add(a)
    return {k: sorted(v) for k, v in sorted(achados.items())}


# ---------------------------------------------------------------- relatório
def montar(b, base: Conhecimento, texto: str, fonte: str, limiar: float = 0.35, siems=("splunk", "elastic", "kql", "wazuh"),
           n_regras: int = 2, dominio: bool = True) -> dict:
    """b: Boitata (modelo). Devolve um dicionário com tudo o que o relatório mostra."""
    import boitata as _b
    mapa = _b.mapear(b, texto, limiar, dominio=dominio)
    ind = iocs(texto)
    citadas = {t.split(".")[0] for t in ind.get("tecnicas_citadas", [])}
    for cve in ind.get("cves", []):
        for t in base.cve(cve):
            citadas.add(t.split(".")[0])
    vistas = {a["tecnica"] for a in mapa["tecnicas"]}
    for t in sorted(citadas - vistas):  # citadas no texto ou ligadas a um CVE do KEV: entram, marcadas como tal
        k = base.tecnica(t)
        if k:
            mapa["tecnicas"].append({"tecnica": t, "nome": k["nome"], "taticas": k["taticas"], "frases": 0, "prob": 1.0,
                                     "evidencias": [], "origem": "citada no texto ou via CVE (KEV)"})
    secoes, componentes = [], set()
    for a in mapa["tecnicas"]:
        k = base.tecnica(a["tecnica"])
        componentes.update(k.get("componentes", []))
        cacas = {s: base.regras(a["tecnica"], s, n_regras) for s in siems}
        secoes.append({**a, "descricao": k.get("descricao", ""), "subtecnicas": k.get("subtecnicas", {}),
                       "cacas": {s: [{"titulo": r["titulo"], "nivel": r["nivel"], "status": r["status"], "query": r["q"][s],
                                      "falsos_positivos": r["falsos_positivos"], "url": r["url"], "generico": r["campos_genericos"]}
                                     for r in rs] for s, rs in cacas.items()},
                       "deteccao": k.get("deteccao", [])[:2], "componentes": k.get("componentes", []), "logs": k.get("logs", []),
                       "mitigacoes": k.get("mitigacoes", []), "d3fend": k.get("d3fend", []), "asr": k.get("asr", []),
                       "react": k.get("react", []), "ctid": k.get("ctid", []),
                       "cobertura": base.cobertura([a["tecnica"]])[a["tecnica"]]})
    secoes.sort(key=lambda s: (min([ordem_tatica(t) for t in s["taticas"]] or [99]), -s["frases"], s["tecnica"]))
    cadeia = defaultdict(list)
    for s in secoes:
        for t in s["taticas"]:
            cadeia[t].append(s["tecnica"])
    lacunas = [s["tecnica"] for s in secoes if not any(s["cacas"].values())]
    return {"fonte": fonte, "data": date.today().isoformat(), "frases": mapa["frases"], "fora_do_dominio": mapa["fora_do_dominio"],
            "limiar": limiar, "siems": list(siems), "tecnicas": secoes, "iocs": ind,
            "cves": [{"cve": c, "tecnicas": base.cve(c)} for c in ind.get("cves", [])],
            "cadeia": [{"tatica": t, "nome": TATICA_PT.get(t, t), "tecnicas": v} for t, v in sorted(cadeia.items(), key=lambda kv: ordem_tatica(kv[0]))],
            "componentes": sorted(componentes), "lacunas": lacunas,
            "fontes_pacote": base.dados.get("fontes", {}), "gerado_pacote": base.dados.get("gerado", "")}


def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def markdown(r: dict, navigator: str | None = None, dettect: list[str] | None = None) -> str:
    L = [f"# Relatório Boitatá · {r['fonte']}", "",
         f"> Gerado em {r['data']} pelo Boitatá (modelo de 2 MB + pacote de conhecimento de {r['gerado_pacote']}). "
         "Classificação automática para **triagem**: confira as evidências antes de agir.", "",
         "## Sumário", "",
         f"- **{r['frases']}** frases lidas, **{r['fora_do_dominio']}** fora do domínio (não parecem CTI)",
         f"- **{len(r['tecnicas'])}** técnicas ATT&CK com confiança ≥ {r['limiar']:.0%}, em **{len(r['cadeia'])}** táticas",
         f"- **{sum(len(v) for k, v in r['iocs'].items() if k != 'tecnicas_citadas')}** indicadores extraídos"
         + (f", **{len(r['cves'])}** CVEs" if r["cves"] else ""),
         f"- Queries de hunting para: {', '.join(NOME_SIEM[s] for s in r['siems'])}"]
    if r["lacunas"]:
        L.append(f"- **Sem regra Sigma no pacote:** {', '.join(r['lacunas'])} — exigem detecção própria")
    L += ["", "## Cadeia de ataque", "", "| Tática | Técnicas |", "|---|---|"]
    nomes = {s["tecnica"]: s["nome"] for s in r["tecnicas"]}
    for c in r["cadeia"]:
        L.append(f"| {c['nome']} | {', '.join(f'{t} {_md_esc(nomes[t])}' for t in c['tecnicas'])} |")
    if r["iocs"]:
        L += ["", "## Indicadores", ""]
        rotulo = {"ips": "IPs", "dominios": "Domínios", "urls": "URLs", "emails": "E-mails", "md5": "MD5", "sha1": "SHA-1",
                  "sha256": "SHA-256", "cves": "CVEs", "tecnicas_citadas": "IDs ATT&CK citados"}
        for k, v in r["iocs"].items():
            L.append(f"- **{rotulo.get(k, k)}** ({len(v)}): " + ", ".join(f"`{x}`" for x in v[:40]) + (" …" if len(v) > 40 else ""))
        for c in r["cves"]:
            if c["tecnicas"]:
                L.append(f"  - `{c['cve']}` está no CISA KEV, mapeado pelo CTID para {', '.join(c['tecnicas'])}")
    L += ["", "## Técnicas", ""]
    for s in r["tecnicas"]:
        L += [f"### {s['tecnica']} · {s['nome']}", "",
              f"**Táticas:** {', '.join(TATICA_PT.get(t, t) for t in s['taticas'])} · "
              + (f"**Origem:** {s['origem']}" if s.get("origem") else f"**{s['frases']}** frase(s), confiança máxima **{s['prob']:.0%}**"), ""]
        for e in s["evidencias"]:
            L.append(f"> {_md_esc(e['frase'])} *({e['prob']:.0%})*")
        if s["evidencias"]:
            L.append("")
        if s["descricao"]:
            L += [f"*{s['descricao']}*", ""]
        L += ["#### Hunting", ""]
        algum = False
        for siem, regras in s["cacas"].items():
            for q in regras:
                algum = True
                aviso = " — campos genéricos do Sigma: ajuste ao seu mapeamento" if q["generico"] else ""
                L += [f"**{NOME_SIEM[siem]}** · [{_md_esc(q['titulo'])}]({q['url']}) · nível {q['nivel']}, {q['status']}{aviso}", "",
                      f"```{LINGUAGEM[siem]}", q["query"], "```", ""]
                if q["falsos_positivos"]:
                    L += [f"Falsos positivos: {'; '.join(q['falsos_positivos'])}", ""]
        if not algum:
            L += ["Nenhuma regra Sigma convertida para os SIEMs escolhidos. Use as estratégias de detecção abaixo como ponto de partida.", ""]
        cob = ", ".join(f"{NOME_SIEM[k].split(' (')[0]} {v}" for k, v in s["cobertura"].items())
        L += [f"Regras no pacote por SIEM: {cob}.", ""]
        if s["deteccao"]:
            L += ["#### Detecção (estratégias do ATT&CK)", ""]
            for d in s["deteccao"]:
                L.append(f"- **{d['id']}** {d['nome']} ({d['tecnica']})")
                for an in d["analiticos"][:2]:
                    logs = f" · logs: {', '.join(an['logs'][:3])}" if an["logs"] else ""
                    L.append(f"  - {an['id']} [{', '.join(an['plataformas'])}] {an['descricao']}{logs}")
            L.append("")
        if s["componentes"] or s["logs"]:
            L += ["#### Telemetria necessária", "", f"- Componentes de dados: {', '.join(s['componentes']) or '—'}",
                  f"- Fontes de log: {', '.join(s['logs'][:10]) or '—'}", ""]
        if s["mitigacoes"] or s["d3fend"] or s["asr"]:
            L += ["#### Defesa", ""]
            if s["mitigacoes"]:
                L.append("- **Mitigações ATT&CK:** " + ", ".join(f"{m} {n}" for m, n in s["mitigacoes"]))
            if s["d3fend"]:
                por = defaultdict(list)
                for d in s["d3fend"]:
                    por[d["tatica"]].append(f"{d['id']} {d['nome']}")
                for tat, itens in por.items():
                    L.append(f"- **D3FEND · {tat}:** {', '.join(itens[:8])}" + (" …" if len(itens) > 8 else ""))
            if s["asr"]:
                L.append("- **Regras ASR (Microsoft Defender):** " + "; ".join(s["asr"]))
            L.append("")
        if s["react"]:
            por = defaultdict(list)
            for x in s["react"]:
                por[x["estagio"]].append(f"{x['id']} {x['nome']}")
            L += ["#### Resposta (RE&CT)", ""] + [f"- **{e}:** {', '.join(v[:8])}" + (" …" if len(v) > 8 else "") for e, v in por.items()] + [""]
        if s["ctid"]:
            por = defaultdict(list)
            for fw, cap, cat, val in s["ctid"]:
                por[fw].append(f"{cap} ({cat}{', ' + val if val else ''})")
            L += ["#### Controles mapeados (CTID)", ""] + [f"- **{fw}:** {'; '.join(v[:6])}" + (" …" if len(v) > 6 else "") for fw, v in por.items()] + [""]
    L += ["## Telemetria do relatório inteiro", "", "Componentes de dados pedidos pelas técnicas acima (base para o DeTT&CT):", "",
          ", ".join(r["componentes"]) or "—", "", "## Anexos e fontes", ""]
    if navigator:
        L.append(f"- Camada do ATT&CK Navigator: `{navigator}`")
    for f in dettect or []:
        L.append(f"- DeTT&CT: `{f}`")
    L += ["- Regras: SigmaHQ (Detection Rule License 1.1), convertidas com pySigma. Dados: MITRE ATT&CK®, MITRE D3FEND™, "
          "RE&CT, MITRE CTID Mappings Explorer, CISA KEV. Ver NOTICE.md do Boitatá.", ""]
    return "\n".join(L)


def _inline(s: str) -> str:
    s = H.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", s)
    return re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2">\1</a>', s)


def html(md: str, titulo: str) -> str:
    """Converte o Markdown que markdown() gera (subconjunto conhecido) num HTML autocontido com a identidade do Boitatá."""
    out, lista, tabela, codigo = [], 0, False, None
    def fecha():
        nonlocal lista, tabela
        out.extend(["</ul>"] * lista); lista = 0
        if tabela:
            out.append("</tbody></table>"); tabela = False
    for linha in md.split("\n"):
        if codigo is not None:
            if linha.startswith("```"):
                out.append(f"<pre><code>{H.escape(chr(10).join(codigo))}</code></pre>"); codigo = None
            else:
                codigo.append(linha)
            continue
        if linha.startswith("```"):
            fecha(); codigo = []; continue
        m = re.match(r"^(#{1,4}) (.*)", linha)
        if m:
            fecha(); n = len(m.group(1)); out.append(f"<h{n}>{_inline(m.group(2))}</h{n}>"); continue
        if linha.startswith("|"):
            cel = [c.strip() for c in re.split(r"(?<!\\)\|", linha.strip())[1:-1]]
            if all(re.fullmatch(r"-+", c) for c in cel):
                continue
            if not tabela:
                fecha(); out.append("<table><thead><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cel) + "</tr></thead><tbody>"); tabela = True
            else:
                out.append("<tr>" + "".join(f"<td>{_inline(c.replace(chr(92) + '|', '|'))}</td>" for c in cel) + "</tr>")
            continue
        m = re.match(r"^(\s*)- (.*)", linha)
        if m:
            nivel = len(m.group(1)) // 2 + 1
            while lista < nivel:
                out.append("<ul>"); lista += 1
            while lista > nivel:
                out.append("</ul>"); lista -= 1
            out.append(f"<li>{_inline(m.group(2))}</li>"); continue
        fecha()
        if linha.startswith("> "):
            out.append(f"<blockquote>{_inline(linha[2:])}</blockquote>")
        elif linha.strip():
            out.append(f"<p>{_inline(linha)}</p>")
    fecha()
    estilo = """body{margin:0;background:#0f1115;color:#e8e6e1;font:15px/1.6 system-ui,sans-serif}main{max-width:980px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;color:#e8590c}h2{font-size:20px;margin-top:36px;border-bottom:1px solid #262a33;padding-bottom:6px}h3{font-size:17px;margin-top:30px;color:#ffb36b}
h4{font-size:14px;color:#9a968c;text-transform:uppercase;letter-spacing:.5px;margin:18px 0 6px}a{color:#ffb36b}code{font:13px ui-monospace,monospace;color:#ffb36b}
pre{background:#161a21;border:1px solid #262a33;border-radius:8px;padding:12px;overflow:auto}pre code{color:#e8e6e1;white-space:pre-wrap;word-break:break-all}
blockquote{margin:6px 0;padding:6px 12px;border-left:3px solid #e8590c;background:#161a21;color:#cfcac0}table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid #262a33;padding:6px;text-align:left;vertical-align:top}th{color:#9a968c;font-weight:500}em{color:#9a968c}"""
    return (f'<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{H.escape(titulo)}</title><style>{estilo}</style></head><body><main>{''.join(out)}</main></body></html>\n")
