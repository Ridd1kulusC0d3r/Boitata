#!/usr/bin/env python3
"""Monta o pacote de conhecimento do Boitatá: tudo o que se consulta pelo ID da técnica que o modelo aponta.

O modelo só diz *qual* técnica. Queries, regras, contramedidas e resposta vêm de fontes abertas e revisadas,
pré-processadas aqui, para que nada disso seja inventado por uma rede de 2 MB.

    python ferramentas/montar_conhecimento.py \\
        --attack treino/dados/enterprise-attack.json \\
        --sigma sigma-master.zip --curupira techniques.json.gz --ctid mappings-explorer-main.zip

Só este script precisa de pySigma (e PyYAML); o Boitatá em si continua só com NumPy.
Saída: modelo/conhecimento.json.gz, lido pela CLI e pela página.

Fontes (ver NOTICE.md):
  * MITRE ATT&CK Enterprise (STIX 2.1): nome, descrição, mitigações, estratégias de detecção e analíticos, componentes de dados
  * SigmaHQ (Detection Rule License 1.1): regras convertidas com pySigma para Splunk (SPL), Elastic (Lucene/ECS),
    Microsoft Defender XDR e Sentinel (KQL) e Wazuh (Lucene, mapeamento aproximado de campos)
  * Curupira/APTIntelligenceHub (MIT, mesmo autor): D3FEND, RE&CT, regras ASR e fontes de log por técnica
  * MITRE CTID Mappings Explorer (Apache-2.0): controles AWS, Azure, GCP, M365, NIST 800-53, CIS, VERIS e KEV → ATT&CK
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
import warnings
import zipfile
from collections import defaultdict
from datetime import date
from pathlib import Path

import yaml

warnings.filterwarnings("ignore")
RAIZ = Path(__file__).resolve().parents[1]
TID = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
NIVEL = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CTID_ULTIMO = ["aws", "azure", "gcp", "m365", "nist_800_53", "cis", "veris", "kev"]  # mais recente de cada um
CTID_NOME = {"aws": "AWS", "azure": "Azure", "gcp": "GCP", "m365": "Microsoft 365", "nist_800_53": "NIST 800-53",
             "cis": "CIS Controls", "veris": "VERIS", "kev": "CISA KEV"}


def pai(t: str) -> str:
    return t.upper().split(".")[0]


def frase(texto: str, n: int = 320) -> str:
    texto = re.sub(r"\(Citation:[^)]*\)", "", texto or "")
    texto = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", texto)
    texto = re.sub(r"</?code>|`", "", texto)
    texto = re.sub(r"\s+", " ", texto).strip()
    if len(texto) <= n:
        return texto
    corte = texto[:n].rsplit(". ", 1)[0]
    return (corte if len(corte) > n // 3 else texto[:n].rsplit(" ", 1)[0]) + ("." if not corte.endswith(".") else "") + " …"


def sha(arq: Path) -> str:
    return hashlib.sha256(arq.read_bytes()).hexdigest()


# ------------------------------------------------------------------ ATT&CK
def ler_attack(arq: Path):
    d = json.loads(arq.read_text(encoding="utf-8"))
    vivo = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
    obj = {o["id"]: o for o in d["objects"] if vivo(o)}
    ext = lambda o: next((r.get("external_id", "") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")
    tec = {}
    for o in obj.values():
        if o["type"] == "attack-pattern" and ext(o):
            t = ext(o)
            tec[t] = {"nome": o["name"], "taticas": [k["phase_name"] for k in o.get("kill_chain_phases", [])],
                      "plataformas": o.get("x_mitre_platforms", []), "descricao": frase(o.get("description", ""))}
    mit, det = defaultdict(dict), defaultdict(list)
    for r in obj.values():
        if r["type"] != "relationship" or r["source_ref"] not in obj or r["target_ref"] not in obj:
            continue
        a, b = obj[r["source_ref"]], obj[r["target_ref"]]
        if b["type"] != "attack-pattern" or not ext(b):
            continue
        t = pai(ext(b))
        if r["relationship_type"] == "mitigates" and a["type"] == "course-of-action":
            mit[t][ext(a)] = a["name"]
        elif r["relationship_type"] == "detects" and a["type"] == "x-mitre-detection-strategy":
            analiticos = []
            for ref in a.get("x_mitre_analytic_refs", []):
                an = obj.get(ref)
                if not an:
                    continue
                fontes = an.get("x_mitre_log_source_references") or []
                if isinstance(fontes, str):
                    fontes = []
                analiticos.append({"id": ext(an), "plataformas": an.get("x_mitre_platforms", []), "descricao": frase(an.get("description", ""), 400),
                                   "logs": sorted({f"{f.get('name','')} {f.get('channel','')}".strip() for f in fontes})[:6],
                                   "componentes": sorted({obj[f["x_mitre_data_component_ref"]]["name"] for f in fontes
                                                          if f.get("x_mitre_data_component_ref") in obj})})
            det[t].append({"id": ext(a), "nome": a["name"], "tecnica": ext(b), "analiticos": analiticos})
    return tec, mit, det


# ------------------------------------------------------------------ Sigma
def conversores():
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.splunk import SplunkBackend
    from sigma.pipelines.elasticsearch.windows import ecs_windows
    from sigma.pipelines.azuremonitor import azure_monitor_pipeline
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
    from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
    from sigma.pipelines.splunk import splunk_windows_pipeline
    kql = {"kql": [lambda: KustoBackend(microsoft_xdr_pipeline())],
           "sentinel": [lambda: KustoBackend(sentinel_asim_pipeline()), lambda: KustoBackend(azure_monitor_pipeline())]}
    return {"windows": {"splunk": [lambda: SplunkBackend(splunk_windows_pipeline())], "elastic": [lambda: LuceneBackend(ecs_windows())], **kql},
            "outro": {"splunk": [lambda: SplunkBackend()], "elastic": [lambda: LuceneBackend()], **kql}}


def wazuh_pipeline(campos: set[str]):
    """Campos do Sigma -> campos do Wazuh (decoder eventchannel). Aproximado: confira no seu índice wazuh-alerts-*."""
    from sigma.processing.conditions import LogsourceCondition
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation
    fixo = {"EventID": "data.win.system.eventID", "Channel": "data.win.system.channel", "Provider_Name": "data.win.system.providerName",
            "Computer": "agent.name", "Hostname": "agent.name"}
    mapa = {c: fixo.get(c, "data.win.eventdata." + c[0].lower() + c[1:]) for c in campos if c}
    return ProcessingPipeline(name="wazuh (aproximado)", priority=20, items=[
        ProcessingItem(identifier="wazuh_windows", transformation=FieldMappingTransformation(mapa),
                       rule_conditions=[LogsourceCondition(product="windows")])])


def campos_da_regra(det, saida: set):
    if isinstance(det, dict):
        for k, v in det.items():
            if k == "condition":
                continue
            if isinstance(v, dict):
                for c in v:
                    saida.add(c.split("|")[0])
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, dict):
                        for c in x:
                            saida.add(c.split("|")[0])


def ler_sigma(arq: Path, limite_por_tecnica: int):
    from sigma.collection import SigmaCollection
    z = zipfile.ZipFile(arq)
    nomes = sorted(n for n in z.namelist() if n.endswith(".yml") and n.split("/")[1] in {"rules", "rules-threat-hunting", "rules-emerging-threats"})
    brutas, campos_win = [], set()
    for n in nomes:
        texto = z.read(n).decode("utf-8", "replace")
        try:
            doc = yaml.safe_load(texto)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict) or doc.get("status") in {"deprecated", "unsupported"}:
            continue
        tags = [m.group(1).upper() for t in doc.get("tags", []) if (m := TID.match(str(t)))]
        if not tags:
            continue
        ls = doc.get("logsource", {}) or {}
        if ls.get("product") == "windows":
            campos_da_regra(doc.get("detection", {}), campos_win)
        brutas.append((n, texto, doc, tags))
    conv = conversores()
    from sigma.backends.elasticsearch import LuceneBackend
    wz = LuceneBackend(wazuh_pipeline(campos_win))

    regras, falhas = [], defaultdict(int)
    for i, (n, texto, doc, tags) in enumerate(brutas):
        ls = doc.get("logsource", {}) or {}
        grupo = "windows" if ls.get("product") == "windows" else "outro"
        q = {}
        try:
            col = SigmaCollection.from_yaml(texto)
        except Exception:  # noqa: BLE001
            falhas["parse"] += 1
            continue
        alvos = list(conv[grupo].items()) + ([("wazuh", [lambda: wz])] if grupo == "windows" else [])
        for nome, fabricas in alvos:
            for fab in fabricas:  # backend novo a cada regra: alguns ficam inválidos depois de um erro
                try:
                    out = fab().convert(SigmaCollection.from_yaml(texto)) if nome != "wazuh" else wz.convert(col)
                    if out and isinstance(out[0], str):
                        q[nome] = out[0]
                        break
                except Exception:  # noqa: BLE001 - regra fora do que o backend suporta
                    continue
            if nome not in q:
                falhas[nome] += 1
        if not q:
            continue
        url = "https://github.com/SigmaHQ/sigma/blob/master/" + "/".join(n.split("/")[1:])
        regras.append({"origem": n.split("/")[1], "id": doc.get("id", ""), "titulo": doc.get("title", ""), "nivel": doc.get("level", "medium"),
                       "status": doc.get("status", ""), "descricao": frase(doc.get("description", ""), 240),
                       "logsource": {k: v for k, v in ls.items() if k in {"product", "category", "service"}},
                       "tecnicas": sorted(set(tags)), "falsos_positivos": [str(x) for x in (doc.get("falsepositives") or [])][:3],
                       "autor": str(doc.get("author", ""))[:80], "url": url, "campos_genericos": grupo != "windows", "q": q})
        if (i + 1) % 500 == 0:
            print(f"  sigma {i + 1}/{len(brutas)}", file=sys.stderr, flush=True)
    # por técnica: primeiro as regras genéricas de comportamento (rules/), depois as de caça (rules-threat-hunting/),
    # por último as de ameaças específicas (CVE ou campanha); dentro de cada grupo, nível, cobertura de SIEMs e status
    ordem = {"stable": 0, "test": 1, "experimental": 2}
    grupo = {"rules": 0, "rules-threat-hunting": 1, "rules-emerging-threats": 2}
    regras.sort(key=lambda r: (grupo.get(r["origem"], 3), -NIVEL.get(r["nivel"], 2), -len(r["q"]), ordem.get(r["status"], 3), r["titulo"]))
    por, fica = defaultdict(list), set()
    for k, r in enumerate(regras):
        for t in {pai(t) for t in r["tecnicas"]}:
            if len(por[t]) < limite_por_tecnica:
                por[t].append(k); fica.add(k)
    novo = {k: j for j, k in enumerate(sorted(fica))}
    regras = [regras[k] for k in sorted(fica)]
    por = {t: [novo[k] for k in ks] for t, ks in por.items()}
    return regras, por, dict(falhas), len(brutas)


# ------------------------------------------------------------------ CTID
def ler_ctid(arq: Path):
    z = zipfile.ZipFile(arq)
    out, versoes, kev = defaultdict(list), {}, defaultdict(set)
    for fw in CTID_ULTIMO:
        cands = [n for n in z.namelist() if n.endswith("-enterprise.json") and f"/mappings/{fw}/attack-" in n]
        if not cands:
            continue
        ver = lambda n: tuple(int(x) for x in re.search(r"attack-(\d+)\.(\d+)", n).groups())
        melhor = max(cands, key=lambda n: (ver(n), n))
        d = json.loads(z.read(melhor))
        versoes[fw] = {"arquivo": melhor.split("/")[-1], "attack": d["metadata"].get("attack_version")}
        vistos = set()
        for m in d.get("mapping_objects", []):
            t = m.get("attack_object_id") or ""
            if not t.startswith("T") or m.get("status") not in (None, "complete"):
                continue
            if fw == "kev" and re.match(r"CVE-\d{4}-\d+$", m.get("capability_id") or ""):
                kev[m["capability_id"]].add(t)
            item = (CTID_NOME[fw], (m.get("capability_description") or m.get("capability_id") or "")[:90],
                    m.get("score_category") or m.get("mapping_type") or "", m.get("score_value") or "")
            if (pai(t), item) in vistos:
                continue
            vistos.add((pai(t), item)); out[pai(t)].append(list(item))
    return dict(out), versoes, {c: sorted(ts) for c, ts in sorted(kev.items())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--attack", type=Path, default=RAIZ / "treino" / "dados" / "enterprise-attack.json")
    ap.add_argument("--sigma", type=Path, required=True, help="zip do SigmaHQ (github.com/SigmaHQ/sigma/archive/refs/heads/master.zip)")
    ap.add_argument("--curupira", type=Path, required=True, help="curupira/data/intel/techniques.json.gz")
    ap.add_argument("--ctid", type=Path, required=True, help="zip do mappings-explorer (CTID)")
    ap.add_argument("--regras-por-tecnica", type=int, default=12)
    ap.add_argument("--saida", type=Path, default=RAIZ / "modelo" / "conhecimento.json.gz")
    a = ap.parse_args()

    tec, mit, det = ler_attack(a.attack)
    print(f"ATT&CK: {len(tec)} técnicas", file=sys.stderr)
    cur = json.load(gzip.open(a.curupira))
    regras, por_regra, falhas, lidas = ler_sigma(a.sigma, a.regras_por_tecnica)
    print(f"Sigma: {lidas} regras com tag ATT&CK, {len(regras)} no pacote, falhas por backend {falhas}", file=sys.stderr)
    ctid, versoes, kev = ler_ctid(a.ctid)

    def d3(s):
        m = re.match(r"(D3-\w+) (.+?) \((\w+)\)$", s)
        return {"id": m.group(1), "nome": m.group(2), "tatica": m.group(3)} if m else {"id": "", "nome": s, "tatica": ""}

    def ra(s):
        m = re.match(r"(RA\d+) (.+?) \[(\w+)\]$", s)
        return {"id": m.group(1), "nome": m.group(2), "estagio": m.group(3)} if m else {"id": "", "nome": s, "estagio": ""}

    tecnicas = {}
    for t, v in tec.items():
        if "." in t:
            continue
        c = cur.get(t, {})
        subs = [s for s in tec if s.startswith(t + ".")]
        # o que o Curupira tem nas sub-técnicas também vale para o pai (o modelo só aponta o pai)
        junta = lambda k: sorted({x for s in [t, *subs] for x in cur.get(s, {}).get(k, [])})
        tecnicas[t] = {**v, "subtecnicas": {s: tec[s]["nome"] for s in sorted(subs)},
                       "mitigacoes": [[k, n] for k, n in sorted(mit.get(t, {}).items())],
                       "deteccao": det.get(t, [])[:4],
                       "d3fend": [d3(x) for x in junta("d3fend")],
                       "react": [ra(x) for x in junta("react")],
                       "componentes": junta("data_components"), "logs": junta("log_sources"), "asr": junta("asr"),
                       "regras": por_regra.get(t, []), "ctid": ctid.get(t, [])[:40],
                       "regras_publicas": c.get("public_rules", 0)}
    pacote = {"versao": 1, "gerado": date.today().isoformat(),
              "fontes": {"attack": {"arquivo": a.attack.name, "sha256": sha(a.attack)},
                         "sigma": {"arquivo": a.sigma.name, "sha256": sha(a.sigma), "licenca": "Detection Rule License 1.1",
                                   "regras_com_tag": lidas, "no_pacote": len(regras)},
                         "curupira": {"arquivo": a.curupira.name, "sha256": sha(a.curupira)},
                         "ctid": {"arquivo": a.ctid.name, "sha256": sha(a.ctid), "licenca": "Apache-2.0", "mapeamentos": versoes}},
              "backends": {"splunk": "Splunk SPL (pipeline Windows do pySigma)", "elastic": "Elastic/OpenSearch Lucene (ECS Windows)",
                           "kql": "Microsoft Defender XDR KQL (advanced hunting)", "sentinel": "Microsoft Sentinel KQL (ASIM ou Azure Monitor)", "wazuh": "Wazuh / OpenSearch Lucene (campos data.win.*, aproximado)"},
              "tecnicas": tecnicas, "regras": regras, "kev": kev}
    bruto = json.dumps(pacote, ensure_ascii=False, separators=(",", ":")).encode()
    a.saida.parent.mkdir(exist_ok=True)
    with gzip.GzipFile(a.saida, "wb", mtime=0, compresslevel=9) as fh:
        fh.write(bruto)
    print(f"{a.saida}: {len(tecnicas)} técnicas, {len(regras)} regras, {len(kev)} CVEs do KEV, {len(bruto)/1e6:.1f} MB → {a.saida.stat().st_size/1e6:.2f} MB gz", file=sys.stderr)


if __name__ == "__main__":
    main()
