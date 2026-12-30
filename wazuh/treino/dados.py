"""Carrega saida/eventos.jsonl.gz (de preparar.py) para o treino: classes, exemplos rotulados e texto para a surpresa."""
from __future__ import annotations

import gzip
import json
import sys
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from serializar import mascarar_tecnica  # noqa: E402

AQUI = Path(__file__).resolve().parent
SAIDA = AQUI / "saida"
DADOS = AQUI / "dados"
ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
MINIMO = 15  # assinaturas únicas de treino para uma técnica virar classe
NORMAL = "normal"


def registros():
    """Textos de eventos.jsonl.gz com o ID de técnica mascarado (o mesmo que serializar.limpar faz em produção)."""
    with gzip.open(SAIDA / "eventos.jsonl.gz", "rt", encoding="utf-8") as f:
        for linha in f:
            r = json.loads(linha)
            r["texto"] = mascarar_tecnica(r["texto"])
            yield r


def attack() -> dict:
    """Nome e táticas de cada técnica pai do ATT&CK Enterprise (STIX 2.1)."""
    arq = DADOS / "enterprise-attack.json"
    if not arq.exists():
        DADOS.mkdir(exist_ok=True)
        urllib.request.urlretrieve(ATTACK_URL, arq)
    objs = json.load(open(arq, encoding="utf-8"))["objects"]
    tid = lambda o: next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")  # noqa: E731
    por_id = {o["id"]: o for o in objs}
    out, revogadas = {}, {}
    for o in objs:
        if o.get("type") != "attack-pattern" or o.get("x_mitre_deprecated") or o.get("x_mitre_is_subtechnique") or not tid(o):
            continue
        d = {"nome": o.get("name", ""), "taticas": [p["phase_name"] for p in o.get("kill_chain_phases", [])]}
        (revogadas if o.get("revoked") else out)[o["id"]] = d
    # técnicas revogadas continuam nos rótulos dos conjuntos públicos (ex.: T1562): nome antigo + quem a substituiu
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by" and o["source_ref"] in revogadas:
            novo = por_id.get(o["target_ref"]) or {}
            d = revogadas[o["source_ref"]]
            d["nome"] += f" (revogada; hoje {tid(novo)} {novo.get('name', '')})"
            d["taticas"] = [p["phase_name"] for p in novo.get("kill_chain_phases", [])] or d["taticas"]
    final = {tid(por_id[k]): v for k, v in revogadas.items()}
    final.update({tid(por_id[k]): v for k, v in out.items()})
    return final


def carregar():
    """-> (treino_rot, valida_rot, textos_lm_treino, textos_lm_validacao, meta).

    treino_rot / valida_rot: listas de (texto, classe, n, grupo) com classe em meta["classes"] (0 = normal)."""
    rs = list(registros())
    conta = Counter(r["rotulo"] for r in rs if r["lado"] == "treino" and r["rotulo"] and r["rotulo"] != NORMAL)
    tecnicas = sorted(t for t, n in conta.items() if n >= MINIMO)
    classes = [NORMAL] + tecnicas
    idx = {c: i for i, c in enumerate(classes)}
    tr, va, lm_t, lm_v = [], [], [], []
    for r in rs:
        alvo = (tr, lm_t) if r["lado"] == "treino" else (va, lm_v)
        alvo[1].append(r["texto"])
        if r["rotulo"] in idx:
            alvo[0].append((r["texto"], idx[r["rotulo"]], r["n"], r["grupo"]))
    nomes = attack()
    meta = {"classes": classes, "tecnicas": {t: nomes.get(t, {"nome": t, "taticas": []}) for t in tecnicas},
            "treino_por_classe": {c: sum(1 for x in tr if x[1] == i) for c, i in idx.items()},
            "validacao_por_classe": {c: sum(1 for x in va if x[1] == i) for c, i in idx.items()}}
    return tr, va, lm_t, lm_v, meta


def grupos_validacao():
    """Cada gravação de validação inteira, com a técnica dos metadados (verdade de base, não rótulo fraco)."""
    g = defaultdict(lambda: {"tecnicas": None, "eventos": []})
    for r in registros():
        if r["lado"] != "validacao":
            continue
        x = g[r["grupo"]]
        x["tecnicas"] = sorted(set(x["tecnicas"] or []) | set(r["tecnicas"]))
        x["eventos"].append((r["texto"], r["rotulo"], r["n"], r["dataset"]))
    return dict(g)
