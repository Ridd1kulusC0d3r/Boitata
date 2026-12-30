"""Baixa as fontes, converte para alerta do Wazuh, serializa, rotula e separa treino/validação POR GRAVAÇÃO.

    python wazuh/treino/preparar.py              # OTRF + Splunk attack_data
    python wazuh/treino/preparar.py --sem-splunk

Saída em wazuh/treino/saida/: eventos.jsonl.gz (um registro por assinatura única de cada gravação, com contagem),
fontes.json (URLs, SHA-256, licenças) e rotulos.json (resumo).

Separação: cada gravação inteira (dataset) cai no treino ou na validação, nunca nos dois. Para cada técnica com >= 2
gravações, ~1/4 delas (pelo menos 1) vai para a validação, escolhidas pelo hash do nome (estável). Técnicas com uma
gravação só ficam no treino e não entram na métrica.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import pickle
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

AQUI = Path(__file__).resolve().parent
sys.path[:0] = [str(AQUI), str(AQUI.parent)]

import fontes  # noqa: E402
from converter import converter, de_xml  # noqa: E402
from rotular import resumo, rotular  # noqa: E402
from serializar import serializar  # noqa: E402

SAIDA = AQUI / "saida"
MAX_EVENTOS = 60000  # por gravação (algumas têm 80 mil eventos de ruído)


def _hash(s: str) -> int:
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16)


def compactar(d: dict) -> dict:
    d["textos"] = [serializar(x) for x in d["alertas"]]
    d["alertas"] = [enxuto(x) for x in d["alertas"]]
    return d


def carregar_otrf():
    for d in fontes.otrf():
        if "windows" not in d["plataforma"] or not d["tecnicas"]:
            continue
        alertas = []
        for e in d["eventos"][:MAX_EVENTOS]:
            try:
                alertas.append(converter(e))
            except (ValueError, TypeError, AttributeError):
                pass
        if alertas:
            yield {k: d[k] for k in ("id", "titulo", "tecnicas", "arquivo", "fonte")} | {"grupo": d["id"], "alertas": alertas}


def carregar_splunk(por_tecnica: int):
    """Logs de Windows (XML) do attack_data, no máximo `por_tecnica` arquivos por técnica, menores primeiro."""
    conta = Counter()
    itens = sorted(fontes.splunk_indice(), key=lambda x: (x["tecnica"], _hash(x["caminho"])))
    usados = []
    for item in itens:
        if conta[item["tecnica"]] >= por_tecnica:
            continue
        try:
            xmls = fontes.splunk_eventos(item)
        except Exception as exc:  # noqa: BLE001 - um arquivo quebrado não para o resto
            print(f"  splunk: {item['caminho']}: {type(exc).__name__}: {exc}", flush=True)
            continue
        alertas = [x for x in (de_xml(t) for t in xmls[:MAX_EVENTOS]) if x]
        if not alertas:
            continue
        conta[item["tecnica"]] += 1
        usados.append({k: item[k] for k in ("caminho", "sha256", "bytes")})
        yield {"id": "splunk:" + item["caminho"].split("attack_techniques/")[-1].rsplit(".", 1)[0], "grupo": item["grupo"],
               "titulo": item["titulo"], "tecnicas": [item["tecnica"]], "arquivo": item["caminho"], "fonte": "splunk", "alertas": alertas}
    carregar_splunk.usados = usados


CAMPOS_LINHAGEM = ("processGuid", "parentProcessGuid", "sourceProcessGuid", "sourceProcessGUID", "processId", "newProcessId",
                   "parentProcessId", "sourceProcessId", "image", "newProcessName", "parentImage", "parentProcessName")


def enxuto(a: dict) -> dict:
    """Só o que a rotulagem por linhagem precisa (economiza memória: são milhões de eventos)."""
    w = (a.get("data") or {}).get("win") or {}
    s, e = w.get("system") or {}, w.get("eventdata") or {}
    return {"timestamp": a.get("timestamp", ""), "data": {"win": {"system": {k: s[k] for k in ("computer", "processID") if k in s},
                                                                  "eventdata": {k: e[k] for k in CAMPOS_LINHAGEM if k in e}}}}


def separar(datasets) -> dict[str, str]:
    """Grupo = gravação (OTRF) ou diretório do attack_data (os arquivos de Sysmon e Security da mesma sessão)."""
    por_tec, grupos = defaultdict(set), defaultdict(list)
    for d in datasets:
        por_tec[tuple(d["tecnicas"])].add(d["grupo"])
        grupos[d["grupo"]].append(d["id"])
    lado_grupo = {}
    for tecs, gs in por_tec.items():
        gs = sorted(gs, key=_hash)
        n_val = len(gs) // 4 if len(gs) >= 4 else (1 if len(gs) >= 2 else 0)
        if len(tecs) > 1:
            n_val = 0 if len(gs) < 3 else n_val  # gravações compostas: só validação se houver várias
        for i, g in enumerate(gs):
            lado_grupo.setdefault(g, "validacao" if i < n_val else "treino")
    return {i: lado_grupo[g] for g, ids in grupos.items() for i in ids}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sem-splunk", action="store_true")
    ap.add_argument("--splunk-por-tecnica", type=int, default=12)
    ap.add_argument("--do-cache", action="store_true", help="reusa saida/compacto.pkl (só refaz rótulos e separação)")
    a = ap.parse_args()
    SAIDA.mkdir(exist_ok=True)
    fontes.DADOS.mkdir(exist_ok=True)

    if a.do_cache:
        info, datasets = pickle.load(open(SAIDA / "compacto.pkl", "rb"))
    else:
        info = {"otrf": {"url": fontes.OTRF_URL, "licenca": "MIT", "licenca_url": fontes.OTRF_LICENCA}}
        fontes.baixar(fontes.OTRF_URL, fontes.DADOS / "otrf.zip")
        info["otrf"]["sha256"] = fontes.sha256(fontes.DADOS / "otrf.zip")
        datasets = [compactar(d) for d in carregar_otrf()]
        print(f"OTRF: {len(datasets)} gravações", flush=True)
        if not a.sem_splunk:
            repo = fontes.splunk_repo()
            commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
            info["splunk"] = {"url": fontes.SPLUNK_GIT, "commit": commit, "licenca": "Apache-2.0", "licenca_url": fontes.SPLUNK_LICENCA, "lfs": fontes.SPLUNK_LFS}
            sp = [compactar(d) for d in carregar_splunk(a.splunk_por_tecnica)]
            print(f"Splunk attack_data: {len(sp)} arquivos", flush=True)
            datasets += sp
            info["splunk"]["arquivos"] = carregar_splunk.usados
        pickle.dump((info, datasets), open(SAIDA / "compacto.pkl", "wb"), protocol=pickle.HIGHEST_PROTOCOL)
    rotulos, amb = rotular(datasets)
    lado = separar(datasets)
    total, linhas = Counter(), 0
    por_dataset = []
    with gzip.open(SAIDA / "eventos.jsonl.gz", "wt", encoding="utf-8") as f:
        for d, rot in zip(datasets, rotulos):
            r = resumo(rot)
            total.update(r)
            por_dataset.append({"id": d["id"], "fonte": d["fonte"], "tecnicas": d["tecnicas"], "lado": lado[d["id"]], "eventos": len(rot), "rotulos": dict(r)})
            unicos = Counter()
            for texto, rotulo in zip(d["textos"], rot):
                unicos[(texto, rotulo)] += 1
            for (texto, rotulo), n in unicos.items():
                f.write(json.dumps({"dataset": d["id"], "grupo": d["grupo"], "fonte": d["fonte"], "lado": lado[d["id"]], "tecnicas": d["tecnicas"],
                                    "texto": texto, "rotulo": rotulo, "n": n}, ensure_ascii=False) + "\n")
                linhas += 1
            print(f"  {d['id'][:60]:60s} {lado[d['id']]:9s} {','.join(d['tecnicas'])[:30]:30s} {dict(r)}", flush=True)
    json.dump(info, open(SAIDA / "fontes.json", "w"), indent=1)
    json.dump({"total": dict(total), "ambiente": len(amb), "datasets": por_dataset}, open(SAIDA / "rotulos.json", "w"), indent=1, ensure_ascii=False)
    print(f"{linhas:,} assinaturas únicas por gravação · {dict(total)}")


if __name__ == "__main__":
    main()
