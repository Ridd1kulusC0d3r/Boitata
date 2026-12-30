"""Grava uma gravação REAL da validação (OTRF, MIT) já no formato de alerta do Wazuh, para o README e os testes.

    python wazuh/treino/exemplo.py otrf:cmd_psexec_lsa_secrets_dump

Os eventos são do laboratório do OTRF, convertidos (não passaram por um manager Wazuh: `rule` é só um marcador).
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

AQUI = Path(__file__).resolve().parent
sys.path[:0] = [str(AQUI), str(AQUI.parent)]

import fontes  # noqa: E402
from converter import converter  # noqa: E402

DESTINO = AQUI.parent / "exemplos"


def main():
    alvo = sys.argv[1]
    lado = {x["id"]: x["lado"] for x in json.load(open(AQUI / "saida" / "rotulos.json", encoding="utf-8"))["datasets"]}
    if lado.get(alvo) != "validacao":
        sys.exit(f"{alvo} não está na validação ({lado.get(alvo)})")
    d = next(x for x in fontes.otrf() if x["id"] == alvo)
    DESTINO.mkdir(exist_ok=True)
    alertas = sorted((converter(e) for e in d["eventos"]), key=lambda a: a["timestamp"])
    with gzip.open(DESTINO / "otrf_validacao.ndjson.gz", "wt", encoding="utf-8", compresslevel=9) as f:
        for a in alertas:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
    json.dump({"dataset": alvo, "titulo": d["titulo"], "tecnicas": d["tecnicas"], "eventos": len(alertas), "arquivo_original": d["arquivo"],
               "fonte": "OTRF Security-Datasets (https://github.com/OTRF/Security-Datasets), licença MIT",
               "aviso": "Eventos reais de laboratório convertidos para o formato do Wazuh; o bloco rule é um marcador, não uma regra disparada."},
              open(DESTINO / "otrf_validacao.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"{len(alertas)} alertas -> {DESTINO / 'otrf_validacao.ndjson.gz'}")


if __name__ == "__main__":
    main()
