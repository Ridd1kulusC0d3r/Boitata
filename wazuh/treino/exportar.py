"""Leva o Boitatá Wazuh para fora do JAX: pesos int8 (uma escala por linha) + modelo.json com o resto.

Também mede quanto a compressão custou e grava notas de referência (do JAX, com os pesos já int8) para os testes
conferirem a inferência em NumPy. Base: treino/exportar.py do Boitatá.
"""
from __future__ import annotations

import json
import pickle
import sys
from datetime import date
from pathlib import Path

import jax
import numpy as np

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parent.parent
sys.path[:0] = [str(AQUI), str(RAIZ / "treino"), str(AQUI.parent)]

from bpe import Tokenizador  # noqa: E402
from dados import carregar  # noqa: E402
from modelo import Config  # noqa: E402
from treinar import codificar, notas_e_lm  # noqa: E402

MODELO = AQUI.parent / "modelo"
TESTES = AQUI.parent / "testes"
SAIDA = AQUI / "saida"
FRASES = [
    "sysmon 1 | img c:\\windows\\system32\\rundll32.exe | cmd \"c:\\windows\\system32\\rundll32.exe\" c:\\windows\\system32\\comsvcs.dll minidump <n> c:\\users\\u\\appdata\\local\\temp\\lsass.dmp full | par c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe",
    "sysmon 13 | img c:\\windows\\system32\\svchost.exe | reg hklm\\software\\microsoft\\windows\\currentversion\\diagnostics\\diagtrack\\heartbeats\\default\\eventdroppeddecoding | valor dword (0x00000000)",
    "sec 4688 | img c:\\windows\\system32\\schtasks.exe | cmd \"c:\\windows\\system32\\schtasks.exe\" /create /f /sc onlogon /tn updater /tr \"powershell -nop -w hidden -enc <b64>\" | par c:\\windows\\system32\\cmd.exe | quem <u>",
]


def main():
    d = pickle.load(open(SAIDA / "final.pkl", "rb"))
    cfg, p = Config(**d["config"]), d["p"]
    tok = Tokenizador.abrir(SAIDA / "tokenizador.json")
    historia = json.load(open(SAIDA / "historia.json"))
    medidas = json.load(open(SAIDA / "medidas.json", encoding="utf-8")) if (SAIDA / "medidas.json").exists() else {}
    fontes = json.load(open(SAIDA / "fontes.json"))
    rotulos = json.load(open(SAIDA / "rotulos.json", encoding="utf-8"))
    meta = json.load(open(SAIDA / "meta.json", encoding="utf-8"))

    planos = {k: p[k] for k in ("ficha", "posicao", "nfg", "nfb", "cls", "clsb")}
    for i, b in enumerate(p["blocos"]):
        planos.update({f"b{i}.{k}": v for k, v in b.items()})
    mapa, pedacos, inicio, volta = [], [], 0, {}
    for nome, w in planos.items():
        w = np.asarray(w, np.float32)
        if w.ndim == 1:
            bruto, tipo, volta[nome] = w.tobytes(), "f32", w
        else:
            escala = np.maximum(np.abs(w).max(1), 1e-9) / 127
            q = np.clip(np.round(w / escala[:, None]), -127, 127).astype(np.int8)
            bruto, tipo, volta[nome] = escala.astype(np.float32).tobytes() + q.tobytes(), "int8", (q * escala[:, None]).astype(np.float32)
        bruto += b"\0" * (-len(bruto) % 4)
        mapa.append({"nome": nome, "forma": list(w.shape), "tipo": tipo, "inicio": inicio})
        pedacos.append(bruto); inicio += len(bruto)
    MODELO.mkdir(exist_ok=True)
    (MODELO / "modelo.bin").write_bytes(b"".join(pedacos))
    pq = {k: volta[k] for k in ("ficha", "posicao", "nfg", "nfb", "cls", "clsb")}
    pq["blocos"] = [{k: volta[f"b{i}.{k}"] for k in b} for i, b in enumerate(p["blocos"])]

    # quanto a compressão custou, nos eventos rotulados da validação
    _, va, _, _, _ = carregar()
    ids, n = codificar(tok, [x[0] for x in va], cfg.contexto)
    y = np.array([x[1] for x in va])
    f = jax.jit(lambda p, ids, n: notas_e_lm(p, ids, n, cfg))

    def mede(pp):
        s, lm = zip(*[tuple(map(np.asarray, f(pp, ids[k:k + 256], n[k:k + 256]))) for k in range(0, len(ids), 256)])
        s, lm = np.concatenate(s), np.concatenate(lm)
        at = y > 0
        return float((s.argmax(1)[at] == y[at]).mean()), float((s.argmax(1)[~at] > 0).mean()), float(lm.mean())
    antes, depois = mede(p), mede(pq)
    print(f"validação: float32 top1 {antes[0]:.4f} fp {antes[1]:.4f} texto {antes[2]:.4f} | int8 top1 {depois[0]:.4f} fp {depois[1]:.4f} "
          f"texto {depois[2]:.4f} | {inicio / 1e6:.2f} MB")

    ref_ids, ref_n = codificar(tok, FRASES, cfg.contexto)
    s, lm = f(pq, ref_ids, ref_n)
    TESTES.mkdir(exist_ok=True)
    json.dump({"textos": FRASES, "ids": [tok.codificar(t)[:cfg.contexto] for t in FRASES],
               "notas": [[round(float(v), 5) for v in linha] for linha in np.asarray(s)],
               "surpresa": [round(float(v), 6) for v in np.asarray(lm)]},
              open(TESTES / "referencia.json", "w"), ensure_ascii=False)

    limite = medidas.get("surpresa", {}).get("limite_p99_normal", 99.0)
    info = {"nome": "Boitatá Wazuh", "versao": "1.0", "config": cfg.dict(), "bytes": inicio, "parametros": historia["parametros"],
            "passos": d["passo"], "exportado": date.today().isoformat(),
            "validacao": {"float32": {"top1_ataque": round(antes[0], 4), "falso_positivo": round(antes[1], 4), "texto": round(antes[2], 4)},
                          "int8": {"top1_ataque": round(depois[0], 4), "falso_positivo": round(depois[1], 4), "texto": round(depois[2], 4)}},
            "surpresa_limite": limite, "classes": meta["classes"], "tecnicas": meta["tecnicas"],
            "dados": {"treino_por_classe": meta["treino_por_classe"], "validacao_por_classe": meta["validacao_por_classe"],
                      "rotulos": rotulos["total"], "gravacoes": len(rotulos["datasets"]),
                      "gravacoes_validacao": sum(1 for x in rotulos["datasets"] if x["lado"] == "validacao")},
            "fontes": fontes, "medidas": {k: v for k, v in medidas.items() if k != "gravacoes"} |
            ({"gravacoes": {m: {k: x[k] for k in ("gravacoes", "fora_das_classes", "top1", "top3")} for m, x in medidas["gravacoes"].items()}} if "gravacoes" in medidas else {}),
            "mapa": mapa, "vocab": tok.vocab, "fusoes": tok.fusoes}
    json.dump(info, open(MODELO / "modelo.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    main()
