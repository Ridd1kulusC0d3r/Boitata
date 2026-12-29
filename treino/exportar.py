"""Leva o modelo treinado para fora do JAX: pesos em int8 (uma escala por linha) e um JSON com o resto.

Também mede quanto a compressão custou e guarda notas de referência para os testes do NumPy e do JavaScript.
Base: treino/exportar.py do Machadinho (MIT, Matheus Mandelli).
"""
import hashlib
import json
import pickle
from datetime import date
from pathlib import Path

import jax
import jax.numpy as jnp
import numpy as np

from bpe import Tokenizador
from corpus import PASTA, URL, carregar
from modelo import Config, aplicar, classificar, perda
from treinar import rotulados

AQUI = Path(__file__).parent
MODELO = AQUI.parent / "modelo"
FRASE = "The actor used PowerShell to download and execute a second-stage payload from a remote server."


def main():
    d = pickle.load(open(AQUI / "saida" / "final.pkl", "rb"))
    cfg, p = Config(**d["config"]), d["p"]
    tok = Tokenizador.abrir(AQUI / "saida" / "tokenizador.json")
    historia = json.load(open(AQUI / "saida" / "historia.json"))
    medidas = json.load(open(AQUI / "saida" / "medidas.json", encoding="utf-8")) if (AQUI / "saida" / "medidas.json").exists() else {}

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

    _, valida, _, rot_v, meta = carregar()
    dv = np.array(tok.codificar(valida), np.int32); T = cfg.contexto + 1
    blocos = dv[: len(dv) // T * T].reshape(-1, T)
    f = jax.jit(lambda p, ids: perda(p, ids, cfg))
    g = jax.jit(lambda p, ids, n: classificar(p, ids, n, cfg))
    cv = rotulados(tok, [{**r, "texto": r["original"]} for r in rot_v], meta["classes"], cfg.contexto)  # como chega um relatório

    def mede(p):
        lm = float(np.mean([f(p, blocos[k:k + 64]) for k in range(0, len(blocos) - 63, 64)]))
        s = np.concatenate([np.asarray(g(p, cv[0][k:k + 256], cv[1][k:k + 256])) for k in range(0, len(cv[0]), 256)])
        return lm, float((s.argmax(1) == cv[2]).mean())
    antes, depois = mede(p), mede(pq)
    print(f"validação: float32 texto {antes[0]:.4f} top1 {antes[1]:.4f} | int8 texto {depois[0]:.4f} top1 {depois[1]:.4f} | {inicio/1e6:.2f} MB")

    ids = tok.codificar(FRASE)
    tudo = np.asarray(aplicar(pq, jnp.array([ids]), cfg))[0]
    notas = tudo[-1]
    logp = np.asarray(jax.nn.log_softmax(jnp.array(tudo[:-1]), -1))
    surpresa = float(-logp[np.arange(len(ids) - 1), ids[1:]].mean())
    x = np.zeros((1, cfg.contexto), np.int32); x[0, :len(ids)] = ids
    cls = np.asarray(g(pq, jnp.array(x), jnp.array([len(ids)])))[0]
    json.dump({"frase": FRASE, "ids": ids, "notas": [round(float(v), 5) for v in notas], "cls": [round(float(v), 5) for v in cls], "surpresa": round(surpresa, 6)},
              open(AQUI.parent / "testes" / "referencia.json", "w"), ensure_ascii=False)

    bruto = (PASTA / "enterprise-attack.json").read_bytes()
    info = {"config": cfg.dict(), "bytes": inicio, "parametros": historia["parametros"], "fichas_treino": historia["fichas_treino"],
            "frases_treino": historia["frases_treino"], "frases_validacao": historia["frases_validacao"], "passos": d["passo"],
            "validacao": {"float32": {"texto": round(antes[0], 4), "top1": round(antes[1], 4)}, "int8": {"texto": round(depois[0], 4), "top1": round(depois[1], 4)}},
            "fonte": {"url": URL, "sha256": hashlib.sha256(bruto).hexdigest(), "exportado": date.today().isoformat()},
            "surpresa_limite": medidas.get("surpresa", {}).get("limite_p95", 99.0),
            "classes": meta["classes"], "tecnicas": meta["tecnicas"], "medidas": medidas, "mapa": mapa, "vocab": tok.vocab, "fusoes": tok.fusoes}
    json.dump(info, open(MODELO / "modelo.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    main()
