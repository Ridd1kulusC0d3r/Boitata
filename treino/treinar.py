"""Treina o Boitatá na CPU: a mesma rede aprende a continuar texto de CTI e a dizer qual técnica ATT&CK uma frase descreve.

    python treino/treinar.py --passos 4000

Base: treino/treinar.py do Machadinho (MIT, Matheus Mandelli), com AdamW escrito à mão.
A cada passo entram dois lotes: um de texto corrido (perda de próxima ficha) e um de frases rotuladas (perda de técnica).

Cada frase rotulada entra em três versões: com ACTOR no lugar do nome, com o nome original e com o nome de outro ator
qualquer do treino. Só com ACTOR, o acerto ficava em 50% (contra 73% com o marcador) quando a frase trazia um nome real de ator que ele
nunca viu, que é como um relatório chega. A validação mede nas frases com os nomes reais.
"""
import argparse
import json
import random
import pickle
import time
from pathlib import Path

import jax
import jax.numpy as jnp
import numpy as np

from bpe import Tokenizador, treinar as treinar_bpe
from corpus import carregar
from modelo import Config, classificar, criar, perda, perda_cls

AQUI = Path(__file__).parent
SAIDA = AQUI / "saida"


def rotulados(tok, rot, classes, T):
    """Frases -> (ids com enchimento, tamanho, classe)."""
    idx = {c: i for i, c in enumerate(classes)}
    ids = np.zeros((len(rot), T), np.int32); n = np.zeros(len(rot), np.int32); y = np.zeros(len(rot), np.int32)
    for i, r in enumerate(rot):
        f = tok.codificar(r["texto"])[:T]
        ids[i, :len(f)] = f; n[i] = max(len(f), 1); y[i] = idx[r["tecnica"]]
    return ids, n, y


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--passos", type=int, default=4000)
    a.add_argument("--lote", type=int, default=32)
    a.add_argument("--lr", type=float, default=1.5e-3)
    a.add_argument("--peso", type=float, default=1.0, help="peso da perda de classificação")
    a.add_argument("--solta", type=float, default=0.1)
    a.add_argument("--retomar", action="store_true", help="continua de saida/final.pkl (pesos, AdamW e passo)")
    a = a.parse_args()
    SAIDA.mkdir(exist_ok=True)

    treino, valida, rot_t, rot_v, meta = carregar()
    cfg = Config(classes=len(meta["classes"]))
    if (SAIDA / "tokenizador.json").exists():
        tok = Tokenizador.abrir(SAIDA / "tokenizador.json")
    else:
        tok = Tokenizador(*treinar_bpe(treino, cfg.vocab)); tok.salvar(SAIDA / "tokenizador.json")
    json.dump(meta, open(SAIDA / "meta.json", "w"), ensure_ascii=False)
    dt, dv = (np.array(tok.codificar(t), np.int32) for t in (treino, valida))
    sorteio, nomes = random.Random(1560), sorted({r["fonte"] for r in rot_t})
    variantes = rot_t + [{**r, "texto": r["original"]} for r in rot_t] + [{**r, "texto": r["texto"].replace("ACTOR", sorteio.choice(nomes))} for r in rot_t]
    ct, cv = rotulados(tok, variantes, meta["classes"], cfg.contexto), rotulados(tok, [{**r, "texto": r["original"]} for r in rot_v], meta["classes"], cfg.contexto)
    print(f"{len(dt):,} fichas de treino | {len(dv):,} de validação | {len(treino)/len(dt):.2f} letras por ficha | "
          f"{len(ct[0]):,} frases rotuladas / {len(cv[0]):,} | {cfg.classes} técnicas", flush=True)

    p = criar(cfg, jax.random.PRNGKey(1560))  # ano da carta de Anchieta que registra o "baetatá"
    total = sum(x.size for x in jax.tree.leaves(p))
    print(f"{total:,} parâmetros", flush=True)

    quente = 200
    def ritmo(i):
        return jnp.where(i < quente, a.lr * (i + 1) / quente,
                         a.lr * (0.05 + 0.95 * 0.5 * (1 + jnp.cos(jnp.pi * jnp.clip((i - quente) / (a.passos - quente), 0, 1)))))

    def junta(p, ids, cid, cn, cy, chave):
        k1, k2 = jax.random.split(chave)
        lm, cl = perda(p, ids, cfg, k1, a.solta), perda_cls(p, cid, cn, cy, cfg, k2, a.solta)
        return lm + a.peso * cl, (lm, cl)

    @jax.jit
    def passo(p, m, v, i, ids, cid, cn, cy, chave):  # AdamW escrito à mão
        (_, (lm, cl)), g = jax.value_and_grad(junta, has_aux=True)(p, ids, cid, cn, cy, chave)
        tam = jnp.sqrt(sum((x ** 2).sum() for x in jax.tree.leaves(g)))
        g = jax.tree.map(lambda x: x * jnp.minimum(1.0, 1.0 / (tam + 1e-6)), g)
        m = jax.tree.map(lambda m, g: 0.9 * m + 0.1 * g, m, g)
        v = jax.tree.map(lambda v, g: 0.98 * v + 0.02 * g * g, v, g)
        lr, t = ritmo(i), i + 1
        def atualiza(x, m, v):
            decai = 0.05 if x.ndim > 1 else 0.0
            return x - lr * (m / (1 - 0.9 ** t) / (jnp.sqrt(v / (1 - 0.98 ** t)) + 1e-8) + decai * x)
        return jax.tree.map(atualiza, p, m, v), m, v, lm, cl

    avalia = jax.jit(lambda p, ids: perda(p, ids, cfg))
    nota = jax.jit(lambda p, ids, n: classificar(p, ids, n, cfg))
    T = cfg.contexto + 1
    blocos_v = dv[: len(dv) // T * T].reshape(-1, T)
    blocos_v = blocos_v[np.random.default_rng(0).permutation(len(blocos_v))[:256]]

    def validar(p):
        lm = float(np.mean([avalia(p, blocos_v[k:k + 32]) for k in range(0, len(blocos_v), 32)]))
        s = np.concatenate([np.asarray(nota(p, cv[0][k:k + 256], cv[1][k:k + 256])) for k in range(0, len(cv[0]), 256)])
        ordem = np.argsort(-s, 1)
        return lm, float((ordem[:, 0] == cv[2]).mean()), float((ordem[:, :5] == cv[2][:, None]).any(1).mean())

    m = jax.tree.map(jnp.zeros_like, p); v = jax.tree.map(jnp.zeros_like, p)
    historia, inicio, soma, comeco = [], time.time(), [], 0
    if a.retomar:
        d = pickle.load(open(SAIDA / "final.pkl", "rb"))
        p, comeco = d["p"], d["passo"]
        if "m" in d:  # retratos antigos não guardavam o AdamW: recomeça os momentos do zero
            m, v = d["m"], d["v"]
        historia = [h for h in json.load(open(SAIDA / "historia.json"))["historia"] if h["passo"] <= comeco]
        inicio -= historia[-1]["min"] * 60
        print(f"retomando do passo {comeco}", flush=True)
    rng, chave = np.random.default_rng(1908 + comeco), jax.random.fold_in(jax.random.PRNGKey(0), comeco)
    for i in range(comeco, a.passos):
        ini = rng.integers(0, len(dt) - T, a.lote)
        ids = np.stack([dt[k:k + T] for k in ini])
        j = rng.integers(0, len(ct[0]), a.lote)
        chave, c = jax.random.split(chave)
        p, m, v, lm, cl = passo(p, m, v, i, ids, ct[0][j], ct[1][j], ct[2][j], c)
        soma.append((lm, cl))
        if (i + 1) % 250 == 0 or i + 1 == a.passos:
            lv, top1, top5 = validar(p)
            lt, ct_ = (float(np.mean([float(x[k]) for x in soma])) for k in (0, 1)); soma = []
            historia.append({"passo": i + 1, "texto_treino": round(lt, 4), "texto_validacao": round(lv, 4), "cls_treino": round(ct_, 4),
                             "top1": round(top1, 4), "top5": round(top5, 4), "min": round((time.time() - inicio) / 60, 1)})
            json.dump({"config": cfg.dict(), "parametros": int(total), "fichas_treino": int(len(dt)), "frases_treino": int(len(ct[0])),
                       "frases_validacao": int(len(cv[0])), "historia": historia}, open(SAIDA / "historia.json", "w"), indent=1)
            print(historia[-1], flush=True)
            em = lambda t: jax.tree.map(np.asarray, t)
            pickle.dump({"config": cfg.dict(), "p": em(p), "m": em(m), "v": em(v), "passo": i + 1}, open(SAIDA / "final.pkl", "wb"))


if __name__ == "__main__":
    main()
