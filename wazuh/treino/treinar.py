"""Treina o Boitatá Wazuh na CPU: o mesmo GPT minúsculo do Boitatá, agora lendo eventos do Wazuh serializados.

    python wazuh/treino/treinar.py --passos 4000
    python wazuh/treino/treinar.py --passos 4000 --retomar     # continua de saida/final.pkl

A cada passo entram dois lotes: eventos rotulados (perda de classe + perda de texto) e eventos quaisquer do treino
(só perda de texto, que vira a "surpresa"). A rede, o tokenizador e o AdamW são os do Boitatá (treino/ na raiz do
repositório), que por sua vez vêm do Machadinho (MIT, Matheus Mandelli).

Amostragem: 30% do lote rotulado é `normal`, o resto são técnicas sorteadas com peso proporcional à raiz da contagem,
para as técnicas raras não sumirem atrás de T1059.
"""
from __future__ import annotations

import argparse
import json
import pickle
import random
import sys
import time
from pathlib import Path

import jax
import jax.numpy as jnp
import numpy as np

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parent.parent
sys.path[:0] = [str(AQUI), str(RAIZ / "treino")]

from bpe import Tokenizador, treinar as treinar_bpe  # noqa: E402  (do Boitatá)
from dados import carregar  # noqa: E402
from modelo import Config, corpo, criar  # noqa: E402  (do Boitatá)

SAIDA = AQUI / "saida"
CFG = dict(vocab=2048, contexto=128, camadas=4, cabecas=6, largura=192)
PARTE_NORMAL = 0.30


def codificar(tok, textos, T):
    ids = np.zeros((len(textos), T), np.int32)
    n = np.zeros(len(textos), np.int32)
    for i, t in enumerate(textos):
        f = tok.codificar(t)[:T] or [0]
        ids[i, :len(f)] = f
        n[i] = len(f)
    return ids, n


def notas_e_lm(p, ids, n, cfg, chave=None, solta=0.0):
    """-> (notas de classe (B, C), perda de texto média por evento (B,)). Mesmo corpo para as duas cabeças."""
    h = corpo(p, ids, cfg, chave, solta)
    T = ids.shape[1]
    m = (jnp.arange(T)[None, :] < n[:, None]).astype(h.dtype)
    media = (h * m[..., None]).sum(1) / jnp.maximum(m.sum(1, keepdims=True), 1)
    notas = media @ p["cls"].T + p["clsb"]
    logp = jax.nn.log_softmax(h[:, :-1] @ p["ficha"].T, -1)
    nll = -jnp.take_along_axis(logp, ids[:, 1:, None], -1)[..., 0]
    mm = m[:, 1:]
    lm = (nll * mm).sum(1) / jnp.maximum(mm.sum(1), 1)
    return notas, lm


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--passos", type=int, default=4000)
    a.add_argument("--lote", type=int, default=32)
    a.add_argument("--lr", type=float, default=1.5e-3)
    a.add_argument("--peso", type=float, default=1.0, help="peso da perda de classificação")
    a.add_argument("--solta", type=float, default=0.1)
    a.add_argument("--cada", type=int, default=250, help="valida e salva a cada N passos")
    a.add_argument("--retomar", action="store_true", help="continua de saida/final.pkl (pesos, AdamW e passo)")
    a = a.parse_args()
    SAIDA.mkdir(exist_ok=True)

    tr, va, lm_t, lm_v, meta = carregar()
    cfg = Config(classes=len(meta["classes"]), **CFG)
    if (SAIDA / "tokenizador.json").exists():
        tok = Tokenizador.abrir(SAIDA / "tokenizador.json")
    else:
        amostra = random.Random(1).sample(lm_t, min(len(lm_t), 60000))
        tok = Tokenizador(*treinar_bpe("\n".join(amostra), cfg.vocab)); tok.salvar(SAIDA / "tokenizador.json")
    json.dump(meta, open(SAIDA / "meta.json", "w"), ensure_ascii=False, indent=1)
    T = cfg.contexto
    ct = codificar(tok, [x[0] for x in tr], T); yt = np.array([x[1] for x in tr], np.int32)
    # validação durante o treino: todos os eventos de ataque + até 6 mil normais (a medida completa fica para medir.py)
    sel = [i for i, x in enumerate(va) if x[1] > 0]
    sel += random.Random(2).sample([i for i, x in enumerate(va) if x[1] == 0], min(6000, sum(1 for x in va if x[1] == 0)))
    cv = codificar(tok, [va[i][0] for i in sel], T); yv = np.array([va[i][1] for i in sel], np.int32)
    lt = codificar(tok, lm_t, T)
    rv = np.random.default_rng(0).permutation(len(lm_v))[:1024]
    lv = codificar(tok, [lm_v[i] for i in rv], T)
    letras = sum(len(t) for t in lm_t[:5000]) / max(1, sum(lt[1][:5000]))
    print(f"{len(tr):,} eventos rotulados de treino / {len(va):,} de validação | {len(lm_t):,} textos de treino | "
          f"{letras:.2f} letras por ficha | {cfg.classes} classes", flush=True)

    por_classe = [np.flatnonzero(yt == c) for c in range(cfg.classes)]
    pesos = np.array([0.0] + [np.sqrt(len(x)) for x in por_classe[1:]])
    pesos = pesos / pesos.sum() * (1 - PARTE_NORMAL)
    pesos[0] = PARTE_NORMAL

    p = criar(cfg, jax.random.PRNGKey(1560))
    total = sum(x.size for x in jax.tree.leaves(p))
    print(f"{total:,} parâmetros", flush=True)

    quente = 200
    def ritmo(i):
        return jnp.where(i < quente, a.lr * (i + 1) / quente,
                         a.lr * (0.05 + 0.95 * 0.5 * (1 + jnp.cos(jnp.pi * jnp.clip((i - quente) / (a.passos - quente), 0, 1)))))

    def junta(p, cid, cn, cy, lid, ln, chave, suave=0.05):
        k1, k2 = jax.random.split(chave)
        notas, lm1 = notas_e_lm(p, cid, cn, cfg, k1, a.solta)
        _, lm2 = notas_e_lm(p, lid, ln, cfg, k2, a.solta)
        logp = jax.nn.log_softmax(notas, -1)
        alvo = jax.nn.one_hot(cy, cfg.classes) * (1 - suave) + suave / cfg.classes
        cl = -(alvo * logp).sum(-1).mean()
        lm = 0.5 * (lm1.mean() + lm2.mean())
        return lm + a.peso * cl, (lm, cl)

    @jax.jit
    def passo(p, m, v, i, cid, cn, cy, lid, ln, chave):  # AdamW escrito à mão (o mesmo do Boitatá)
        (_, (lm, cl)), g = jax.value_and_grad(junta, has_aux=True)(p, cid, cn, cy, lid, ln, chave)
        tam = jnp.sqrt(sum((x ** 2).sum() for x in jax.tree.leaves(g)))
        g = jax.tree.map(lambda x: x * jnp.minimum(1.0, 1.0 / (tam + 1e-6)), g)
        m = jax.tree.map(lambda m, g: 0.9 * m + 0.1 * g, m, g)
        v = jax.tree.map(lambda v, g: 0.98 * v + 0.02 * g * g, v, g)
        lr, t = ritmo(i), i + 1
        def atualiza(x, m, v):
            decai = 0.05 if x.ndim > 1 else 0.0
            return x - lr * (m / (1 - 0.9 ** t) / (jnp.sqrt(v / (1 - 0.98 ** t)) + 1e-8) + decai * x)
        return jax.tree.map(atualiza, p, m, v), m, v, lm, cl

    avalia = jax.jit(lambda p, ids, n: notas_e_lm(p, ids, n, cfg))

    def validar(p):
        lm = float(np.mean(np.concatenate([np.asarray(avalia(p, lv[0][k:k + 128], lv[1][k:k + 128])[1]) for k in range(0, len(lv[0]), 128)])))
        s = np.concatenate([np.asarray(avalia(p, cv[0][k:k + 256], cv[1][k:k + 256])[0]) for k in range(0, len(cv[0]), 256)])
        pred = s.argmax(1)
        ataque = yv > 0
        top1 = float((pred[ataque] == yv[ataque]).mean()) if ataque.any() else 0.0
        fp = float((pred[~ataque] > 0).mean()) if (~ataque).any() else 0.0
        return lm, top1, fp

    m = jax.tree.map(jnp.zeros_like, p); v = jax.tree.map(jnp.zeros_like, p)
    historia, inicio, soma, comeco = [], time.time(), [], 0
    if a.retomar:
        d = pickle.load(open(SAIDA / "final.pkl", "rb"))
        p, m, v, comeco = d["p"], d["m"], d["v"], d["passo"]
        historia = [h for h in json.load(open(SAIDA / "historia.json"))["historia"] if h["passo"] <= comeco]
        inicio -= historia[-1]["min"] * 60 if historia else 0
        print(f"retomando do passo {comeco}", flush=True)
    rng, chave = np.random.default_rng(1908 + comeco), jax.random.fold_in(jax.random.PRNGKey(0), comeco)
    for i in range(comeco, a.passos):
        cls_lote = rng.choice(cfg.classes, a.lote, p=pesos)
        j = np.array([rng.choice(por_classe[c]) for c in cls_lote])
        k = rng.integers(0, len(lt[0]), a.lote)
        chave, c = jax.random.split(chave)
        p, m, v, lm, cl = passo(p, m, v, i, ct[0][j], ct[1][j], yt[j], lt[0][k], lt[1][k], c)
        soma.append((lm, cl))
        if (i + 1) % a.cada == 0 or i + 1 == a.passos:
            lv_, top1, fp = validar(p)
            lt_, cl_ = (float(np.mean([float(x[q]) for x in soma])) for q in (0, 1)); soma = []
            historia.append({"passo": i + 1, "texto_treino": round(lt_, 4), "texto_validacao": round(lv_, 4), "cls_treino": round(cl_, 4),
                             "top1_ataque": round(top1, 4), "falso_positivo": round(fp, 4), "min": round((time.time() - inicio) / 60, 1)})
            json.dump({"config": cfg.dict(), "parametros": int(total), "rotulados_treino": len(tr), "rotulados_validacao": len(va),
                       "textos_treino": len(lm_t), "historia": historia}, open(SAIDA / "historia.json", "w"), indent=1)
            print(historia[-1], flush=True)
            em = lambda t: jax.tree.map(np.asarray, t)  # noqa: E731
            pickle.dump({"config": cfg.dict(), "p": em(p), "m": em(m), "v": em(v), "passo": i + 1}, open(SAIDA / "final.pkl.tmp", "wb"))
            Path(SAIDA / "final.pkl.tmp").replace(SAIDA / "final.pkl")


if __name__ == "__main__":
    main()
