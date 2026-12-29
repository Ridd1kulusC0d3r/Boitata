"""Mede o Boitatá contra linhas de base honestas, no mesmo recorte de validação (atores que ele nunca viu).

Classificação (frase -> técnica):  classe mais comum · Naive Bayes de palavras · TF-IDF com centróide · Boitatá
Texto (próxima ficha):              acaso · trigramas com interpolação · Boitatá
Surpresa (detector de fora do domínio): a perda média de próxima ficha de cada frase. O limite é o percentil 95
das frases de validação (CTI de atores nunca vistos, com os nomes reais: o ACTOR do treino de classificação
surpreende a parte geradora e inflaria o limite); depois conto quantas frases de textos que não são CTI
(a GPL-3 em inglês e um texto comum em português, treino/fora_pt.txt) passam desse limite.
Mais algumas continuações de frases de CTI, para ver o que ele escreve.
"""
import json
import math
import pickle
import re
from collections import Counter, defaultdict
from pathlib import Path

import jax
import jax.numpy as jnp
import numpy as np

from bpe import Tokenizador
from corpus import carregar
from modelo import Config, aplicar, classificar, perda
from treinar import rotulados

AQUI = Path(__file__).parent
FORA = [Path("/usr/share/common-licenses/GPL-3"), AQUI / "fora_pt.txt"]
COMECOS = ["ACTOR has used", "The malware establishes persistence by", "Adversaries may abuse", "ACTOR exfiltrated data"]
palavras = lambda s: re.findall(r"[a-z0-9]+", s.lower())


def notas_topk(s, y):
    o = np.argsort(-s, 1)
    top1, top5 = float((o[:, 0] == y).mean()), float((o[:, :5] == y[:, None]).any(1).mean())
    f1 = []
    for c in np.unique(y):
        tp = ((o[:, 0] == c) & (y == c)).sum(); fp = ((o[:, 0] == c) & (y != c)).sum(); fn = ((o[:, 0] != c) & (y == c)).sum()
        f1.append(2 * tp / max(2 * tp + fp + fn, 1))
    return {"top1": round(top1, 4), "top5": round(top5, 4), "f1_macro": round(float(np.mean(f1)), 4)}


def bayes(rot_t, rot_v, classes):
    idx = {c: i for i, c in enumerate(classes)}; C = len(classes)
    voc = {w: i for i, w in enumerate(sorted({w for r in rot_t for w in palavras(r["texto"])}))}
    conta = np.ones((C, len(voc))); prior = np.zeros(C)
    for r in rot_t:
        c = idx[r["tecnica"]]; prior[c] += 1
        for w in palavras(r["texto"]): conta[c, voc[w]] += 1
    logw = np.log(conta / conta.sum(1, keepdims=True)); logp = np.log(prior / prior.sum())
    s = np.array([logp + sum(logw[:, voc[w]] for w in palavras(r["texto"]) if w in voc) for r in rot_v])
    # TF-IDF + centróide (cosseno)
    df = Counter(w for r in rot_t for w in set(palavras(r["texto"]))); N = len(rot_t)
    idf = {w: math.log(N / n) for w, n in df.items()}
    def vetor(t):
        v = np.zeros(len(voc))
        for w, n in Counter(palavras(t)).items():
            if w in voc: v[voc[w]] = (1 + math.log(n)) * idf[w]
        return v / (np.linalg.norm(v) + 1e-9)
    cen = np.zeros((C, len(voc)))
    for r in rot_t: cen[idx[r["tecnica"]]] += vetor(r["texto"])
    cen /= np.linalg.norm(cen, axis=1, keepdims=True) + 1e-9
    s2 = np.array([cen @ vetor(r["texto"]) for r in rot_v])
    return s, s2, prior


def trigramas(treino, valida, V):
    """Trigrama com interpolação; os pesos são escolhidos numa parte do próprio treino (do Machadinho)."""
    corte = len(treino) * 19 // 20
    a, ajuste = treino[:corte].astype(np.int64), treino[corte:].astype(np.int64)
    tabela = lambda ch: np.unique(ch, return_counts=True)
    def busca(tab, ch):
        k, c = tab; i = np.minimum(np.searchsorted(k, ch), len(k) - 1)
        return np.where(k[i] == ch, c[i], 0)
    uni = np.bincount(a, minlength=V)
    t2, t3 = tabela(a[:-1] * V + a[1:]), tabela((a[:-2] * V + a[1:-1]) * V + a[2:])
    def partes(x, y, z):
        p1 = (uni[z] + 1) / (uni.sum() + V)
        c2 = uni[y]; p2 = np.where(c2 > 0, busca(t2, y * V + z) / np.maximum(c2, 1), 0)
        c3 = busca(t2, x * V + y); p3 = np.where(c3 > 0, busca(t3, (x * V + y) * V + z) / np.maximum(c3, 1), 0)
        return np.stack([p1, p2, p3])
    m = partes(ajuste[:-2], ajuste[1:-1], ajuste[2:]); w = np.ones(3) / 3
    for _ in range(40):
        r = m * w[:, None]; r /= r.sum(0); w = r.mean(1)
    v = valida.astype(np.int64)
    return float(-np.log((partes(v[:-2], v[1:-1], v[2:]) * w[:, None]).sum(0)).mean())


def gerar(p, cfg, ids, n, semente, ousadia=0.7, corte=0.9):
    f = jax.jit(lambda p, x, t: aplicar(p, x, cfg)[0, t])
    rng = np.random.default_rng(semente); x = np.zeros((1, cfg.contexto), np.int32); x[0, :len(ids)] = ids; t = len(ids)
    while t < min(len(ids) + n, cfg.contexto):
        q = np.asarray(f(p, jnp.array(x), t - 1), np.float64) / ousadia; q = np.exp(q - q.max()); q /= q.sum()
        o = np.argsort(-q); k = int(np.searchsorted(np.cumsum(q[o]), corte)) + 1
        x[0, t] = rng.choice(o[:k], p=q[o[:k]] / q[o[:k]].sum()); t += 1
    return x[0, len(ids):t]


def surpresas(p, cfg, ids, n):
    """Perda média de próxima ficha por frase, só nas posições preenchidas."""
    f = jax.jit(lambda p, x: aplicar(p, x, cfg))
    out = []
    for k in range(0, len(ids), 256):
        x, m = ids[k:k + 256], n[k:k + 256]
        z = np.asarray(jax.nn.log_softmax(f(p, jnp.array(x)), -1))[:, :-1]
        nll = -np.take_along_axis(z, x[:, 1:, None], -1)[..., 0]
        vale = np.arange(1, x.shape[1])[None, :] < m[:, None]
        out.append((nll * vale).sum(1) / np.maximum(vale.sum(1), 1))
    return np.concatenate(out)


def frases_de(arq):
    texto = re.sub(r"[#*|`>\[\]()_-]+", " ", arq.read_text(encoding="utf-8", errors="replace"))
    return [x.strip() for x in re.split(r"(?<=[.!?])\s+|\n+", re.sub(r"[ \t]+", " ", texto)) if len(x.strip()) >= 25]


def main():
    d = pickle.load(open(AQUI / "saida" / "final.pkl", "rb")); cfg, p = Config(**d["config"]), d["p"]
    tok = Tokenizador.abrir(AQUI / "saida" / "tokenizador.json")
    treino, valida, rot_t, rot_v, meta = carregar(); classes = meta["classes"]
    cv = rotulados(tok, rot_v, classes, cfg.contexto); y = cv[2]
    g = jax.jit(lambda p, ids, n: classificar(p, ids, n, cfg))
    s = np.concatenate([np.asarray(g(p, cv[0][k:k + 256], cv[1][k:k + 256])) for k in range(0, len(y), 256)])
    nb, tfidf, prior = bayes(rot_t, rot_v, classes)
    cls = {"comum": notas_topk(np.tile(prior, (len(y), 1)), y), "bayes": notas_topk(nb, y), "tfidf": notas_topk(tfidf, y), "boitata": notas_topk(s, y)}
    for k, v in cls.items(): print(f"{k:8s} {v}")

    # por tática: acerto top-1 nas frases cuja técnica certa pertence à tática
    tat = defaultdict(list)
    for i, c in enumerate(y):
        for t in meta["tecnicas"][classes[c]]["taticas"]: tat[t].append(s[i].argmax() == c)
    por_tatica = {t: {"frases": len(v), "top1": round(float(np.mean(v)), 3)} for t, v in sorted(tat.items())}

    co = rotulados(tok, [{**r, "texto": r["original"]} for r in rot_v], classes, cfg.contexto)
    so = np.concatenate([np.asarray(g(p, co[0][k:k + 256], co[1][k:k + 256])) for k in range(0, len(y), 256)])
    cls["boitata_nomes_reais"] = notas_topk(so, y); print("boitata com os nomes reais", cls["boitata_nomes_reais"])
    sv = surpresas(p, cfg, co[0], co[1]); limite = float(np.percentile(sv, 95))
    fora = {}
    for arq in FORA:
        if arq.exists():
            fs = frases_de(arq); x = rotulados(tok, [{"texto": t, "tecnica": classes[0]} for t in fs], classes, cfg.contexto)
            fora[arq.name] = {"frases": len(fs), "acima_do_limite": round(float((surpresas(p, cfg, x[0], x[1]) > limite).mean()), 3)}
    surpresa = {"limite_p95": round(limite, 3), "mediana_cti": round(float(np.median(sv)), 3), "fora": fora}
    # o rótulo fica melhor quando se descarta o que passou do limite?
    dentro = sv <= limite
    surpresa["top1_dentro"] = round(float((so[dentro].argmax(1) == y[dentro]).mean()), 4)
    surpresa["top1_acima"] = round(float((so[~dentro].argmax(1) == y[~dentro]).mean()), 4)
    print("surpresa", surpresa)

    dt, dv = (np.array(tok.codificar(t), np.int32) for t in (treino, valida))
    T = cfg.contexto + 1; blocos = dv[: len(dv) // T * T].reshape(-1, T); f = jax.jit(lambda p, x: perda(p, x, cfg))
    nosso = float(np.mean([f(p, blocos[k:k + 64]) for k in range(0, len(blocos) - 63, 64)]))
    tri = trigramas(dt, dv, cfg.vocab)
    texto = {"acaso": round(math.log(cfg.vocab), 4), "trigramas": round(tri, 4), "boitata": round(nosso, 4)}
    print("texto", texto)
    amostras = [{"comeco": c, "texto": tok.decodificar(list(gerar(p, cfg, tok.codificar(c), 40, 7 + i)))} for i, c in enumerate(COMECOS)]
    for a in amostras: print(a)
    json.dump({"classificacao": cls, "por_tatica": por_tatica, "surpresa": surpresa, "texto": texto, "amostras": amostras},
              open(AQUI / "saida" / "medidas.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
