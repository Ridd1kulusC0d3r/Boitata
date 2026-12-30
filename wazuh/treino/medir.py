"""Mede o Boitatá Wazuh na validação (gravações inteiras que ficaram fora do treino) e compara com linhas de base.

    python wazuh/treino/medir.py

Duas medidas, com pesos diferentes de confiança:
  * por evento, contra os rótulos FRACOS de rotular.py (o que o modelo aprendeu a imitar);
  * por gravação, contra a técnica dos METADADOS da gravação (verdade de base): juntando os eventos de uma gravação
    nunca vista, a técnica mais apontada é a técnica que foi simulada?
Linhas de base com o mesmo texto serializado e as mesmas classes: sempre `normal`, Naive Bayes e TF-IDF + centróide.
"""
from __future__ import annotations

import json
import math
import pickle
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import jax
import numpy as np

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parent.parent
sys.path[:0] = [str(AQUI), str(RAIZ / "treino")]

from bpe import Tokenizador  # noqa: E402
from dados import NORMAL, carregar, grupos_validacao  # noqa: E402
from modelo import Config  # noqa: E402
from treinar import codificar, notas_e_lm  # noqa: E402

SAIDA = AQUI / "saida"
LIMIAR = 0.5
PALAVRA = re.compile(r"[a-z0-9_.\-]+|<[a-z:?]+>")


def palavras(t: str) -> list[str]:
    return PALAVRA.findall(t.lower())


class NaiveBayes:
    def __init__(self, textos, y, C):
        self.C, cont, self.voc = C, [Counter() for _ in range(C)], {}
        for t, c in zip(textos, y):
            cont[c].update(palavras(t))
        for c in cont:
            for w in c:
                self.voc.setdefault(w, len(self.voc))
        V = len(self.voc)
        self.logp = np.zeros((C, V + 1), np.float32)
        for c in range(C):
            tot = sum(cont[c].values())
            self.logp[c, :] = math.log(1 / (tot + V + 1))
            for w, n in cont[c].items():
                self.logp[c, self.voc[w]] = math.log((n + 1) / (tot + V + 1))
        self.prior = np.log(np.bincount(y, minlength=C) + 1.0) - math.log(len(y) + C)

    def notas(self, textos):
        out = np.zeros((len(textos), self.C), np.float32)
        for i, t in enumerate(textos):
            ids = [self.voc.get(w, len(self.voc)) for w in palavras(t)]
            out[i] = self.prior + self.logp[:, ids].sum(1)
        return out


class Centroide:
    """TF-IDF por palavra e por classe; nota = cosseno com o centróide da classe."""
    def __init__(self, textos, y, C):
        df = Counter(w for t in textos for w in set(palavras(t)))
        N = len(textos)
        self.idf = {w: math.log((N + 1) / (n + 1)) + 1 for w, n in df.items()}
        self.voc = {w: i for i, w in enumerate(self.idf)}
        cen = np.zeros((C, len(self.voc)), np.float32)
        for t, c in zip(textos, y):
            cen[c] += self._vec(t)
        self.cen = cen / np.maximum(np.linalg.norm(cen, axis=1, keepdims=True), 1e-9)

    def _vec(self, t):
        v = np.zeros(len(self.voc), np.float32)
        for w, n in Counter(palavras(t)).items():
            if w in self.voc:
                v[self.voc[w]] = (1 + math.log(n)) * self.idf[w]
        return v / max(np.linalg.norm(v), 1e-9)

    def notas(self, textos):
        return np.stack([self.cen @ self._vec(t) for t in textos]) * 20  # escala para o softmax ficar parecido


def softmax(s):
    e = np.exp(s - s.max(1, keepdims=True))
    return e / e.sum(1, keepdims=True)


def avaliar_eventos(pr, y, n, classes):
    """pr: probabilidades (N, C); y: classe verdadeira; n: quantas vezes a assinatura apareceu (peso)."""
    pred = pr.argmax(1)
    conf = pr.max(1)
    sinal = (pred > 0) & (conf >= LIMIAR)
    at, no = y > 0, y == 0
    top3 = np.argsort(-pr, 1)[:, :3]
    out = {"ataque_eventos": int(at.sum()), "normal_eventos": int(no.sum())}
    out["top1_tecnica"] = round(float((pred[at] == y[at]).mean()), 4) if at.any() else None
    out["top3_tecnica"] = round(float((top3[at] == y[at, None]).any(1).mean()), 4) if at.any() else None
    # T1059 (agente do Empire em PowerShell) domina os eventos de ataque; esta medida tira ele da conta
    t59 = classes.index("T1059") if "T1059" in classes else -1
    outros = at & (y != t59)
    out["top1_sem_T1059"] = round(float((pred[outros] == y[outros]).mean()), 4) if outros.any() else None
    vp = int((sinal & at).sum()); fp = int((sinal & no).sum())
    out["deteccao_recall"] = round(float(vp / max(at.sum(), 1)), 4)
    out["deteccao_precisao"] = round(vp / max(vp + fp, 1), 4)
    out["falso_positivo_normal"] = round(float(fp / max(no.sum(), 1)), 4)
    out["falso_positivo_normal_ponderado"] = round(float((n * (sinal & no)).sum() / max((n * no).sum(), 1)), 5)
    f1s = []
    for c in sorted(set(y[at].tolist())):
        tp = int(((pred == c) & (y == c)).sum()); p_ = int((pred == c).sum()); r_ = int((y == c).sum())
        f1s.append(2 * tp / max(p_ + r_, 1))
    out["f1_macro_tecnicas"] = round(float(np.mean(f1s)), 4) if f1s else None
    por = {}
    for c in sorted(set(y[at].tolist())):
        sel = y == c
        por[classes[c]] = {"eventos": int(sel.sum()), "top1": round(float((pred[sel] == c).mean()), 3)}
    out["por_tecnica"] = por
    return out


def avaliar_gravacoes(grupos, prever, classes):
    """Para cada gravação de validação: ranking das técnicas apontadas (contagem de eventos com prob >= LIMIAR)."""
    ok1 = ok3 = total = fora = 0
    linhas = []
    for g, x in sorted(grupos.items()):
        verdade = set(x["tecnicas"])
        if not verdade & set(classes):
            fora += 1
            continue
        textos = [e[0] for e in x["eventos"]]
        pr = prever(textos)
        pred, conf = pr.argmax(1), pr.max(1)
        conta = Counter()
        for p_, c_ in zip(pred, conf):
            if p_ > 0 and c_ >= LIMIAR:
                conta[classes[p_]] += 1
        rank = [t for t, _ in conta.most_common()]
        total += 1
        h1, h3 = bool(rank[:1] and rank[0] in verdade), bool(set(rank[:3]) & verdade)
        ok1 += h1; ok3 += h3
        linhas.append({"gravacao": g, "verdade": sorted(verdade), "top3": rank[:3], "acerto_top1": h1, "acerto_top3": h3,
                       "eventos": len(textos), "eventos_com_tecnica": sum(conta.values())})
    return {"gravacoes": total, "fora_das_classes": fora, "top1": round(ok1 / max(total, 1), 4), "top3": round(ok3 / max(total, 1), 4), "detalhe": linhas}


def main():
    tr, va, lm_t, lm_v, meta = carregar()
    classes = meta["classes"]
    C = len(classes)
    d = pickle.load(open(SAIDA / "final.pkl", "rb"))
    cfg, p = Config(**d["config"]), d["p"]
    tok = Tokenizador.abrir(SAIDA / "tokenizador.json")
    f = jax.jit(lambda p, ids, n: notas_e_lm(p, ids, n, cfg))
    cache = {}

    def modelo(textos):
        novos = [t for t in dict.fromkeys(textos) if t not in cache]
        for k in range(0, len(novos), 256):
            parte = novos[k:k + 256]
            ids, n = codificar(tok, parte, cfg.contexto)
            s, lm = f(p, ids, n)
            for t, a, b in zip(parte, np.asarray(s), np.asarray(lm)):
                cache[t] = (a, float(b))
        return np.stack([cache[t][0] for t in textos])

    def surpresa(textos):
        modelo(textos)
        return np.array([cache[t][1] for t in textos])

    tx_t, y_t = [x[0] for x in tr], np.array([x[1] for x in tr])
    tx_v, y_v, n_v = [x[0] for x in va], np.array([x[1] for x in va]), np.array([x[2] for x in va], float)
    # as linhas de base veem o mesmo treino, com o normal reduzido como no lote do modelo (senão o NB só diz "normal")
    rng = np.random.default_rng(0)
    idx_n = np.flatnonzero(y_t == 0)
    manter = np.concatenate([np.flatnonzero(y_t > 0), rng.choice(idx_n, min(len(idx_n), 3 * int((y_t > 0).sum())), replace=False)])
    nb = NaiveBayes([tx_t[i] for i in manter], y_t[manter], C)
    ce = Centroide([tx_t[i] for i in manter], y_t[manter], C)
    prever = {
        "sempre normal": lambda ts: np.eye(C)[np.zeros(len(ts), int)],
        "Naive Bayes": lambda ts: softmax(nb.notas(ts)),
        "TF-IDF + centróide": lambda ts: softmax(ce.notas(ts)),
        "Boitatá Wazuh": lambda ts: softmax(modelo(ts)),
    }
    grupos = grupos_validacao()
    medidas = {"limiar": LIMIAR, "classes": C, "eventos": {}, "gravacoes": {}}
    for nome, fn in prever.items():
        medidas["eventos"][nome] = avaliar_eventos(fn(tx_v), y_v, n_v, classes)
        medidas["gravacoes"][nome] = avaliar_gravacoes(grupos, fn, classes)
        e, g = medidas["eventos"][nome], medidas["gravacoes"][nome]
        print(f"{nome:20s} eventos: top1 {e['top1_tecnica']} top3 {e['top3_tecnica']} F1 {e['f1_macro_tecnicas']} "
              f"sem T1059 {e['top1_sem_T1059']} recall {e['deteccao_recall']} precisão {e['deteccao_precisao']} FP {e['falso_positivo_normal']} | "
              f"gravações: top1 {g['top1']} top3 {g['top3']} de {g['gravacoes']}", flush=True)

    # surpresa: limite = p99 dos eventos normais da validação
    s_norm = surpresa([t for t, y in zip(tx_v, y_v) if y == 0])
    s_at = surpresa([t for t, y in zip(tx_v, y_v) if y > 0])
    s_sem = surpresa([t for t in lm_v[:20000]])
    limite = float(np.percentile(s_norm, 99))
    medidas["surpresa"] = {"limite_p99_normal": round(limite, 3), "mediana_normal": round(float(np.median(s_norm)), 3),
                           "mediana_ataque": round(float(np.median(s_at)), 3),
                           "ataque_acima_do_limite": round(float((s_at > limite).mean()), 4),
                           "todos_validacao_acima_do_limite": round(float((s_sem > limite).mean()), 4)}
    print("surpresa", medidas["surpresa"], flush=True)
    json.dump(medidas, open(SAIDA / "medidas.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
