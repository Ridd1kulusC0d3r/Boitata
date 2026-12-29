# Treinar de novo

Tudo roda em CPU. Numa máquina de 4 núcleos, o treino padrão (3.000 passos) leva cerca de 45 minutos.

```bash
python -m pip install -r treino/requirements.txt   # jax, numpy
python treino/treinar.py           # baixa o ATT&CK na primeira vez (~50 MB, fica em treino/dados/)
python treino/medir.py             # linhas de base, surpresa, amostras -> treino/saida/medidas.json
python treino/exportar.py          # modelo/modelo.bin, modelo/modelo.json, testes/referencia.json
python -m unittest discover -s testes -v
node testes/testes.mjs
```

## Opções do treino

| Opção | Padrão | |
|---|---|---|
| `--passos` | 3000 | passos de otimização (agenda cosseno com 200 de aquecimento) |
| `--lote` | 32 | sequências de texto **e** frases rotuladas por passo |
| `--lr` | 1.5e-3 | taxa de aprendizado máxima |
| `--peso` | 1.0 | peso da perda de classificação frente à de texto |
| `--solta` | 0.1 | dropout |
| `--retomar` | — | continua de `treino/saida/final.pkl` (pesos, AdamW e passo) |

O treino grava `treino/saida/final.pkl` e `historia.json` a cada 250 passos; se for interrompido, `--retomar` continua de onde parou.

## O que o corpus contém

- **Texto (≈3,6 milhões de caracteres, ≈1,24 milhão de fichas):** descrições de técnicas, táticas, grupos, softwares,
  campanhas, mitigações, fontes e componentes de dados, estratégias de detecção e analíticos, e todos os exemplos de procedimento.
- **Frases rotuladas (15.437 de treino, 1.977 de validação):** exemplos de procedimento “ator *usa* técnica”, rotulados com a
  técnica pai. Ficam só técnicas com ≥ 12 exemplos de treino: 144 classes.
- Citações `(Citation: …)`, links markdown e tags HTML saem; o texto fica em ASCII.

## Atualizar para uma versão nova do ATT&CK

Apague `treino/dados/enterprise-attack.json` e `treino/saida/`, e rode o ciclo completo. O SHA-256 do arquivo usado fica em
`modelo/modelo.json` (`fonte`). O recorte de validação continua estável, porque depende do id STIX de cada ator.

## Reprodutibilidade

Sementes fixas para inicialização, sorteio dos lotes e variantes de nome. Diferenças de versão do JAX ou da CPU mudam os
números na terceira casa decimal.
