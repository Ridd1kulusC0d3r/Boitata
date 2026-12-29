# Avisos de terceiros

## Machadinho — MIT
© 2026 Matheus Mandelli · https://github.com/mandelli05/machadinho · texto da licença em [LICENSE.machadinho](LICENSE.machadinho).

O Boitatá parte do mesmo desenho e reaproveita código:

| Aqui | Origem no Machadinho | O que mudou |
|---|---|---|
| `treino/bpe.py` | `treino/bpe.py` | copiado sem mudança de lógica |
| `treino/modelo.py` | `treino/modelo.py` | cabeça de classificação (média das posições → técnica) e perda de classificação |
| `treino/treinar.py` | `treino/treinar.py` | dois lotes por passo (texto + rótulo), variantes de nome, retomada com estado do AdamW |
| `treino/exportar.py` | `treino/exportar.py` | exporta a cabeça, mede o acerto em int8, guarda origem e SHA-256 dos dados |
| `treino/medir.py` | `treino/medir.py` | trigramas mantidos; linhas de base de classificação e detector de fora do domínio novos |
| `js/modelo.js` | `js/modelo.js` | `classificar()` com surpresa; sem a trava de palavras |

`boitata.py` (inferência em NumPy), a página, os testes, a identidade visual e a documentação são novos.

## MITRE ATT&CK®
O corpus de treino e os rótulos vêm do ATT&CK Enterprise em STIX 2.1 (https://github.com/mitre/cti),
usados sob os [termos de uso da MITRE](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/), com atribuição.
ATT&CK® é marca registrada da The MITRE Corporation. Este projeto não é afiliado nem endossado pela MITRE.

O arquivo STIX não é redistribuído: `treino/corpus.py` baixa na hora. `modelo/modelo.json` guarda a URL, o SHA-256 da
versão usada e os nomes e táticas das técnicas que o modelo conhece. Os pesos foram aprendidos dessas descrições.

## Lista de feeds
`feeds/osint.txt` vem do catálogo FEEDS (Ridd1kulusC0d3r). Os conteúdos dos feeds pertencem aos seus autores.
