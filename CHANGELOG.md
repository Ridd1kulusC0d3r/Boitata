# Changelog

## 1.0.0 · 2026-12-29
Primeira versão.
- GPT de 2.028.816 parâmetros treinado do zero no MITRE ATT&CK Enterprise, com cabeça de classificação de 144 técnicas.
- Pesos int8 de 2,09 MB; inferência em NumPy (`boitata.py`) e em JavaScript puro (`js/modelo.js`).
- CLI: `classificar`, `relatorio` (com camada do ATT&CK Navigator), `feeds`, `gerar`, `info`.
- Detector de fora do domínio pela surpresa do modelo.
- Validação por ator: 71,5% top-1 / 90,3% top-5 em atores nunca vistos, com os nomes reais.
- Página que roda no navegador, identidade visual e documentação.
