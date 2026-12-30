# Changelog

## 1.2.0 · 2026-12-30
Mais fácil de abrir, usar e testar. O modelo e o pacote de conhecimento não mudaram.

- **Página:** painel com as frases sem técnica, o motivo e o palpite do modelo (também no relatório em Markdown); três exemplos prontos.
- **Correção:** abrir o `index.html` com dois cliques ficava preso em “carregando o modelo…”; agora explica o que fazer.
- **Abrir:** `abrir.py`, `abrir.bat` e `abrir.command` ligam um servidor só local e abrem o navegador.
- **Testar:** `testar.py` roda tudo com um comando; `testes/navegador.py` usa a página num Chromium; CI em Windows, macOS e Linux.
- **Documentação:** guia ilustrado (`docs/guia.html`), `COMECE-AQUI.md`, `docs/TESTES.md` e casos em `exemplos/`.

## 1.1.0 · 2026-12-29
Do mapa à ação: o modelo continua o mesmo (2,1 MB); um pacote de conhecimento de 1,2 MB, consultado pelo ID da técnica, traz o resto.

- **Hunting:** 1.102 regras SigmaHQ ligadas a 171 técnicas, convertidas com pySigma para Splunk SPL, Elastic/OpenSearch Lucene (ECS),
  Microsoft Defender XDR KQL, Microsoft Sentinel KQL e Wazuh (Lucene com campos `data.win.*`). Comando `caca`.
- **Relatório completo** (`relatorio --formato md|html|completo`): sumário, cadeia de ataque por tática, IOCs, evidências, hunting por
  SIEM, estratégias de detecção do ATT&CK, telemetria, mitigações, D3FEND, regras ASR, RE&CT e controles do CTID.
- **DeTT&CT:** `--dettect PREFIXO` grava `technique-administration` e `data-source-administration` com as técnicas e a telemetria do caso.
- **CTID e KEV:** controles de nuvem e frameworks por técnica; CVE citado que está no KEV traz as técnicas mapeadas.
- **Leitura de inglês melhor:** junta linhas partidas de PDF, separa itens de lista, respeita abreviações (e.g., i.e.), corta frases longas.
  A mesma leitura na página.
- **IOCs:** IPs, domínios, URLs, hashes, e-mails e CVEs, inclusive ofuscados. Comando `iocs`.
- **Página:** escolha do SIEM, queries com botão de copiar, D3FEND/RE&CT/telemetria por técnica e download do relatório em Markdown.

## 1.0.0 · 2026-12-29
Primeira versão.
- GPT de 2.028.816 parâmetros treinado do zero no MITRE ATT&CK Enterprise, com cabeça de classificação de 144 técnicas.
- Pesos int8 de 2,09 MB; inferência em NumPy (`boitata.py`) e em JavaScript puro (`js/modelo.js`).
- CLI: `classificar`, `relatorio` (com camada do ATT&CK Navigator), `feeds`, `gerar`, `info`.
- Detector de fora do domínio pela surpresa do modelo.
- Validação por ator: 71,5% top-1 / 90,3% top-5 em atores nunca vistos, com os nomes reais.
- Página que roda no navegador, identidade visual e documentação.
