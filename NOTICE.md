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

## Pacote de conhecimento (`modelo/conhecimento.json.gz`)
Montado por `ferramentas/montar_conhecimento.py`; o campo `fontes` do pacote guarda o arquivo e o SHA-256 de cada origem.

| Fonte | Licença | O que entra |
|---|---|---|
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) | título, ID, nível, status, autor, falsos positivos, link para a regra original e a regra **convertida** (SPL, Lucene, KQL, Wazuh) com [pySigma](https://github.com/SigmaHQ/pySigma) (LGPL-2.1, usado só na montagem; não é redistribuído). A DRL pede atribuição: cada query carrega autor e link para a regra de origem. |
| MITRE ATT&CK® | termos de uso da MITRE | descrições, mitigações, estratégias de detecção e analíticos, componentes de dados |
| [MITRE D3FEND™](https://d3fend.mitre.org/) | termos de uso da MITRE | contramedidas por técnica (via Curupira) |
| [RE&CT](https://github.com/atc-project/atc-react) | Apache-2.0 | ações de resposta por técnica (via Curupira) |
| Regras ASR do Microsoft Defender | documentação pública da Microsoft | nomes das regras ligadas a cada técnica (via Curupira) |
| [Curupira / APTIntelligenceHub](https://github.com/Ridd1kulusC0d3r/feeds) | MIT, mesmo autor | a junção D3FEND, RE&CT, ASR e fontes de log por técnica |
| [CTID Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer) | Apache-2.0 © The MITRE Corporation | capacidades de AWS, Azure, GCP, M365, NIST 800-53, CIS, VERIS e CISA KEV mapeadas para técnicas |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | domínio público (governo dos EUA), via CTID | CVE → técnica |

**DeTT&CT** (Rabobank, GPL-3.0): o Boitatá só *escreve arquivos* nos formatos `technique-administration` (v1.2) e
`data-source-administration` (v1.1), conferidos contra os exemplos públicos do projeto. Nenhum código do DeTT&CT foi copiado.

## Lista de feeds
`feeds/osint.txt` vem do catálogo FEEDS (Ridd1kulusC0d3r). Os conteúdos dos feeds pertencem aos seus autores.
