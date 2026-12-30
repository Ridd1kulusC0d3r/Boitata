<p align="center"><img src="assets/banner.svg" alt="Boitatá — ATT&CK em 2 MB. Um GPT de 2 milhões de parâmetros que lê texto de CTI e aponta a técnica." width="100%"></p>

<p align="center">
  <a href="https://github.com/Ridd1kulusC0d3r/Boitata/actions/workflows/ci.yml"><img src="https://github.com/Ridd1kulusC0d3r/Boitata/actions/workflows/ci.yml/badge.svg" alt="Testes"></a>
  <img src="https://img.shields.io/badge/modelo-2%2C1%20MB-e8590c" alt="modelo 2,1 MB">
  <img src="https://img.shields.io/badge/par%C3%A2metros-2M-ffb36b" alt="2M parâmetros">
  <img src="https://img.shields.io/badge/ATT%26CK-144%20t%C3%A9cnicas-9a968c" alt="144 técnicas">
  <img src="https://img.shields.io/badge/hunting-Splunk%20%C2%B7%20Elastic%20%C2%B7%20KQL%20%C2%B7%20Wazuh-e8590c" alt="hunting">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-262a33" alt="MIT">
</p>

# Boitatá

**Um GPT de 2 MB, escrito e treinado do zero no MITRE ATT&CK, que lê texto de inteligência de ameaças e aponta a técnica.**
Para cada técnica, entrega queries de hunting prontas (Splunk, Elastic, Defender XDR, Sentinel, Wazuh), regras Sigma,
contramedidas D3FEND, ações de resposta RE&CT, controles do CTID e a telemetria necessária no formato do DeTT&CT.
Roda no navegador ou num terminal com NumPy, sem servidor, sem API e sem mandar seu texto para lugar nenhum.

**[Abrir no navegador](https://ridd1kulusc0d3r.github.io/Boitata/)** · [Guia ilustrado](https://ridd1kulusc0d3r.github.io/Boitata/docs/guia.html) · [Comece aqui](COMECE-AQUI.md) · [Como testar](docs/TESTES.md)

> **In English.** A 2M-parameter GPT trained from scratch on MITRE ATT&CK. Paste threat-intel text and it maps each sentence to
> one of 144 ATT&CK techniques, abstains on text that doesn't look like CTI, and exports an ATT&CK Navigator layer. 2 MB of int8
> weights; pure-JavaScript and NumPy inference. A 1.2 MB knowledge pack adds, per technique, SigmaHQ hunting queries converted
> to SPL, Lucene, KQL and Wazuh, plus D3FEND, RE&CT, CTID and DeTT&CT outputs, in a full Markdown/HTML report.

```console
$ python boitata.py classificar "APT29 used Mimikatz to dump credentials from LSASS memory."
> APT29 used Mimikatz to dump credentials from LSASS memory.  · surpresa 3.43
  T1003   99.8%  OS Credential Dumping  [credential-access]
  T1555    0.1%  Credentials from Password Stores  [credential-access]
```

## O que ele faz

| | |
|---|---|
| **Classifica** | frase → técnica ATT&CK (144 técnicas pai), com probabilidade e tática |
| **Mapeia relatórios** | arquivo, HTML ou URL → técnicas com as frases de evidência |
| **Exporta** | camada pronta para o [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) |
| **Lê feeds** | marca itens RSS/Atom com técnicas (`feeds/osint.txt` incluso) |
| **Relatório completo** | Markdown ou HTML: cadeia de ataque, evidências, IOCs, hunting por SIEM, detecção, defesa, resposta e telemetria |
| **Hunting** | `caca T1059`: regras SigmaHQ convertidas para Splunk SPL, Elastic Lucene, Defender XDR KQL, Sentinel KQL e Wazuh |
| **Defesa e resposta** | D3FEND, mitigações ATT&CK, regras ASR, RE&CT e controles mapeados pelo CTID (AWS, Azure, GCP, M365, NIST, CIS) |
| **DeTT&CT** | gera `technique-administration` e `data-source-administration` para pontuar visibilidade e detecção |
| **IOCs** | IPs, domínios, URLs, hashes, e-mails e CVEs, inclusive ofuscados (`hxxp`, `[.]`); CVE do KEV vira técnica |
| **Sabe dizer “não sei”** | a parte geradora mede a *surpresa*; texto que não parece CTI é descartado em vez de ganhar rótulo forçado |

**Boitatá Wazuh:** um irmão que lê os alertas do Wazuh (`wazuh-alerts-*`, só leitura) e junta eventos em incidentes ATT&CK por host: [wazuh/](wazuh/).

## Comece em um minuto

```bash
git clone https://github.com/Ridd1kulusC0d3r/Boitata.git
cd Boitata
python -m pip install -r requirements.txt     # só numpy
python boitata.py relatorio relatorio.txt --navigator camada.json
```

Ou a página, que roda inteira no navegador:

```bash
python abrir.py                                # abre o navegador sozinho; no Windows, dois cliques em abrir.bat
```

Relatório completo, com hunting para o seu SIEM e arquivos do DeTT&CT:

```bash
python boitata.py relatorio analise.txt --formato html --saida relatorio.html --siem splunk wazuh --dettect caso
python boitata.py caca T1003 T1059 --siem kql          # só as queries, sem o modelo
```

Confira se está tudo certo na sua máquina:

```bash
python testar.py                               # termina em TUDO CERTO
```

Todos os comandos: [docs/USO.md](docs/USO.md). Pacote de conhecimento: [docs/CONHECIMENTO.md](docs/CONHECIMENTO.md).

```console
$ python boitata.py relatorio analise.txt
5 frases lidas · 0 fora do domínio · 5 técnicas com confiança ≥ 35%

T1566  Phishing  [initial-access]  · 1 frase(s), máx 99%
       “The attackers sent spearphishing emails with a malicious Word attachment.”
T1059  Command and Scripting Interpreter  [execution]  · 1 frase(s), máx 98%
       “Once opened, a macro launched PowerShell to download a second-stage payload from a remote server.”
T1087  Account Discovery  [discovery]  · 1 frase(s), máx 57%
T1041  Exfiltration Over C2 Channel  [exfiltration]  · 1 frase(s), máx 46%
T1053  Scheduled Task/Job  [execution, persistence, privilege-escalation]  · 1 frase(s), máx 37%
```

## Resultado

Medido em **1.977 frases de atores que ele nunca viu**: um em cada dez grupos, softwares e campanhas ficou inteiro fora do treino.

| Modelo | Top-1 | Top-5 |
|---|---:|---:|
| Classe mais comum | 6,2% | 19,2% |
| Naive Bayes de palavras | 51,2% | 72,9% |
| TF-IDF + centróide | 69,0% | **91,3%** |
| **Boitatá** | **71,5%** | 90,3% |

- **Compressão:** float32 → int8 levou de 8 MB para 2 MB, e o top-1 ficou em 71,5%.
- **Fora do domínio:** pega 100% de um texto comum em português e 24% de inglês jurídico (GPL-3).
- **Navegador igual ao treino:** NumPy e JavaScript reproduzem as notas do JAX com diferença de ~1e-5.
- **Onde ele erra:** F1 macro de 0,56 contra 0,61 do TF-IDF. Ele vai melhor nas técnicas frequentes. Movimento lateral (45%) e reconhecimento (50%) são as táticas mais fracas.

Tudo no [cartão do modelo](docs/MODELO.md).

## Como funciona

O modelo aponta a técnica; tudo o que vem depois (queries, regras, contramedidas, resposta) sai de um **pacote de
conhecimento** consultado pelo ID, montado de fontes abertas e revisadas. Assim nada disso é inventado por uma rede de 2 MB.

Uma rede só, com duas saídas. O mesmo GPT minúsculo (4 camadas, 6 cabeças, largura 192, contexto 128, vocabulário BPE de 1.024)
aprende a continuar texto de CTI. Por cima do que aprendeu, a média do estado final de todas as posições diz a técnica.

| Arquivo | Papel |
|---|---|
| [`boitata.py`](boitata.py) | inferência e CLI em NumPy |
| [`relatorio.py`](relatorio.py) · [`conhecimento.py`](conhecimento.py) | leitura de texto (PDF colado, listas), IOCs, relatório Markdown/HTML, consulta ao pacote, DeTT&CT |
| [`modelo/conhecimento.json.gz`](modelo/) | pacote de conhecimento (1,2 MB): Sigma convertido, D3FEND, RE&CT, ASR, CTID, KEV |
| [`ferramentas/montar_conhecimento.py`](ferramentas/montar_conhecimento.py) | remonta o pacote a partir das fontes (pySigma só aqui) |
| [`js/modelo.js`](js/modelo.js) · [`index.html`](index.html) | a mesma conta em JavaScript puro e a página |
| [`treino/`](treino/) | corpus, BPE, modelo em JAX, AdamW escrito à mão, medidas e exportação int8 |
| [`testes/`](testes/) · [`testar.py`](testar.py) | NumPy e JS conferidos contra o JAX, exemplos e a página num navegador |
| [`abrir.py`](abrir.py) · [`exemplos/`](exemplos/) | servidor local da página e casos de demonstração |

Detalhes: [arquitetura](docs/ARQUITETURA.md) · [treinar de novo](docs/TREINO.md) (43 min em CPU de 4 núcleos).

## Limites

- Erra cerca de 3 em cada 10 frases no top-1. **É triagem, não veredito**: confira as evidências.
- Lê **inglês**. Conhece só as 144 técnicas com exemplos suficientes, no nível pai (T1059, não T1059.001).
- A geração de texto é fraca. Nesse ponto os trigramas vencem; ela ficou como curiosidade.
- Não serve para atribuir autoria: foi treinado justamente para ignorar quem fez.
- As queries são **ponto de partida**: as do Wazuh usam um mapeamento aproximado de campos (`data.win.eventdata.*`) e as regras
  de Linux/nuvem saem com os nomes genéricos do Sigma. Teste no seu ambiente antes de virar alerta.

## Identidade

Boitatá é a serpente de fogo do folclore brasileiro que guarda as matas com olhos que enxergam tudo. Cores, símbolo e regras de uso:
[docs/IDENTIDADE.md](docs/IDENTIDADE.md).

## Créditos e licença

Código MIT ([LICENSE](LICENSE)). Arquitetura, tokenizador e inferência em JS partem do
[**Machadinho**](https://github.com/mandelli05/machadinho), de Matheus Mandelli (MIT). O que foi aproveitado está em [NOTICE.md](NOTICE.md).
Dados: [MITRE ATT&CK®](https://attack.mitre.org/) e [D3FEND™](https://d3fend.mitre.org/) (termos de uso da MITRE),
regras [SigmaHQ](https://github.com/SigmaHQ/sigma) (Detection Rule License 1.1), [RE&CT](https://github.com/atc-project/atc-react) (Apache-2.0),
[CTID Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer) (Apache-2.0) e CISA KEV.
Formato de arquivo do [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) (nenhum código dele foi copiado).
ATT&CK® e D3FEND™ são marcas da The MITRE Corporation. Este projeto não é afiliado à MITRE.

[Contribuir](CONTRIBUTING.md) · [Segurança](SECURITY.md) · [Mudanças](CHANGELOG.md)
