# Pacote de conhecimento

`modelo/conhecimento.json.gz` (1,2 MB comprimido, 5,4 MB aberto) é o que transforma “T1003” em trabalho: queries de hunting,
regras, detecção, defesa e resposta. O modelo aponta a técnica; o pacote é consultado pelo ID. Nada aqui é gerado pela rede.

## O que tem, por técnica (227 técnicas pai ativas do ATT&CK Enterprise)

| Campo | Origem | Exemplo (T1003) |
|---|---|---|
| `nome`, `taticas`, `plataformas`, `descricao`, `subtecnicas` | ATT&CK | OS Credential Dumping · credential-access |
| `regras` | SigmaHQ, até 12 por técnica | 12 regras, cada uma em até 5 linguagens |
| `deteccao` | estratégias de detecção (DET) e analíticos (AN) do ATT&CK | DET0586 … com fontes de log |
| `componentes`, `logs` | ATT&CK + Curupira | Process Access, `WinEventLog:Sysmon` … |
| `mitigacoes` | ATT&CK | M1025 Privileged Process Integrity … |
| `d3fend` | MITRE D3FEND | D3-CH Credential Hardening (Harden) … |
| `asr` | regras ASR do Microsoft Defender | Block credential stealing from lsass.exe |
| `react` | RE&CT | RA2003 Put compromised accounts on monitoring … |
| `ctid` | CTID Mappings Explorer | AWS · Amazon Inspector (protect, minimal) … |

Mais, no topo do pacote: `kev` (419 CVEs do CISA KEV → técnicas, via CTID), `fontes` (arquivo e SHA-256 de cada origem),
`backends` (o que cada linguagem de query significa).

## Cobertura das queries

1.102 regras SigmaHQ cobrem 171 das 227 técnicas. Por linguagem, das regras no pacote:

| Linguagem | Regras |
|---|---:|
| Splunk SPL | 1.102 |
| Elastic/OpenSearch Lucene | 1.101 |
| Wazuh (Lucene) | 821 (só Windows) |
| Defender XDR KQL | 731 |
| Sentinel KQL | 601 |

As técnicas sem regra (reconhecimento, preparação de recursos e outras pouco visíveis em log) aparecem no relatório como
lacuna, com as estratégias de detecção do ATT&CK como ponto de partida.

**Ordem das regras** em cada técnica: primeiro as genéricas de comportamento (`rules/`), depois as de caça
(`rules-threat-hunting/`), por último as de ameaças específicas (`rules-emerging-threats/`). Dentro de cada grupo:
nível, quantas linguagens converteram e status (stable antes de experimental).

**Cuidados.**
- Wazuh: o pySigma não tem backend próprio; o pacote aplica um mapeamento de campos do decoder `eventchannel`
  (`Image` → `data.win.eventdata.image`, `EventID` → `data.win.system.eventID` …) sobre o Lucene. Confira no seu índice.
- Regras de Linux, macOS, nuvem e proxy saem em Splunk/Lucene com os nomes de campo genéricos do Sigma
  (`campos_genericos: true`, avisado no relatório): ajuste ao seu mapeamento.
- Regras Sigma são escritas para detecção; para hunting, rode em janelas longas e espere falsos positivos.

## Remontar

Precisa dos arquivos de origem e de um ambiente com pySigma (só para montar; o Boitatá em si continua só com NumPy):

```bash
python -m venv .venv && .venv/bin/pip install -r ferramentas/requirements.txt
curl -LO https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip                                    # SigmaHQ
curl -L -o ctid.zip https://github.com/center-for-threat-informed-defense/mappings-explorer/archive/refs/heads/main.zip
python treino/corpus.py                                                                                     # baixa o ATT&CK
.venv/bin/python ferramentas/montar_conhecimento.py --sigma master.zip --ctid ctid.zip \
    --curupira caminho/para/curupira/data/intel/techniques.json.gz
```

`--regras-por-tecnica` (12) controla o tamanho. A montagem leva cerca de 1 minuto em CPU.
