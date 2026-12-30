<p align="center"><img src="assets/banner.svg" alt="Boitatá Wazuh: alerta, técnica, incidente. Lê o wazuh-alerts-* (só leitura), aponta a técnica ATT&CK de cada evento e junta tudo em incidentes por host." width="100%"></p>

<p align="center">
  <img src="https://img.shields.io/badge/modelo-2%2C3%20MB%20int8-e8590c" alt="modelo 2,3 MB int8">
  <img src="https://img.shields.io/badge/par%C3%A2metros-2%2C2M-ffb36b" alt="2,2M parâmetros">
  <img src="https://img.shields.io/badge/classes-normal%20%2B%2055%20t%C3%A9cnicas-9a968c" alt="normal + 55 técnicas">
  <img src="https://img.shields.io/badge/SIEM-somente%20leitura-262a33" alt="somente leitura">
</p>

# Boitatá Wazuh

**Lê os alertas do Wazuh, aponta a técnica MITRE ATT&CK de cada evento e junta tudo em incidentes por host, com a cadeia de técnicas e uma severidade.**
Um GPT de 2,2 milhões de parâmetros, treinado do zero em telemetria pública de ataque (OTRF e Splunk). Roda com NumPy e a biblioteca padrão, sem GPU,
sem API externa e sem tirar log da sua rede.

> **In English.** A 2.2M-parameter GPT trained from scratch on public attack telemetry (OTRF Security-Datasets, Splunk attack_data), converted
> to the Wazuh alert format. It reads `wazuh-alerts-*` from the Wazuh indexer (read-only) or exported alert files, labels each event with an
> ATT&CK parent technique or `normal`, and groups them into per-host incidents with a tactic-ordered chain, a severity, a Markdown report and
> an ATT&CK Navigator layer. **Weakly supervised, lab-only training data: treat it as a triage aid, not a detector.**

```console
$ python wazuh/boitata_wazuh.py analisar wazuh/exemplos/otrf_validacao.ndjson.gz --sem-regra
1,166 eventos · 1 host(s) · 3 com técnica pelo modelo · 0 pela regra do Wazuh · 0 anômalos · 1 incidente(s)

[MÉDIA  ] BW-0001 WORKSTATION5  2020-10-22T01:54:23.975+0000 → 2020-10-22T01:54:28.749+0000  (3 eventos)
          T1505 → T1218
          T1505  Server Software Component                         1 ev  máx 62%  [persistence]
          T1218  System Binary Proxy Execution                     2 ev  máx 86%  [stealth]
```

O exemplo é uma gravação real do OTRF (`psh_cmstp_execution_bypassuac`, T1218) que ficou **fora do treino**. Ela foi escolhida entre as que
o modelo acerta. O `T1505` ao lado é um erro: um `whoami` ganhou um rótulo que não tem. Saídas completas em [`exemplos/`](exemplos/):
[relatório](exemplos/relatorio.md), [incidentes em JSON](exemplos/incidentes.json) e [camada do Navigator](exemplos/camada_navigator.json).

## O que ele faz

| | |
|---|---|
| **Lê o Wazuh** | consulta o Wazuh indexer (OpenSearch, `wazuh-alerts-*`) por período, agente, `rule.level` ou filtro livre, paginando com `search_after` |
| **Lê arquivos** | `alerts.json` do manager (NDJSON), lista JSON, resposta do `_search`, `.gz` de qualquer um deles, ou `-` (stdin) |
| **Classifica** | cada evento vira técnica pai do ATT&CK ou `normal`, com probabilidade e top-3; a *surpresa* marca evento fora do que ele já viu |
| **Monta incidentes** | por host, abrindo um incidente novo depois de 30 min sem sinal; técnicas na ordem das táticas e severidade baixa, média, alta ou crítica |
| **Usa a regra do Wazuh** | `rule.mitre.id`, quando existe, entra como segunda fonte de sinal (`--sem-regra` desliga) |
| **Exporta** | resumo no terminal, `--json`, `--markdown` e `--navigator` (camada do [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)) |

## Comece contra um Wazuh de verdade

Precisa de Python 3.10 ou mais novo e de NumPy (`pip install numpy`). Crie no Wazuh indexer um usuário **só de leitura** com permissão
`read` e `search` em `wazuh-alerts-*`. Pelo plugin de segurança do OpenSearch, um papel com `indices:data/read/*` basta.

```bash
export BOITATA_WAZUH_USUARIO=boitata-leitor
read -rs BOITATA_WAZUH_SENHA && export BOITATA_WAZUH_SENHA     # ou deixe sem e ele pergunta (sem eco)

# 1) conexão, versão e quantos alertas há
python wazuh/boitata_wazuh.py testar --url https://wazuh-indexer:9200 --ca /etc/wazuh-indexer/certs/root-ca.pem

# 2) últimas 24 h, só Windows de dois agentes, com relatório e camada do Navigator
python wazuh/boitata_wazuh.py buscar --url https://wazuh-indexer:9200 --insecure \
    --desde 24h --agente WS01 --agente SRV-DC01 \
    --markdown incidentes.md --navigator camada.json --json incidentes.json
```

| Opção | Para quê |
|---|---|
| `--desde 24h` / `90m` / `7d` / data ISO, `--ate` | período (padrão: últimas 24 h, em `timestamp`) |
| `--agente NOME` (repetível), `--nivel-min N`, `--consulta 'query_string'` | filtros aplicados no próprio indexador |
| `--max-eventos 50000`, `--pagina 500` | quanto ler e o tamanho de cada página |
| `--insecure` ou `--ca ARQ` | certificado autoassinado do indexador (prefira `--ca`) |
| `--limiar 0.5`, `--janela 30`, `--min-eventos 1`, `--sem-regra` | sensibilidade e agrupamento |
| `--desempate id` | se o `_id` não puder ser usado na ordenação do seu cluster |

**Segurança.**
- Credenciais só por variável de ambiente ou digitadas no terminal. Nunca vão em arquivo, argumento, log ou saída; a URL com `usuario:senha@` é recusada.
- O cliente só faz `GET /`, `POST /<índice>/_search` e `POST /<índice>/_count`. Qualquer outra rota ou método é bloqueado antes de sair da máquina, e os testes conferem isso.
- O texto dos alertas não vai para nenhum serviço externo.

## Modo offline

```bash
# no manager: /var/ossec/logs/alerts/alerts.json (ou um .json.gz do arquivo diário)
python wazuh/boitata_wazuh.py analisar alerts.json.gz --markdown relatorio.md
python wazuh/boitata_wazuh.py classificar alerts.json | head      # uma linha por evento
python wazuh/boitata_wazuh.py info                                # tamanho, fontes, medidas
```

## Resultado

Validação com **gravações inteiras que o modelo nunca viu**. A separação foi feita por gravação: um dataset do OTRF ou uma pasta do Splunk
attack_data. Para cada técnica, cerca de 1/4 das gravações foi para a validação, escolhidas por hash. Nenhum evento de uma gravação de
validação aparece no treino.

**Por gravação**, contra a técnica dos **metadados** da gravação, que é a verdade de base e não o rótulo fraco. A pergunta é se a técnica mais
apontada nos eventos da gravação é a técnica simulada. Entram 99 gravações cuja técnica está entre as classes; 63 ficaram de fora por não ter
classe.

| Modelo | top-1 | top-3 | top-1 só OTRF (24) | top-1 só Splunk (75) |
|---|---:|---:|---:|---:|
| Sempre `normal` | 0 % | 0 % | 0 % | 0 % |
| Naive Bayes (palavras) | 7,1 % | 21,2 % | 0 % | 9,3 % |
| TF-IDF + centróide | 12,1 % | 18,2 % | 29,2 % | 6,7 % |
| **Boitatá Wazuh** | **21,2 %** | **31,3 %** | **33,3 %** | **17,3 %** |

**Por evento**, contra os rótulos fracos: 28.309 eventos únicos de validação, sendo 2.459 de ataque. Probabilidade de 0,5 ou mais conta como
"apontou técnica".

| Modelo | top-1 técnica | top-1 sem T1059 | F1 macro | precisão | recall | falso positivo em `normal` |
|---|---:|---:|---:|---:|---:|---:|
| Naive Bayes | 47,2 % | 7,7 % | 0,058 | 68,4 % | 87,0 % | 3,8 % |
| TF-IDF + centróide | 40,4 % | 9,4 % | 0,048 | 35,3 % | 40,9 % | 7,1 % |
| **Boitatá Wazuh** | **50,8 %** | **17,0 %** | **0,139** | **96,0 %** | 58,7 % | **0,23 %** |

Ponderado pela frequência de cada evento, o falso positivo em `normal` cai para 0,06 %, contra 2,4 % do Naive Bayes. Os pesos int8 não
mudam a medida (top-1 de 50,8 % em float32 e em int8). A *surpresa* é a perda média de próxima ficha. Ela fica acima do limite (p99 dos
eventos normais de validação, 3,26) em 16 % dos eventos de ataque e em 2,5 % de todos os eventos de validação.

**Como ler isso.** O modelo é mais conservador que as linhas de base: quase não acusa evento normal e, quando aponta, costuma ser ataque. Mesmo
assim erra a técnica na maioria das vezes. Vai bem em T1059 (94 %), T1021 (87 %) e T1562 (85 %). Quase nunca acerta T1090, T1204, T1546 e
T1547. Os 51 % de top-1 por evento vêm em boa parte do T1059 dos agentes do Empire; sem ele, são 17 %.

**Não há linha de base com a regra do Wazuh** (`rule.mitre.id`). Os dados nunca passaram por um manager Wazuh, então o bloco `rule` dos
exemplos é só um marcador. Num Wazuh real, as regras com MITRE entram junto como segunda fonte de sinal, e essa comparação ainda precisa ser
feita.

## Como funciona

1. **Dados.** Os scripts [`treino/fontes.py`](treino/fontes.py) e [`treino/converter.py`](treino/converter.py) baixam as fontes, conferem o
   SHA-256 e convertem cada evento (NXLog/HELK, Winlogbeat ou XML do Windows) para o formato de alerta do Wazuh
   (`data.win.system`, `data.win.eventdata` em lowerCamelCase, `agent.name`, `timestamp`).
   - 710 gravações: 119 do OTRF e 591 arquivos do Splunk, até 12 por técnica e até 20 MB cada.
2. **Texto compacto.** [`serializar.py`](serializar.py) é o mesmo código no treino e em produção. Ele transforma o alerta numa linha como
   `sysmon 1 | img c:\windows\system32\cmstp.exe | cmd ... | par ...powershell.exe`.
   - Usuário, GUID, SID, IP (vira `<ip:interno>`/`<ip:externo>`), hash, base64, números longos e IDs de técnica escritos em nomes de arquivo
     de laboratório (`<tid>`) são trocados por marcadores.
   - `rule.*` fica de fora, para o modelo não copiar a regra.
3. **Rótulo fraco por evento** ([`treino/rotular.py`](treino/rotular.py)). Cada gravação tem uma técnica nos metadados, mas os eventos dela
   não têm rótulo.
   - Assinaturas vistas em gravações de 3 ou mais técnicas diferentes viram `normal`.
   - A linhagem do atacante é montada assim: processos raros servem de semente e os descendentes são seguidos por GUID e PID. Agentes de nuvem e
     de gestão, o forwarder do Splunk e o download do Atomic Red Team ficam de fora.
   - Só eventos informativos dessa linhagem (criação de processo, acesso a processo, registro e arquivos de interesse, rede, serviço, tarefa,
     logon...) ganham a técnica da gravação.
   - PowerShell codificado vira T1059.
   - Resultado: 1,26 milhão de eventos `normal`, 98 mil com técnica e 335 mil sem rótulo (descartados), em 264 mil assinaturas únicas.
4. **Modelo.** O mesmo GPT do Boitatá ([`../treino/modelo.py`](../treino/modelo.py)).
   - 4 camadas, largura 192, 6 cabeças, contexto 128, BPE de 2.048 fichas; cada ficha tem 3,4 letras em média.
   - Treina ao mesmo tempo a classificação (média das fichas → 56 classes, com suavização de rótulo) e a próxima ficha, que gera a surpresa.
   - Cada lote tem 30 % de `normal`; as técnicas são sorteadas com peso √n.
   - AdamW escrito à mão, 3.000 passos, 55 min em CPU de 4 núcleos. O treino pode ser retomado com `--retomar`.
5. **Exportação.** Pesos int8 com uma escala por linha (2,27 MB) e `modelo.json` com vocabulário, classes, nomes ATT&CK, medidas e as fontes
   com SHA-256. A inferência é NumPy puro, conferida contra o JAX nos testes.
6. **Incidentes.**
   - Eventos com técnica do mesmo host, sem intervalo maior que `--janela`, formam um incidente.
   - As técnicas saem na ordem das táticas (execution → … → impact).
   - Severidade por pontos: quantas táticas, táticas graves (credential-access, lateral-movement, impact…), confiança, `rule.level` do Wazuh,
     eventos anômalos e concordância entre modelo e regra.

```
wazuh/
├── boitata_wazuh.py      conector, inferência NumPy, incidentes, saídas (CLI)
├── serializar.py         alerta do Wazuh → texto compacto (treino = produção)
├── modelo/               modelo.bin (int8) + modelo.json
├── exemplos/             gravação de validação do OTRF + relatório, JSON e camada gerados
├── testes/               unittest + OpenSearch falso em processo
└── treino/               fontes, conversão, rótulos, treino (JAX), medida, exportação
```

## Testes

```bash
python -m unittest discover -s wazuh/testes -v      # 26 testes, só precisa de NumPy
```

| Conferido nos testes | Ainda precisa de um Wazuh de verdade |
|---|---|
| Inferência NumPy igual ao JAX (notas e surpresa) e tokenizador igual ao do treino | Mapeamento real do `wazuh-alerts-*` (campos, `timestamp`, `_id` ordenável) |
| Paginação com `search_after`, filtros de período, agente e nível, limite de eventos, contra um OpenSearch falso via HTTP | TLS de verdade (`--ca`, `--insecure`) e o plugin de segurança do OpenSearch |
| Basic auth, erro 401 sem vazar senha, 404, novas tentativas em 503, sem conexão | Volume: milhões de alertas, desempenho e memória |
| Somente leitura: `PUT`, `DELETE`, `_bulk`, `_doc`, `_delete_by_query` e `_cat` são recusados antes de sair | Alertas que passaram pelas regras do Wazuh (`rule.mitre.id`, `rule.level`) |
| Agrupamento em incidentes, ordem das táticas, severidade, Markdown e Navigator | Linux, macOS e alertas de rede: o modelo só viu Windows |
| Leitura offline: lista, NDJSON, `_search`, `.gz`; CLI `analisar`, `classificar`, `buscar`, `testar` e `info` | Taxa de falso positivo no ambiente real, que é o número que importa |

## Retreinar

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install "jax[cpu]" numpy pyyaml
python wazuh/treino/preparar.py          # baixa OTRF (~560 MB) e Splunk (~950 MB via LFS), converte e rotula (~35 min)
python wazuh/treino/treinar.py --passos 3000        # ~55 min em 4 núcleos; --retomar continua de onde parou
python wazuh/treino/medir.py && python wazuh/treino/exportar.py
```

Os dados brutos ficam em `wazuh/treino/dados/` e `wazuh/treino/saida/`, que estão fora do git.

## Limites

- **Rótulo fraco.** A técnica de cada evento é inferida da gravação inteira pela linhagem de processos, não marcada por gente. Muita atividade
  incidental herda a técnica: o instalador do Brave virou T1090 na gravação do Tor, e o do Zoom virou T1068. Os números por evento medem a
  imitação desse rótulo; os por gravação são mais confiáveis.
- **Só laboratório.** São Windows de laboratório (OTRF e Splunk Attack Range, Atomic Red Team, Empire, Covenant) com pouco ruído de usuário
  real. Num ambiente de produção, espere mais falso positivo do que os 0,23 % medidos. Calibre `--limiar` e `--min-eventos` com alguns dias do
  seu próprio Wazuh antes de confiar.
- **Erra a técnica na maioria das vezes.** Acerta 21 % das gravações no top-1 e 31 % no top-3. É triagem, não detector: confira as evidências
  de cada incidente.
- **Só Windows.** Cobre Sysmon, Security, PowerShell e alguns outros canais do Windows. Linux é serializado, mas o modelo nunca viu um
  exemplo. Cobre 55 técnicas no nível pai (T1003, não T1003.001); as outras não existem para ele.
- **Técnicas revogadas.** O ATT&CK atual revogou T1562 em favor de T1685, mas os conjuntos públicos ainda usam T1562, e o modelo também. O
  relatório mostra os dois.
- **Sem regra do Wazuh no treino.** O conjunto nunca passou por um manager, então a integração com `rule.mitre.id` é heurística e não foi
  medida.

## Dados, licenças e créditos

| Fonte | Licença | Uso |
|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT | 119 gravações Windows. Zip do `master` com SHA-256 `cf1f0137…bc32513`. A gravação em `exemplos/` vem daqui |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Apache-2.0 | 591 arquivos XML do Windows, commit `5950536c`, cada arquivo conferido pelo SHA-256 do ponteiro LFS |
| [MITRE ATT&CK®](https://attack.mitre.org/) | [termos de uso da MITRE](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | nomes e táticas das técnicas |

A lista completa de URLs, commits e SHA-256 de cada arquivo usado está em `modelo/modelo.json` (`fontes`), e `python wazuh/boitata_wazuh.py
info` mostra tudo.

Código MIT, como o resto do repositório. Créditos:
- A arquitetura e o treino vêm do Boitatá, que parte do [Machadinho](https://github.com/mandelli05/machadinho) de Matheus Mandelli (MIT).
- O formato de consulta ao OpenSearch (`search_after` com `unmapped_type`), o perfil de campos do Wazuh e a ideia do servidor falso nos
  testes vêm do Curupira (MIT, mesmo autor).
- Identidade visual: [../docs/IDENTIDADE.md](../docs/IDENTIDADE.md).

ATT&CK® é marca registrada da The MITRE Corporation; Wazuh® é marca da Wazuh, Inc. Este projeto não é afiliado a nenhuma das duas.
