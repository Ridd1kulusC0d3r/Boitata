# Guia de uso

Referência da linha de comando. Para começar pela página, com imagens: [guia ilustrado](https://ridd1kulusc0d3r.github.io/Boitata/docs/guia.html).

Requisitos: Python 3.10+ e NumPy. Nada mais. A primeira chamada lê `modelo/modelo.bin` (2 MB) e responde em décimos de segundo.

```bash
git clone https://github.com/Ridd1kulusC0d3r/Boitata.git
cd Boitata
python -m pip install -r requirements.txt
```

## Classificar uma frase

```bash
python boitata.py classificar "APT29 used Mimikatz to dump credentials from LSASS memory." -k 3
```
```
> APT29 used Mimikatz to dump credentials from LSASS memory.  · surpresa 3.43
  T1003   99.8%  OS Credential Dumping  [credential-access]
  T1555    0.1%  Credentials from Password Stores  [credential-access]
  …
```

Várias frases, uma por linha, pelo stdin, com saída JSON:

```bash
cat frases.txt | python boitata.py classificar - --json
```

A **surpresa** é a perda média de próxima ficha. Acima do limite calibrado (`python boitata.py info`) aparece o aviso
*fora do domínio*: o texto não parece CTI e o rótulo não merece confiança.

## Mapear um relatório inteiro

Aceita arquivo de texto, HTML, URL ou `-` (stdin). O texto é quebrado em frases; cada frase pode apontar até 3 técnicas
acima do limiar; frases fora do domínio são descartadas (use `--todas` para mantê-las).

```bash
python boitata.py relatorio analise.txt
python boitata.py relatorio https://exemplo.org/post-de-ameaca.html --limiar 0.4
python boitata.py relatorio analise.txt --json > mapa.json
```

### Camada para o ATT&CK Navigator

```bash
python boitata.py relatorio analise.txt --navigator camada.json
```

Abra https://mitre-attack.github.io/attack-navigator/ → *Open Existing Layer* → *Upload from local*. A nota de cada técnica é o
número de frases que apontaram para ela, e o comentário traz as frases de evidência.

### Relatório completo: hunting, detecção, defesa e resposta

```bash
python boitata.py relatorio analise.txt --formato md   --saida relatorio.md
python boitata.py relatorio analise.txt --formato html --saida relatorio.html --siem splunk wazuh --regras 3
python boitata.py relatorio analise.txt --formato completo > relatorio.json      # tudo em JSON, para automação
```

O relatório traz, nesta ordem: sumário; cadeia de ataque por tática; indicadores (com o mapeamento CVE → técnica do CISA KEV);
e, para cada técnica, as frases de evidência, a descrição, **queries de hunting** para os SIEMs escolhidos (com nível, status,
falsos positivos e link da regra Sigma original), as estratégias de detecção do ATT&CK com seus analíticos e fontes de log, a
telemetria necessária, mitigações, D3FEND, regras ASR, ações de resposta RE&CT e controles mapeados pelo CTID.

| `--siem` | Linguagem | Observação |
|---|---|---|
| `splunk` | SPL | pipeline Windows do pySigma (Sysmon/Security); outras fontes com campos genéricos |
| `elastic` | Lucene | ECS para Windows; serve também no OpenSearch |
| `kql` | KQL | Microsoft Defender XDR advanced hunting (`DeviceProcessEvents` etc.) |
| `sentinel` | KQL | Microsoft Sentinel: ASIM ou, se não der, tabelas do Azure Monitor |
| `wazuh` | Lucene | campos do decoder `eventchannel` (`data.win.eventdata.*`, `data.win.system.*`); no Wazuh Dashboard, troque DQL por Lucene. Mapeamento aproximado: confira no seu índice `wazuh-alerts-*` |

Técnicas citadas pelo ID no texto (`T1059.001`) ou ligadas a um CVE do KEV entram no relatório marcadas com essa origem.

### Arquivos do DeTT&CT

```bash
python boitata.py relatorio analise.txt --dettect caso      # grava caso-tecnicas.yaml e caso-fontes.yaml
```

- `caso-tecnicas.yaml` (`technique-administration` 1.2): as técnicas do caso, com pontuação de detecção `-1` e de visibilidade `0`
  para você preencher.
- `caso-fontes.yaml` (`data-source-administration` 1.1): os componentes de dados que essas técnicas pedem, ainda não registrados.

Abra no [DeTT&CT Editor](https://rabobank-cdc.github.io/dettect-editor/) ou use `python dettect.py ds -fd caso-fontes.yaml` no DeTT&CT.

## Hunting por técnica

Sem texto nem modelo: consulta o pacote direto pelo ID.

```bash
python boitata.py caca T1003                       # todos os SIEMs, 3 regras cada
python boitata.py caca T1059.001 T1547 --siem kql -n 5
python boitata.py caca T1021 --json | jq '.[0].regras.splunk[].query'
```

## Indicadores

```bash
python boitata.py iocs analise.txt                 # IPs, domínios, URLs, hashes, e-mails, CVEs, IDs ATT&CK
python boitata.py iocs - --json < post.html
```

Desfaz ofuscação comum (`hxxp`, `[.]`, `(dot)`, `[at]`), ignora IPs privados e nomes de arquivo com cara de domínio (`cmd.exe`).

## Marcar itens de feeds RSS/Atom

```bash
python boitata.py feeds                       # usa feeds/osint.txt
python boitata.py feeds minhas_fontes.txt --limit 5
```

Para cada item: título, link e as técnicas acima do limiar (título + resumo do feed). Itens fora do assunto tendem a sair
como *sem técnica acima do limiar*.

## Leitura do texto

Relatórios chegam colados de PDF, com linhas partidas no meio da frase, listas e abreviações. A leitura junta a linha com a
seguinte quando a frase claramente continua, trata cada item de lista como frase, não corta em `e.g.`/`i.e.`/`Fig.` e divide
frases longas demais para o contexto de 128 fichas. A página usa a mesma regra.

## Gerar texto

```bash
python boitata.py gerar "APT29 has used" -n 40 --ousadia 0.7 --semente 1
```

É uma curiosidade, não um recurso: 2 MB escrevem frases com cara de ATT&CK, mas perdem o fio rápido e inventam.

## Página no navegador

```bash
python abrir.py      # porta 8000 ou a próxima livre; só esta máquina enxerga
```

Tudo roda no navegador. A mesma página está em https://ridd1kulusc0d3r.github.io/Boitata/. As frases que ficaram sem técnica
aparecem no fim da tabela, com o motivo e o palpite do modelo.

## Em Python

```python
from boitata import Boitata, mapear
b = Boitata()
b.classificar(["The malware uses a scheduled task for persistence."], k=3)
mapear(b, open("analise.txt").read(), limiar=0.35)["tecnicas"]
```

## Pipelines de shell

```bash
# um mapa JSON por relatório
mkdir -p mapas
for f in relatorios/*.txt; do
  python boitata.py relatorio "$f" --json > "mapas/$(basename "$f" .txt).json"
done
```

```bash
# as 15 técnicas que aparecem em mais relatórios
python - <<'PY'
import collections, glob, json
conta = collections.Counter(t["tecnica"] + " " + t["nome"] for f in glob.glob("mapas/*.json") for t in json.load(open(f))["tecnicas"])
for tecnica, n in conta.most_common(15):
    print(f"{n:3d}  {tecnica}")
PY
```

## Boas práticas

- Trate a saída como **triagem**: confira sempre as frases de evidência.
- O modelo leu **inglês**. Texto em português tende a cair como fora do domínio.
- Frases curtas e objetivas (“X used Y to do Z”) funcionam melhor que parágrafos longos.
- Não use para atribuir autoria: o modelo foi treinado justamente para ignorar quem fez.
