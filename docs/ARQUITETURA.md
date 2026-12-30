# Arquitetura

O Boitatá é **uma rede só, com duas saídas**. O mesmo GPT minúsculo aprende a continuar texto de CTI e, por cima do
que aprendeu, diz qual técnica ATT&CK uma frase descreve. A parte geradora ainda serve de detector: quando um texto
surpreende demais o modelo, ele não parece CTI, e o rótulo é descartado.

```
texto ─► BPE (1.024 fichas) ─► embeddings + posição (128)
                                   │
                         4 blocos × [atenção causal 6 cabeças ─► MLP 4×]   largura 192
                                   │
                               normalização
                     ┌─────────────┴──────────────┐
           × tabela de fichas (pesos atados)   média das posições
                     │                             │
        notas da próxima ficha (1.024)       × cls ─► notas de técnica (144)
                     │                             │
         surpresa = perda média da frase     softmax ─► top-k técnicas
                     │
       acima do limite p95? ─► "fora do domínio"
```

## Números

| | |
|---|---|
| Parâmetros | 2.028.816 |
| Arquivo de pesos | 2,09 MB (int8, uma escala por linha; vetores em float32) |
| Vocabulário | 1.024 fichas BPE, aprendidas no próprio corpus |
| Contexto | 128 fichas (~370 caracteres) |
| Camadas / cabeças / largura | 4 / 6 / 192 |
| Classes | 144 técnicas ATT&CK (pai), as que têm ≥ 12 exemplos de treino |

## Peças

| Arquivo | Papel |
|---|---|
| `treino/corpus.py` | Baixa o ATT&CK Enterprise (STIX 2.1), limpa citações e links, separa treino/validação **por ator** e monta as frases rotuladas |
| `treino/bpe.py` | Tokenizador BPE escrito do zero (do Machadinho) |
| `treino/modelo.py` | GPT em JAX só com contas de matriz, mais a cabeça de classificação |
| `treino/treinar.py` | AdamW escrito à mão; a cada passo um lote de texto e um de frases rotuladas |
| `treino/medir.py` | Linhas de base, acerto por tática, calibração da surpresa, amostras |
| `treino/exportar.py` | Pesos → int8, `modelo.json`, notas de referência para os testes |
| `boitata.py` | Inferência e CLI em NumPy: classificar, mapear relatório, camada do Navigator, feeds, gerar, caça, IOCs |
| `relatorio.py` | Leitura de texto (PDF colado, listas, abreviações), IOCs, relatório completo em Markdown e HTML |
| `conhecimento.py` | Consulta ao pacote de conhecimento por técnica; escrita dos arquivos do DeTT&CT |
| `ferramentas/montar_conhecimento.py` | Monta `modelo/conhecimento.json.gz` a partir de ATT&CK, SigmaHQ (convertido com pySigma), Curupira e CTID |
| `js/modelo.js` | A mesma conta em JavaScript puro, com cache de atenção |
| `index.html` | A página: cola o texto, vê as técnicas, baixa a camada |
| `testes/` | NumPy e JS contra o JAX, CLI, detector de domínio |

## Decisões e por quê

**Modelo pequeno + conhecimento consultado.** Gerar uma query de Splunk ou uma lista de contramedidas com uma rede de 2 MB
seria pedir alucinação. O modelo só faz o que mede bem (texto → técnica); o resto é consulta por ID a um pacote montado de
fontes revisadas, com link para cada origem. Custa 1,2 MB a mais em vez de um modelo 50× maior. Ver [CONHECIMENTO.md](CONHECIMENTO.md).

**Validação por ator, não por frase.** Um em cada dez grupos/softwares/campanhas (pelo hash do id STIX, estável entre
versões) sai inteiro do treino — inclusive do corpus de texto. Separar por frase deixaria o modelo reconhecer o estilo de um
relatório que já leu; separar por ator mede o que importa: reconhecer o comportamento num ator novo.

**Três versões de cada frase rotulada.** As frases do ATT&CK começam pelo nome de quem fez (“APT28 has used…”). Treinando só
com o nome trocado por `ACTOR`, o acerto em frases com nomes reais ficava em 50%, contra 73% com o marcador: ele tinha aprendido a depender do
marcador. Agora cada frase entra com `ACTOR`, com o nome original e com o nome de outro ator qualquer, e a validação é feita
nas frases com os nomes reais — como um relatório chega. Resultado: 71,5%.

**Técnica pai, não sub-técnica.** T1059.001 vira T1059. Sub-técnicas têm poucos exemplos e muita sobreposição; 2 MB não dão
conta delas com honestidade.

**Surpresa como abstenção.** Um classificador com softmax sempre responde alguma coisa, até para a previsão do tempo. A perda
de próxima ficha já está ali de graça: se a frase surpreende mais que 95% das frases de CTI da validação, a resposta é “não sei”.

**int8 por linha.** Cada linha de cada matriz tem sua escala. A perda de texto e o acerto ficaram iguais aos do float32 na
quarta casa (ver [MODELO.md](MODELO.md)).

**Pesos atados.** A saída de texto usa a mesma tabela da entrada, o que economiza 196 mil parâmetros.
