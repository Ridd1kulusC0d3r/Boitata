# Cartão do modelo · Boitatá v1.0

| | |
|---|---|
| Tipo | GPT só de decodificador, treinado do zero, com cabeça de classificação |
| Tamanho | 2.028.816 parâmetros · 2,09 MB de pesos int8 (+36 KB de vocabulário e metadados) |
| Entrada | texto em inglês, até 128 fichas BPE por frase (~370 caracteres) |
| Saídas | probabilidade de 144 técnicas MITRE ATT&CK Enterprise (nível pai) · surpresa (perda de próxima ficha) · continuação de texto |
| Dados | MITRE ATT&CK Enterprise, STIX 2.1 (SHA-256 em `modelo/modelo.json`) |
| Treino | 3.000 passos, CPU de 4 núcleos, 43 minutos |
| Licença | código MIT · dados sob os termos da MITRE |

## Uso pretendido
Triagem de texto de inteligência de ameaças: marcar frases de relatórios, posts e feeds com técnicas ATT&CK prováveis,
gerar um rascunho de camada do ATT&CK Navigator e separar o que parece CTI do que não parece. **Sempre com revisão humana.**

## Fora do escopo
Atribuição de autoria; decisão automática de resposta a incidente; texto em outros idiomas; sub-técnicas; perguntas e respostas;
qualquer uso voltado a identificar ou monitorar pessoas.

## Avaliação
Recorte de validação **por ator**: um em cada dez grupos, softwares e campanhas fica inteiro fora do treino, inclusive do corpus
de texto. São 1.977 frases de procedimento de atores que o modelo nunca viu, com os nomes reais como aparecem no ATT&CK.

### Frase → técnica (144 classes)

| Modelo | Top-1 | Top-5 | F1 macro |
|---|---:|---:|---:|
| Classe mais comum | 6,2% | 19,2% | 0,001 |
| Naive Bayes de palavras | 51,2% | 72,9% | 0,215 |
| TF-IDF + centróide (cosseno) | 69,0% | **91,3%** | **0,615** |
| **Boitatá** (nomes reais) | **71,5%** | 90,3% | 0,562 |
| Boitatá (nome trocado por `ACTOR`) | 73,3% | 91,0% | 0,577 |

O Boitatá ganha no top-1, empata no top-5 e **perde no F1 macro**: acerta mais as técnicas frequentes e menos as raras.
O TF-IDF é uma linha de base forte e mais simples; o Boitatá traz em troca a surpresa e roda no mesmo arquivo de 2 MB.

Com o treino só em frases com `ACTOR`, o top-1 com nomes reais era de **50,1%**. As três variantes de nome levaram a 71,5%.

### Acerto top-1 por tática (técnica certa pertence à tática)

| Tática | Frases | Top-1 |
|---|---:|---:|
| discovery | 377 | 80% |
| execution | 260 | 79% |
| stealth | 418 | 77% |
| command-and-control | 259 | 75% |
| privilege-escalation | 182 | 74% |
| collection | 166 | 70% |
| credential-access | 129 | 69% |
| initial-access | 77 | 69% |
| persistence | 180 | 67% |
| defense-impairment | 75 | 63% |
| exfiltration | 45 | 62% |
| impact | 46 | 57% |
| resource-development | 66 | 56% |
| reconnaissance | 12 | 50% |
| lateral-movement | 47 | 45% |

### Detector de fora do domínio
Limite = percentil 95 da surpresa nas frases de validação (5,33; mediana 4,40).

| Texto | Frases | Marcadas como fora |
|---|---:|---:|
| CTI de atores nunca vistos | 1.977 | 5% (por construção) |
| Texto comum em português (`treino/fora_pt.txt`) | 32 | **100%** |
| GPL-3 (inglês jurídico) | 548 | 24% |

Pega bem outro idioma e pega pouco o inglês técnico que não é CTI. Nas frases de CTI que passam do limite, o top-1 cai de 72% para 62%.

### Texto (próxima ficha, validação)

| Modelo | Perda por ficha |
|---|---:|
| Acaso | 6,93 |
| Trigramas com interpolação | **3,27** |
| Boitatá | 3,77 |

Ao contrário do Machadinho, aqui os trigramas vencem na perda de texto: o corpus é pequeno (1,24 milhão de fichas), repetitivo e
cheio de nomes próprios e números. O texto gerado é fraco e repete palavras. A geração fica como curiosidade; o valor está na classificação.

### Compressão e implementações

| | Perda de texto | Top-1 |
|---|---:|---:|
| float32 (JAX) | 3,7662 | 71,52% |
| int8 | 3,7660 | 71,57% |

NumPy e JavaScript reproduzem as notas do JAX com diferença máxima de ~1e-5 (conferido em `testes/`).

## O que não é do modelo

Queries de hunting, regras, D3FEND, RE&CT, CTID e DeTT&CT **não** saem da rede: são consultas por ID a
`modelo/conhecimento.json.gz` ([CONHECIMENTO.md](CONHECIMENTO.md)). Se o modelo erra a técnica, o relatório traz as queries da
técnica errada. Por isso cada técnica vem com as frases de evidência e a confiança.

## Limitações e riscos
- **Erra cerca de 3 em cada 10 frases** no top-1. Use o top-3 e as evidências.
- Uma frase com duas técnicas divide a probabilidade; o mapeamento de relatório considera até 3 técnicas por frase acima do limiar.
- Só técnicas com ≥ 12 exemplos viram classe (144 de 227 técnicas pai ativas). As outras nunca aparecem na saída.
- Conhece o vocabulário do ATT&CK; jargão novo, nomes de ferramentas recentes e texto informal pioram o resultado.
- Herdou os vieses da cobertura do ATT&CK: técnicas de Windows e de atores bem documentados aparecem mais.
- O marcador `ACTOR` (ou "The actor") aumenta a surpresa; prefira o texto como ele vem.
