# Como testar

```bash
python -m pip install -r requirements.txt
python testar.py                  # um comando, resposta em português
```

Com a página num navegador de verdade:

```bash
python -m pip install playwright
python -m playwright install chromium
python testar.py --navegador
```

O resultado vai para `relatorio-de-teste.md` (fora do git). O código de saída é 0 só quando tudo passa.

## O que cada teste cobre

| Arquivo | Confere |
|---|---|
| `testes/test_boitata.py` | as contas em NumPy contra o JAX, leitura de texto, Navigator |
| `testes/test_conhecimento.py` | pacote de conhecimento, relatório, IOCs, DeTT&CT |
| `testes/test_exemplos.py` | os três casos de `exemplos/` e o servidor de `abrir.py` |
| `testes/testes.mjs` | o JavaScript da página contra o JAX (precisa do Node.js) |
| `testes/navegador.py` | cada controle da página, os downloads, celular e ausência de tráfego de rede |

`navegador.py` também testa a página publicada:

```bash
python testes/navegador.py --url https://ridd1kulusc0d3r.github.io/Boitata/
```

## Último resultado

30/12/2026, Linux, Chromium: **23 verificações passaram, nenhuma falhou**. A cada push, o workflow
[`uso.yml`](../.github/workflows/uso.yml) repete `testar.py` em Windows, macOS e Linux, e a página no Linux.

## O que estes testes não provam

- Que o modelo acerta o seu relatório: a medida de acerto está no [cartão do modelo](MODELO.md) (71,5% na primeira opção).
- Que as queries funcionam no seu SIEM: elas não foram executadas num Splunk, Elastic, Defender, Sentinel ou Wazuh reais.
- Que a camada abre no ATT&CK Navigator: o teste confere o conteúdo do arquivo, não a importação.
