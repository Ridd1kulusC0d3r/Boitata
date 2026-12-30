# Contribuir

Obrigado pelo interesse. O Boitatá é pequeno de propósito: cada mudança deve manter o modelo leve (≈2 MB) e a
inferência sem dependências além de NumPy (Python) e nenhuma (navegador).

## Antes de abrir um PR

```bash
python -m pip install -r requirements.txt
python testar.py                 # some --navegador se mexeu na página (veja docs/TESTES.md)
```

- **Mudou a arquitetura, o corpus ou o treino?** Rode o ciclo completo (veja [docs/TREINO.md](docs/TREINO.md)) e atualize os
  números do README e do [cartão do modelo](docs/MODELO.md) com o que `treino/medir.py` imprimir. Número sem medida não entra.
- **Mudou `boitata.py` ou `js/modelo.js`?** As duas implementações precisam continuar batendo com o JAX (os testes conferem).
- **Identidade visual:** siga [docs/IDENTIDADE.md](docs/IDENTIDADE.md).
- Mensagens de commit no imperativo, curtas, em português ou inglês.

## O que não aceitamos
Dados de terceiros sem licença clara, amostras de malware, e qualquer uso voltado a identificar ou expor pessoas.
