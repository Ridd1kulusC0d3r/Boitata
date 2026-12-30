# Casos de demonstração

Textos inventados para este projeto. Os botões da página e os testes usam estes mesmos arquivos.

| Arquivo | Frases | Fora do domínio | Técnicas | Para quê |
|---|---:|---:|---:|---|
| `1-phishing.txt` | 6 | 0 | 6 | caso limpo: todas certas |
| `2-ransomware.txt` | 8 | 1 | 7 | tem dois erros do modelo e uma frase boa descartada, para treinar a revisão |
| `3-fora-do-assunto.txt` | 3 | 3 | 0 | mostra a abstenção, inclusive com português |

```bash
python boitata.py relatorio exemplos/2-ransomware.txt
```

O gabarito do caso 2 está no [guia](../docs/guia.html).
