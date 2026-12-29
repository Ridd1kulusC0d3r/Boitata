# Segurança

## O que o Boitatá faz com seus dados
- **Página:** todo o cálculo roda no navegador. O texto colado não é enviado a lugar nenhum.
- **CLI:** só acessa a rede quando você passa uma URL (`relatorio https://…`) ou usa `feeds`. Respostas são limitadas a 5 MiB,
  só `http(s)` é aceito e o HTML é tratado como texto (scripts não rodam).
- Não há telemetria.

## Limites que importam para segurança
É um classificador de triagem com ~72% de acerto no top-1 (veja o [cartão do modelo](docs/MODELO.md)). Não use a saída
como prova, para atribuição de autoria nem como única fonte de uma decisão de resposta a incidente.

## Como relatar uma vulnerabilidade
Abra um *security advisory* privado em https://github.com/Ridd1kulusC0d3r/Boitata/security/advisories/new
em vez de uma issue pública. Inclua passos para reproduzir.
