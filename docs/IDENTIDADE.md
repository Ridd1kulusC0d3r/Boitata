# Identidade visual

## O nome
**Boitatá** é a serpente de fogo do folclore brasileiro, registrada desde o século XVI (o “baetatá” da carta de Anchieta, 1560).
Guarda as matas, enxerga tudo com olhos de fogo e persegue quem as incendeia. Um bom patrono para quem lê relatórios de
ameaça procurando o rastro do invasor.

Escreve-se **Boitatá**, com acento. Em identificadores técnicos (repositório, pacote, comando): `boitata`.

## O símbolo
Uma serpente que sobe em S — a linha de texto sendo lida, ficha por ficha. As escamas são as fichas; o olho aberto é o
modelo que enxerga; as faíscas são as técnicas que ele aponta. No banner, a matriz ATT&CK ao fundo com algumas células acesas.

| Arquivo | Uso |
|---|---|
| `assets/logo.svg` | ícone quadrado (avatar, cabeçalho da página, documentação) |
| `assets/favicon.svg` | aba do navegador, 32 px |
| `assets/banner.svg` | topo do README (1280×400) |
| `assets/social.svg` / `social.png` | prévia de link e *social preview* do GitHub (1280×640) |

Para usar a prévia social: *Settings → General → Social preview → Upload* com `assets/social.png`.

## Cores

| Nome | Hex | Papel |
|---|---|---|
| Noite | `#0f1115` | fundo |
| Carvão | `#161a21` | superfícies, campos |
| Cinza-linha | `#262a33` | bordas, grade |
| Brasa | `#e8590c` | cor principal: marca, botões, células acesas |
| Chama | `#ffb36b` | destaque: identificadores de técnica, links |
| Faísca | `#fff3c4` | o brilho do olho; início dos gradientes |
| Rubro | `#7a1e00` | fim da cauda; sombra do gradiente |
| Osso | `#e8e6e1` | texto principal |
| Cinza | `#9a968c` | texto secundário |

Gradiente do corpo: `#7a1e00 → #e8590c → #ffb36b`, da cauda para a cabeça.

## Tipografia
Fontes do sistema, para a página continuar com 2 MB e zero requisições extras:
- títulos e texto: `system-ui` (Segoe UI, SF, Inter…), título em peso 800;
- identificadores (T1059), comandos e o subtítulo “ATT&CK em 2 MB”: `ui-monospace`.

## Regras
- Fundo escuro sempre. Sobre fundo claro, use o logo com seu quadrado escuro, nunca a serpente solta.
- Não distorça, não gire, não troque as cores do gradiente.
- Respiro mínimo em volta do logo: um quarto da sua largura.
- “ATT&CK” é marca da MITRE: use como referência ao framework, nunca como parte do nome do projeto.
