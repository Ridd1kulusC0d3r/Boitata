#!/bin/sh
# macOS: dois cliques. Linux: ./abrir.command
cd "$(dirname "$0")" || exit 1
if command -v python3 >/dev/null 2>&1; then exec python3 abrir.py "$@"; fi
echo "Python 3 não encontrado. Instale em https://www.python.org/downloads/ e tente de novo."
printf "Enter para fechar. "; read -r _
exit 1
