"""Testa o Boitatá inteiro com um comando e diz, em português, o que passou.

    python testar.py                 # modelo, relatório, exemplos e JavaScript
    python testar.py --navegador     # e também a página, num Chromium (precisa do playwright)

Grava relatorio-de-teste.md. Sai com código 0 se tudo passou."""
import argparse
import datetime
import importlib.util
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

AQUI = Path(__file__).resolve().parent


def rodar(*cmd):
    amb = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    r = subprocess.run([str(c) for c in cmd], cwd=AQUI, capture_output=True, text=True, encoding="utf-8", errors="replace", env=amb)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def main():
    a = argparse.ArgumentParser(description="Testa o Boitatá inteiro.")
    a.add_argument("--navegador", action="store_true", help="testa também a página num Chromium (playwright)")
    o = a.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if not importlib.util.find_spec("numpy"):
        raise SystemExit("Falta o NumPy. Rode:  python -m pip install -r requirements.txt")
    linhas = []

    def anota(estado, nome, detalhe=""):
        linhas.append((estado, nome, detalhe))
        print(f"{estado:<7}{nome}" + (f" · {detalhe}" if detalhe else ""), flush=True)

    def etapa(nome, *cmd, confere=lambda s: True):
        passou, saida = rodar(*cmd)
        passou = passou and confere(saida)
        ultima = saida.splitlines()[-1] if saida else ""
        anota("OK" if passou else "FALHA", nome, "" if passou else ultima)
        if not passou:
            print(saida)

    py = sys.executable
    etapa("testes automáticos (modelo, conhecimento, exemplos, servidor)", py, "-m", "unittest", "discover", "-s", "testes")
    etapa("classificar uma frase", py, "boitata.py", "classificar", "APT29 used Mimikatz to dump credentials from LSASS memory.",
          confere=lambda s: "T1003" in s)
    etapa("buscar queries de hunting", py, "boitata.py", "caca", "T1003", "--siem", "wazuh", "-n", "1", confere=lambda s: "data.win" in s)
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        etapa("relatório HTML, camada do Navigator e DeTT&CT", py, "boitata.py", "relatorio", "exemplos/2-ransomware.txt", "--formato", "html",
              "--saida", t / "r.html", "--navigator", t / "c.json", "--dettect", t / "caso",
              confere=lambda s: all((t / f).exists() and (t / f).stat().st_size for f in ("r.html", "c.json", "caso-tecnicas.yaml", "caso-fontes.yaml")))
    if shutil.which("node"):
        etapa("JavaScript da página igual ao treino", "node", "testes/testes.mjs")
    else:
        anota("PULADO", "JavaScript da página", "Node.js não instalado (opcional)")
    if o.navegador:
        if importlib.util.find_spec("playwright"):
            sys.path.insert(0, str(AQUI / "testes"))
            from navegador import testar
            try:
                for nome, passou, detalhe in testar():
                    anota("OK" if passou else "FALHA", "página: " + nome, detalhe)
            except Exception as e:  # sem o Chromium, ou a página não respondeu
                anota("FALHA", "página no navegador", (str(e).splitlines() or ["erro"])[0] + " (rode: python -m playwright install chromium)")
        else:
            anota("FALHA", "página no navegador", "rode: python -m pip install playwright && python -m playwright install chromium")
    falhas = sum(e == "FALHA" for e, _, _ in linhas)
    resumo = f"{sum(e == 'OK' for e, _, _ in linhas)} passaram, {falhas} falharam, {sum(e == 'PULADO' for e, _, _ in linhas)} pulados"
    print(f"\n{'TUDO CERTO' if not falhas else 'ALGO FALHOU'}: {resumo}")
    md = ["# Relatório de teste do Boitatá", "", f"{datetime.datetime.now():%Y-%m-%d %H:%M} · Python {platform.python_version()} · {platform.system()}", "",
          f"**{resumo}**", "", "| Resultado | O que foi testado | Detalhe |", "|---|---|---|"]
    md += [f"| {e} | {n} | {d.replace('|', '/')} |" for e, n, d in linhas]
    (AQUI / "relatorio-de-teste.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("Gravado em relatorio-de-teste.md")
    sys.exit(bool(falhas))


if __name__ == "__main__":
    main()
