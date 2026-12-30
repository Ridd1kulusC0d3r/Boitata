"""Abre a página num Chromium e usa cada controle, como uma pessoa faria.

    python -m pip install playwright
    python -m playwright install chromium
    python testes/navegador.py                       # a cópia local
    python testes/navegador.py --url https://ridd1kulusc0d3r.github.io/Boitata/     # a publicada"""
import argparse
import json
import sys
import threading
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from abrir import servidor  # noqa: E402


def testar(url: str | None = None):
    """Devolve [(o que foi conferido, passou, detalhe)]."""
    from playwright.sync_api import sync_playwright
    res, s = [], None
    if not url:
        s = servidor(0)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{s.server_port}/"

    def ok(nome, passou, detalhe=""):
        res.append((nome, bool(passou), str(detalhe)))

    with sync_playwright() as pw:
        nav = pw.chromium.launch()
        pg = nav.new_context(accept_downloads=True).new_page()
        erros, pedidos = [], []
        pg.on("pageerror", lambda e: erros.append(str(e)))
        pg.on("console", lambda m: erros.append(m.text) if m.type == "error" else None)
        pg.on("request", lambda r: pedidos.append(r.url))
        ids = lambda: {e.inner_text() for e in pg.query_selector_all("#res .id")}
        resumo = lambda: pg.inner_text("#resumo")

        def exemplo(nome, comeca):
            pg.click(f'[data-exemplo="{nome}"]')
            pg.wait_for_function("t => document.querySelector('#resumo').textContent.startsWith(t)", arg=comeca)

        pg.goto(url)
        pg.wait_for_function("!document.querySelector('#mapear').disabled", timeout=60000)
        pg.wait_for_function("[...document.querySelectorAll('#res summary')].some(e => /hunting · [1-9]/.test(e.textContent))", timeout=60000)
        ok("o modelo e o pacote de conhecimento carregam", "144 técnicas" in pg.inner_text("#estado"), pg.inner_text("#estado"))
        exemplo("1-phishing.txt", "6 frases")
        ok("exemplo phishing", ids() == {"T1566", "T1059", "T1053", "T1003", "T1560", "T1041"}, resumo())
        exemplo("2-ransomware.txt", "8 frases")
        ok("exemplo ransomware", ids() == {"T1190", "T1685", "T1021", "T1003", "T1490", "T1078", "T1135"}, resumo())
        ok("frase descartada aparece com o palpite", "Rclone" in pg.text_content("#revisar") and "T1567" in pg.text_content("#revisar"))
        for siem in ("splunk", "elastic", "kql", "sentinel", "wazuh"):
            pg.select_option("#siem", siem)
            n = pg.locator("#res pre").count()
            ok(f"queries para {siem}", n > 0, f"{n} queries")
        with pg.expect_download() as d:
            pg.click("#layer")
        camada = json.loads(Path(d.value.path()).read_text(encoding="utf-8"))
        ok("camada do Navigator", {t["techniqueID"] for t in camada["techniques"]} == ids(), d.value.suggested_filename)
        with pg.expect_download() as d:
            pg.click("#md")
        md = Path(d.value.path()).read_text(encoding="utf-8")
        ok("relatório em Markdown", "### Hunting" in md and "Frases sem técnica" in md, f"{len(md)} caracteres")
        antes = len(ids()); pg.fill("#limiar", "0.9")
        ok("a confiança mínima filtra", 0 < len(ids()) < antes, f"{antes} → {len(ids())} técnicas a 90%")
        pg.fill("#limiar", "0.35")
        exemplo("3-fora-do-assunto.txt", "3 frases")
        ok("texto fora do assunto fica sem técnica", not ids(), resumo())
        pg.fill("#texto", "<img src=x onerror=alert(1)> The attackers used PowerShell to download a payload."); pg.click("#mapear")
        ok("HTML colado não vira HTML", pg.locator("#res img, #revisar img").count() == 0)
        n = len(pedidos); pg.fill("#texto", "The actor used Mimikatz to dump credentials from LSASS memory."); pg.click("#mapear")
        ok("o texto colado não gera tráfego de rede", len(pedidos) == n)
        pg.set_viewport_size({"width": 390, "height": 844})
        ok("cabe na tela do celular", pg.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        ok("nenhum erro no console", not erros, "; ".join(erros))
        pg2 = nav.new_page(); pg2.goto((RAIZ / "index.html").as_uri())
        ok("dois cliques no index.html mostra o aviso", pg2.is_visible("#local"))
        nav.close()
    if s:
        s.shutdown(); s.server_close()
    return res


if __name__ == "__main__":
    a = argparse.ArgumentParser(); a.add_argument("--url")
    r = testar(a.parse_args().url)
    for nome, passou, detalhe in r:
        print("OK   " if passou else "FALHA", nome, f"· {detalhe}" if detalhe else "")
    sys.exit(not all(p for _, p, _ in r))
