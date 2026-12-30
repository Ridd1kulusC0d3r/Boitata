"""Abre a página do Boitatá no navegador, por um servidor que só esta máquina enxerga.

    python abrir.py              # porta 8000, ou a próxima livre
    python abrir.py --porta 9000
    python abrir.py --sem-navegador

Só biblioteca padrão: a página não precisa nem de NumPy."""
import argparse
import webbrowser
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

AQUI = Path(__file__).resolve().parent


class Pagina(SimpleHTTPRequestHandler):
    # no Windows o registro pode dizer que .js é text/plain, e aí o navegador recusa o módulo
    TIPOS = {".js": "text/javascript", ".mjs": "text/javascript", ".json": "application/json", ".svg": "image/svg+xml",
             ".html": "text/html; charset=utf-8", ".txt": "text/plain; charset=utf-8",
             ".bin": "application/octet-stream", ".gz": "application/octet-stream"}

    def guess_type(self, path):
        return self.TIPOS.get(Path(path).suffix.lower()) or super().guess_type(path)

    def end_headers(self):
        self.send_header("Cache-Control", "no-cache")  # depois de um git pull, a página nova aparece
        super().end_headers()

    def log_message(self, *args):
        pass


def servidor(porta: int = 8000, tentativas: int = 20) -> ThreadingHTTPServer:
    """Primeira porta livre a partir da pedida (0 = o sistema escolhe). Escuta só em 127.0.0.1."""
    ThreadingHTTPServer.allow_reuse_address = False  # no Windows, reusar esconderia uma porta ocupada
    for p in range(porta, porta + tentativas):
        try:
            return ThreadingHTTPServer(("127.0.0.1", p), partial(Pagina, directory=str(AQUI)))
        except OSError:
            continue
    raise SystemExit(f"nenhuma porta livre entre {porta} e {porta + tentativas - 1}; tente --porta 9000")


def main():
    a = argparse.ArgumentParser(description="Abre a página do Boitatá no navegador.")
    a.add_argument("--porta", type=int, default=8000)
    a.add_argument("--sem-navegador", action="store_true", help="só liga o servidor e mostra o endereço")
    o = a.parse_args()
    s = servidor(o.porta)
    url = f"http://localhost:{s.server_port}/"
    print(f"Boitatá em {url}\nDeixe esta janela aberta. Para encerrar: Ctrl+C.", flush=True)
    if not o.sem_navegador:
        webbrowser.open(url)
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        print("\nencerrado")
    finally:
        s.server_close()


if __name__ == "__main__":
    main()
