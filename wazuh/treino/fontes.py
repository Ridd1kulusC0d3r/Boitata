"""Fontes de telemetria de ataque, públicas e com licença permissiva. Baixa, confere e itera os eventos.

- OTRF Security-Datasets (antigo Mordor), MIT. Gravações de laboratório de técnicas ATT&CK (Empire, Covenant,
  Metasploit, Atomic...), cada uma com metadados YAML que dizem a técnica simulada.
- Splunk attack_data, Apache-2.0. Logs de Sysmon/Security em XML gravados com Atomic Red Team, organizados por técnica.

Nada daqui vai para o git: tudo fica em `wazuh/treino/dados/` (no .gitignore). As URLs e os SHA-256 vão para
`modelo/modelo.json`.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import yaml

AQUI = Path(__file__).parent
DADOS = AQUI / "dados"

OTRF_URL = "https://codeload.github.com/OTRF/Security-Datasets/zip/refs/heads/master"
OTRF_LICENCA = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/LICENSE"  # MIT
SPLUNK_LICENCA = "https://raw.githubusercontent.com/splunk/attack_data/master/LICENSE"  # Apache-2.0
SPLUNK_LFS = "https://media.githubusercontent.com/media/splunk/attack_data/master/"


def sha256(caminho: Path) -> str:
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def baixar(url: str, destino: Path, timeout: int = 1800) -> Path:
    if destino.exists() and destino.stat().st_size > 0:
        return destino
    destino.parent.mkdir(parents=True, exist_ok=True)
    tmp = destino.with_suffix(destino.suffix + ".parcial")
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "boitata-wazuh"}), timeout=timeout) as r, open(tmp, "wb") as f:
        while bloco := r.read(1 << 20):
            f.write(bloco)
    tmp.rename(destino)
    return destino


def _arquivos_internos(bruto: bytes, nome: str):
    """Um .zip/.tar.gz de dataset -> [(nome, bytes)] dos arquivos de eventos (ignora __MACOSX)."""
    if nome.lower().endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(bruto))
        return [(m, z.read(m)) for m in z.namelist() if not m.endswith("/") and "__MACOSX" not in m]
    if nome.endswith((".tar.gz", ".tgz")):
        t = tarfile.open(fileobj=io.BytesIO(bruto))
        return [(m.name, t.extractfile(m).read()) for m in t.getmembers() if m.isfile() and "__MACOSX" not in m.name]
    if nome.endswith(".json"):
        return [(nome, bruto)]
    return []


def parente(t: str) -> str:
    return t.split(".")[0].upper()


def otrf(caminho: Path | None = None):
    """Itera os datasets de host do OTRF: dict(id, titulo, tecnicas, plataforma, arquivo, eventos=[dict bruto])."""
    caminho = caminho or DADOS / "otrf.zip"
    z = zipfile.ZipFile(caminho)
    nomes = set(z.namelist())
    raiz = next(iter(nomes)).split("/")[0]
    for n in sorted(nomes):
        if "/_metadata/" not in n or not n.endswith(".yaml"):
            continue
        m = yaml.safe_load(z.read(n))
        tecnicas = sorted({parente(a["technique"]) for a in (m.get("attack_mappings") or []) if a.get("technique")} - {"T0000"})
        plataforma = [p.lower() for p in (m.get("platform") or [])]
        for f in m.get("files") or []:
            if str(f.get("type", "")).lower() != "host":
                continue
            rel = f["link"].split("/master/")[-1]
            interno = next((x for x in nomes if x.lower() == f"{raiz}/{rel}".lower()), None)
            if interno is None:
                continue
            eventos = []
            for _, conteudo in _arquivos_internos(z.read(interno), interno):
                for linha in conteudo.splitlines():
                    linha = linha.strip()
                    if linha.startswith(b"{"):
                        try:
                            eventos.append(json.loads(linha))
                        except ValueError:
                            pass
            if eventos:
                yield {"id": "otrf:" + rel.split("/")[-1].rsplit(".", 2)[0].replace(".tar", ""), "meta": m.get("id"), "titulo": m.get("title", ""),
                       "tecnicas": tecnicas, "plataforma": plataforma, "arquivo": rel, "fonte": "otrf", "eventos": eventos}


_EVENTO_XML = re.compile(rb"<Event xmlns=.*?</Event>", re.S)
SPLUNK_GIT = "https://github.com/splunk/attack_data.git"


def splunk_repo() -> Path:
    """Clone raso do attack_data SEM o conteúdo LFS (só YAML e ponteiros, ~70 MB)."""
    destino = DADOS / "splunk_repo"
    if not (destino / ".git").exists():
        subprocess.run(["git", "clone", "-q", "--depth", "1", SPLUNK_GIT, str(destino)], check=True,
                       env={**os.environ, "GIT_LFS_SKIP_SMUDGE": "1"})
    return destino


def splunk_indice(max_bytes: int = 20_000_000):
    """YAML do attack_data -> [dict(tecnica pai, caminho, oid sha256, tamanho, diretório)] dos logs de Windows em XML."""
    raiz = splunk_repo()
    out = []
    for yml in sorted((raiz / "datasets" / "attack_techniques").glob("*/*/*.yml")):
        try:
            m = yaml.safe_load(yml.read_text(encoding="utf-8", errors="replace"))
        except yaml.YAMLError:
            continue
        if not isinstance(m, dict):
            continue
        tec = parente(yml.parts[-3])
        for d in m.get("datasets") or []:
            if not isinstance(d, dict):
                continue
            fonte = (str(d.get("source", "")) + " " + str(d.get("sourcetype", ""))).lower()
            if "xmlwineventlog" not in fonte and "wineventlog" not in fonte:
                continue
            rel = str(d.get("path", "")).lstrip("/")
            ponteiro = raiz / rel
            if not ponteiro.exists():
                continue
            txt = ponteiro.read_text(errors="replace")[:500]
            oid, tam = re.search(r"oid sha256:([0-9a-f]{64})", txt), re.search(r"size (\d+)", txt)
            if not oid or not tam or int(tam.group(1)) > max_bytes:
                continue
            out.append({"tecnica": tec, "caminho": rel, "sha256": oid.group(1), "bytes": int(tam.group(1)),
                        "grupo": "splunk:" + "/".join(rel.split("/")[2:4]), "titulo": str(m.get("description", ""))[:160],
                        "canal": str(d.get("source", ""))})
    vistos, unicos = set(), []
    for x in out:
        if x["caminho"] not in vistos:
            vistos.add(x["caminho"]); unicos.append(x)
    return unicos


def splunk_eventos(item: dict) -> list[str]:
    """Baixa um log do LFS do attack_data, confere o SHA-256 do ponteiro e devolve os <Event> em XML."""
    arq = baixar(SPLUNK_LFS + item["caminho"], DADOS / "splunk_lfs" / item["caminho"].replace("/", "__"), timeout=300)
    if sha256(arq) != item["sha256"]:
        arq.unlink()
        raise ValueError("SHA-256 não confere com o ponteiro LFS")
    bruto = arq.read_bytes()
    return [x.decode("utf-8", "replace") for x in _EVENTO_XML.findall(bruto)]
