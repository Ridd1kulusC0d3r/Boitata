"""Baixa e limpa o MITRE ATT&CK Enterprise (STIX 2.1) para o treino do Boitatá.

Sai daqui:
  * um corpus de texto (descrições de técnicas, grupos, softwares, campanhas, mitigações, detecções e
    exemplos de procedimento) para o modelo aprender a "falar CTI";
  * um conjunto rotulado: frase de procedimento -> técnica ATT&CK (pai, ex. T1059), para a cabeça de classificação.

A validação é separada por *quem* executa (grupo/software/campanha), não por frase: um em cada dez atores vai
inteiro para fora do treino, e as frases dele também não entram no corpus de texto. Assim a nota mede se o modelo
reconhece o comportamento num ator que nunca viu, e não se decorou o estilo de um relatório.

No texto rotulado, o nome do ator vira ACTOR: o modelo precisa reconhecer o que foi feito, não quem fez.
"""
import hashlib
import json
import re
import sys
import urllib.request
from collections import Counter
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
PASTA = Path(__file__).parent / "dados"
MINIMO = 12  # exemplos de treino para uma técnica virar classe
ATOR = "ACTOR"

TROCAS = {"“": '"', "”": '"', "‘": "'", "’": "'", "´": "'", "—": "-", "–": "-", "…": "...", "\xa0": " ", "\t": " ",
          "\r": "", "×": "x", "→": "->", "é": "e", "è": "e", "á": "a", "ó": "o", "ü": "u", "ö": "o", "ä": "a", "í": "i"}
PERMITIDOS = set(chr(c) for c in range(32, 127)) | {"\n"}


def limpar(texto: str) -> str:
    texto = re.sub(r"\(Citation:[^)]*\)", "", texto or "")
    texto = re.sub(r"\[([^\]]+)\]\((?:https?://)[^)]*\)", r"\1", texto)  # [nome](link) -> nome
    texto = re.sub(r"</?code>|`", "", texto)
    texto = re.sub(r"<[^>]{1,40}>", "", texto)
    for de, para in TROCAS.items():
        texto = texto.replace(de, para)
    texto = "".join(c for c in texto if c in PERMITIDOS)
    texto = re.sub(r"[ ]+", " ", texto)
    texto = re.sub(r" ?\n[\n ]*", "\n", texto)
    return texto.strip()


def tid(obj):
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id", "")
    return ""


def vivo(o):
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def fora(stix_id: str) -> bool:
    """Um em cada dez atores (pelo hash do id, estável entre versões do ATT&CK) fica na validação."""
    return int(hashlib.sha1(stix_id.encode()).hexdigest(), 16) % 10 == 3


def baixar():
    PASTA.mkdir(exist_ok=True)
    arq = PASTA / "enterprise-attack.json"
    if not arq.exists():
        print("baixando ATT&CK Enterprise...", file=sys.stderr)
        arq.write_bytes(urllib.request.urlopen(URL, timeout=120).read())
    return json.loads(arq.read_text(encoding="utf-8"))


def carregar():
    """Devolve (texto_treino, texto_validacao, rotulados_treino, rotulados_validacao, tecnicas)."""
    d = baixar()
    obj = {o["id"]: o for o in d["objects"] if vivo(o)}
    versao = next((o.get("x_mitre_version", "") for o in d["objects"] if o["type"] == "x-mitre-matrix"), "")

    tecnicas = {}
    for o in obj.values():
        if o["type"] == "attack-pattern" and tid(o):
            t = tid(o)
            tecnicas[t] = {"nome": o["name"], "taticas": [k["phase_name"] for k in o.get("kill_chain_phases", [])]}
    pais = {t: v for t, v in tecnicas.items() if "." not in t}

    textos, rot_t, rot_v, texto_v = [], [], [], []
    for o in obj.values():
        if o["type"] in {"attack-pattern", "intrusion-set", "malware", "tool", "campaign", "course-of-action",
                         "x-mitre-tactic", "x-mitre-data-component", "x-mitre-data-source",
                         "x-mitre-detection-strategy", "x-mitre-analytic"} and o.get("description"):
            if o["type"] in {"intrusion-set", "malware", "tool", "campaign"} and fora(o["id"]):
                texto_v.append(f"{o['name']}\n{limpar(o['description'])}")
                continue
            cab = f"{tid(o)} {o['name']}".strip()
            textos.append(f"{cab}\n{limpar(o['description'])}")
    for o in obj.values():
        if o["type"] != "relationship" or not o.get("description"):
            continue
        fonte, alvo = obj.get(o["source_ref"]), obj.get(o["target_ref"])
        if not fonte or not alvo:
            continue
        frase = limpar(o["description"])
        if len(frase) < 20:
            continue
        validar = fora(fonte["id"])
        (texto_v if validar else textos).append(frase)
        if o.get("relationship_type") == "uses" and alvo["type"] == "attack-pattern" and fonte["type"] != "attack-pattern":
            t, original = tid(alvo).split(".")[0], frase
            nomes = sorted({fonte["name"], *fonte.get("aliases", []), *fonte.get("x_mitre_aliases", [])}, key=len, reverse=True)
            for n in nomes:
                if len(n) > 2:
                    frase = re.sub(rf"(?<![\w-]){re.escape(n)}(?![\w-])", ATOR, frase)
            (rot_v if validar else rot_t).append({"texto": frase, "original": original, "tecnica": t, "fonte": fonte["name"]})

    conta = Counter(r["tecnica"] for r in rot_t)
    classes = sorted(t for t, n in conta.items() if n >= MINIMO and t in pais)
    rot_t = [r for r in rot_t if r["tecnica"] in classes]
    rot_v = [r for r in rot_v if r["tecnica"] in classes]
    meta = {"versao_attack": versao, "classes": classes, "tecnicas": {t: pais[t] for t in classes},
            "todas": {t: v["nome"] for t, v in tecnicas.items()}}
    return "\n".join(textos), "\n".join(texto_v), rot_t, rot_v, meta


if __name__ == "__main__":
    t, v, rt, rv, meta = carregar()
    print(f"ATT&CK {meta['versao_attack']} | texto treino {len(t):,} letras | validação {len(v):,} | "
          f"rotulados {len(rt):,} treino / {len(rv):,} validação | {len(meta['classes'])} técnicas-classe", file=sys.stderr)
    for r in rt[:5]:
        print(r)
    print(t[100_000:100_600])
