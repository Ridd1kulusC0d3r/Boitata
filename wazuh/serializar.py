"""Alerta do Wazuh -> uma linha de texto curta que o modelo lê.

Fica num arquivo próprio porque o treino e a inferência precisam da MESMA conta: se a serialização mudar,
o modelo tem de ser treinado de novo. Só biblioteca padrão.

Ideia: guardar o que descreve o comportamento (canal, id do evento, imagem, linha de comando, alvo, acesso pedido...)
e apagar o que só identifica o ambiente (GUIDs, SIDs, PIDs, nomes de usuário, IPs, hashes). Assim o mesmo evento
benigno em duas máquinas vira o mesmo texto, e o modelo aprende comportamento, não o laboratório onde os dados nasceram.

Campos `rule.*` do Wazuh ficam de fora de propósito: os dados de treino não passaram por um manager, então o modelo
nunca os viu. O conector mostra a regra do Wazuh ao lado, como segunda opinião.
"""
from __future__ import annotations

import ipaddress
import re

MAX_CARACTERES = 420

CANAIS = [
    ("sysmon", "sysmon"), ("powershell/operational", "psop"), ("windows powershell", "ps"), ("powershell", "ps"),
    ("security", "sec"), ("system", "sys"), ("wmi-activity", "wmi"), ("taskscheduler", "task"), ("windows defender", "defender"),
    ("terminalservices", "rdp"), ("bits-client", "bits"), ("application", "app"), ("directory service", "ds"),
]

# (campo em data.win.eventdata, rótulo curto, limite de caracteres) — em ordem de importância
CAMPOS = [
    ("image", "img", 90), ("newProcessName", "img", 90), ("processName", "proc", 90), ("sourceImage", "src", 90),
    ("commandLine", "cmd", 220), ("scriptBlockText", "script", 220), ("hostApplication", "host", 120),
    ("parentImage", "par", 80), ("parentProcessName", "par", 80), ("parentCommandLine", "pcmd", 100),
    ("targetImage", "alvo", 90), ("grantedAccess", "acesso", 12), ("callTrace", "pilha", 80),
    ("targetObject", "reg", 140), ("details", "valor", 80), ("eventType", "op", 20),
    ("targetFilename", "arq", 120), ("imageLoaded", "dll", 100), ("signed", "assinado", 6), ("signatureStatus", "assinatura", 12),
    ("pipeName", "pipe", 60), ("queryName", "dns", 80), ("destinationHostname", "dsthost", 60),
    ("destinationIp", "dstip", 0), ("destinationPort", "dstporta", 6), ("sourcePort", "srcporta", 0), ("initiated", "iniciou", 6),
    ("serviceName", "servico", 60), ("imagePath", "binsrv", 120), ("serviceFileName", "binsrv", 120), ("startType", "inicio", 20),
    ("taskName", "tarefa", 80), ("taskContent", "conteudo", 120),
    ("objectName", "obj", 120), ("objectType", "tipoobj", 30), ("accessMask", "mascara", 12), ("accessList", "acessos", 60),
    ("properties", "props", 80), ("operationType", "operacao", 30),
    ("shareName", "share", 40), ("relativeTargetName", "caminho", 80),
    ("logonType", "logon", 4), ("authenticationPackageName", "auth", 20), ("logonProcessName", "proclogon", 20),
    ("ipAddress", "ip", 0), ("workstationName", "estacao", 0),
    ("ticketEncryptionType", "cripto", 10), ("ticketOptions", "opcoes", 12),
    ("subjectUserName", "quem", 30), ("targetUserName", "usuario", 30), ("user", "usuario", 30), ("privilegeList", "privs", 80),
    ("auditPolicyChanges", "auditoria", 40), ("subcategoryGuid", "subcat", 0),
    ("operation", "wmiop", 160), ("consumer", "consumidor", 120), ("destination", "destino", 120),
    ("protocol", "proto", 6),
]

CONHECIDOS = {"system", "local service", "network service", "administrator", "administrador", "anonymous logon", "guest",
              "-", "local system", "trustedinstaller", "dwm-1", "umfd-0", "umfd-1"}

_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?")
_SID = re.compile(r"s-1-5-21(-\d+)+")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEXLONGO = re.compile(r"\b0x[0-9a-f]{9,}\b")
_HASH = re.compile(r"\b[0-9a-f]{16,}\b")
_B64 = re.compile(r"[a-z0-9+/=]{40,}", re.I)
_NUM = re.compile(r"\b\d{5,}\b")
_USUARIO = re.compile(r"(c:\\users\\|c:\\documents and settings\\|/home/)[^\\/\s\"']+")
_ESPACO = re.compile(r"\s+")
_PILHA = re.compile(r"\\([a-z0-9_.-]+)\.(?:dll|exe)\+[0-9a-f]+|unknown\([0-9a-f]+\)")


INTERNAS = [ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def classe_ip(v: str) -> str:
    """IP -> só a classe (interno, externo, local). O endereço em si é do ambiente, não do comportamento."""
    try:
        ip = ipaddress.ip_address(v.strip().replace("::ffff:", ""))
    except ValueError:
        return ""
    if ip.is_loopback:
        return "local"
    if any(ip in r for r in INTERNAS if r.version == ip.version) or ip.is_link_local:
        return "interno"
    if ip.is_multicast or ip.is_unspecified:
        return "outro"
    return "externo"  # inclui as faixas de documentação (RFC 5737), usadas como "externo" nos exemplos


# ID de técnica no texto (c:\atomicredteam\atomics\t1003.001\..., t1218.003_uacbypass.inf): é etiqueta de laboratório,
# não comportamento. Mascarar evita que o modelo "leia a resposta" no nome do arquivo.
_TECNICA = re.compile(r"(?<![a-z0-9])t1\d{3}(?:\.\d{3})?(?!\d)")


def mascarar_tecnica(s: str) -> str:
    return _TECNICA.sub("<tid>", s)


def limpar(v, limite: int = 200) -> str:
    s = mascarar_tecnica(str(v).lower())
    s = _USUARIO.sub(lambda m: m.group(1) + "u", s)
    s = _GUID.sub("<guid>", s)
    s = _SID.sub("<sid>", s)
    s = _IPV4.sub(lambda m: "<ip:" + (classe_ip(m.group(0)) or "?") + ">", s)
    s = _B64.sub("<b64>", s)
    s = _HEXLONGO.sub("<hex>", s)
    s = _HASH.sub("<hash>", s)
    s = _NUM.sub("<n>", s)
    s = _ESPACO.sub(" ", s).strip()
    return s[:limite]


def usuario(v: str) -> str:
    nome = str(v).lower().split("\\")[-1].strip()
    if nome in CONHECIDOS:
        return nome
    if nome.endswith("$"):
        return "<maquina>$"
    return "<u>"


def pilha(v: str) -> str:
    """CallTrace do Sysmon 10 -> só os módulos (e 'unknown', que denuncia código injetado)."""
    mods = [m.group(1) or "unknown" for m in _PILHA.finditer(str(v).lower())]
    vistos = []
    for m in mods:
        if m not in vistos:
            vistos.append(m)
    return "+".join(vistos[:6])


_HOSTAPP = re.compile(r"host ?application ?= ?(.+)", re.I)
_INVOCA = re.compile(r"commandinvocation\(([^)]+)\)", re.I)
_PIPELINE = re.compile(r"command line:\s*(.+)", re.I)


def powershell(e: dict, mensagem: str) -> list[str]:
    """PowerShell 400/600/800/4103: o que importa está espalhado em Message, ContextInfo e Payload."""
    texto = "\n".join(str(x) for x in (e.get("contextInfo", ""), mensagem, e.get("payload", "")) if x)
    out = []
    m = _HOSTAPP.search(texto)
    if m and not e.get("hostApplication"):
        out.append("host " + limpar(m.group(1).split("\r")[0].split("\n")[0], 120))
    cmds = []
    for c in _INVOCA.findall(texto):
        c = c.lower()
        if c not in cmds:
            cmds.append(c)
    if cmds:
        out.append("invoca " + limpar(" ".join(cmds[:6]), 100))
    m = _PIPELINE.search(mensagem or "")
    if m and m.group(1).strip():
        out.append("linha " + limpar(m.group(1).split("\n")[0], 120))
    return out


def canal_curto(c: str) -> str:
    c = (c or "").lower()
    for chave, curto in CANAIS:
        if chave in c:
            return curto
    return re.sub(r"[^a-z0-9]+", "-", c)[:20] or "win"


def serializar(alerta: dict) -> str:
    dados = alerta.get("data") or {}
    win = dados.get("win") if isinstance(dados, dict) else None
    if isinstance(win, dict):
        s, e = win.get("system") or {}, win.get("eventdata") or {}
        partes = [f"{canal_curto(s.get('channel'))} {s.get('eventID', '?')}"]
        vistos = set()
        for campo, rotulo, limite in CAMPOS:
            v = e.get(campo)
            if v in (None, "", "-") or rotulo in vistos and rotulo in ("img", "par", "binsrv", "usuario"):
                continue
            if rotulo in ("quem", "usuario"):
                t = usuario(v)
            elif campo in ("destinationIp", "ipAddress"):
                t = classe_ip(str(v))
            elif campo == "callTrace":
                t = pilha(v)
            elif campo == "workstationName":
                t = "sim"
            elif campo == "sourcePort":
                continue
            else:
                t = limpar(v, limite)
            if t:
                partes.append(f"{rotulo} {t}")
                vistos.add(rotulo)
        if partes[0].startswith(("ps ", "psop ")):
            partes += powershell(e, s.get("message", ""))
        if len(partes) == 1:
            msg = s.get("message", "")
            partes.append(("msg " + limpar(msg.split("\n")[0], 120)) if msg else "prov " + limpar(s.get("providerName", ""), 50))
        texto = " | ".join(partes)
    else:
        dec = (alerta.get("decoder") or {}).get("name", "log")
        extra = []
        if isinstance(dados, dict):
            for k in ("srcuser", "dstuser", "command", "url", "status"):
                if dados.get(k):
                    extra.append(f"{k} {limpar(dados[k], 80)}")
            audit = dados.get("audit") or {}
            for k in ("type", "exe", "command", "key"):
                if isinstance(audit, dict) and audit.get(k):
                    extra.append(f"audit.{k} {limpar(audit[k], 80)}")
        texto = " | ".join([f"linux {limpar(dec, 30)}"] + extra + ["log " + limpar(alerta.get("full_log", ""), 300)])
    return texto[:MAX_CARACTERES]


def plataforma(alerta: dict) -> str:
    dados = alerta.get("data") or {}
    return "windows" if isinstance(dados, dict) and isinstance(dados.get("win"), dict) else "linux"
