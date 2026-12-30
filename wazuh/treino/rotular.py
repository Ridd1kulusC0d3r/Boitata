"""Rótulos fracos por evento, a partir de rótulos por dataset. Este é o ponto mais frágil do projeto; leia antes de confiar.

Os datasets públicos dizem QUAL técnica foi simulada numa gravação, não QUAIS eventos são do ataque: uma gravação de
"dump de SAM com esentutl" tem 900 eventos, dos quais uns 20 são do ataque e o resto é o Windows trabalhando. Para
transformar isso em rótulo por evento usamos três regras, todas documentadas em wazuh/README.md:

1. Ambiente (rótulo `normal`): a assinatura do evento (o texto serializado, que já não tem PID, GUID, usuário nem IP)
   aparece em gravações de >= 3 técnicas diferentes. O que se repete em ataques diferentes é o pano de fundo.
2. Linhagem do ataque (rótulo = técnica do dataset): processos criados por eventos de criação de processo RAROS
   (assinatura vista em < 3 técnicas) e que não são de uma lista curta de processos do sistema viram "sementes";
   sementes e todos os descendentes formam o conjunto do atacante. Todo evento raro cujo ator está nesse conjunto
   recebe a técnica do dataset. Em gravações com várias técnicas, só rotulamos quando uma pista textual (PISTAS)
   aponta uma das técnicas da gravação; o resto fica sem rótulo.
3. Infraestrutura do atacante que se repete entre gravações (o mesmo stager do Empire em 40 datasets) seria
   "ambiente" pela regra 1. A lista INFRA corrige isso com poucos padrões explícitos.

O resto (eventos raros fora da linhagem) fica SEM rótulo: entra só no treino de texto (surpresa), nunca na classificação.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

AMBIENTE_MIN_TECNICAS = 3
CRIACAO = {("sysmon", "1"), ("sec", "4688")}

# Processos do próprio Windows que nascem o tempo todo; uma criação rara deles não é semente de ataque.
SISTEMA = {
    "svchost.exe", "conhost.exe", "taskhostw.exe", "backgroundtaskhost.exe", "runtimebroker.exe", "searchprotocolhost.exe",
    "searchfilterhost.exe", "searchindexer.exe", "wmiadap.exe", "wmiapsrv.exe", "dllhost.exe", "consent.exe", "mpcmdrun.exe",
    "msmpeng.exe", "compattelrunner.exe", "sppsvc.exe", "tiworker.exe", "trustedinstaller.exe", "sihclient.exe",
    "usoclient.exe", "usocoreworker.exe", "mousocoreworker.exe", "smartscreen.exe", "vboxtray.exe", "vboxservice.exe",
    "wermgr.exe", "werfault.exe", "audiodg.exe", "ctfmon.exe", "sdiagnhost.exe", "devicecensus.exe", "taskeng.exe",
    "musnotification.exe", "musnotificationux.exe", "wuauclt.exe.update", "slui.exe", "sppextcomobj.exe", "msiexec.exe",
    "logonui.exe", "userinit.exe", "dwm.exe", "fontdrvhost.exe", "winlogon.exe", "csrss.exe", "smss.exe", "wininit.exe",
    "lsass.exe", "services.exe", "spoolsv.exe", "searchui.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "applicationframehost.exe", "systemsettings.exe", "settingsynchost.exe", "smartscreen.exe", "securityhealthservice.exe",
    "securityhealthsystray.exe", "nissrv.exe", "omadmclient.exe", "deviceenroller.exe", "gpupdate.exe", "mobsync.exe",
    "taskmgr.exe.bg", "upfc.exe", "sedsvc.exe", "remsh.exe", "osrss.exe", "waasmedicagent.exe", "disksnapshot.exe",
    "aggregatorhost.exe", "mpdefendercoreservice.exe", "microsoftedgeupdate.exe", "googleupdate.exe", "onedrive.exe",
    "filecoauth.exe", "officeclicktorun.exe", "ngen.exe", "ngentask.exe", "mscorsvw.exe", "explorer.exe", "sysmon.exe", "sysmon64.exe", "sppsvc", "unregmp2.exe", "ie4uinit.exe", "wsqmcons.exe", "defrag.exe",
}

# Padrões de infraestrutura do atacante que se repetem entre gravações (stagers de C2). Texto já serializado.
INFRA = [
    (re.compile(r"powershell(\.exe)?\"? [^|]*-(enc|encodedcommand|ec)\b"), "T1059"),
    (re.compile(r"host [^|]*powershell[^|]* -(enc|encodedcommand|ec)\b"), "T1059"),
    (re.compile(r"\| script [^|]*(system\.convert\]::frombase64string|iex|invoke-expression)"), "T1059"),
]

# Pistas para gravações com várias técnicas: só valem se a técnica estiver na lista da gravação.
PISTAS = [
    (re.compile(r"\bsysteminfo\b|\bhostname(\.exe)?\b|get-computerinfo|\bver\b"), "T1082"),
    (re.compile(r"\bwhoami\b|\bquser\b|query user"), "T1033"),
    (re.compile(r"\btasklist\b|get-process|\bps\b -"), "T1057"),
    (re.compile(r"lsass|procdump|comsvcs|minidump|sekurlsa|mimikatz|nanodump|dumpert|ntds\.dit|\\config\\sam"), "T1003"),
    (re.compile(r"reg(\.exe)?\"? query|\breg query"), "T1012"),
    (re.compile(r"certutil[^|]*urlcache|bitsadmin|invoke-webrequest|downloadfile|\bwget\b|\bcurl\b|\| arq [^|]*\.(exe|dll|ps1)\b"), "T1105"),
    (re.compile(r"rarsfx|\\downloads\\|\.scr\b"), "T1204"),
    (re.compile(r"^sysmon 8 |\| pilha [^|]*unknown"), "T1055"),
    (re.compile(r"\bsc(\.exe)?\"? (create|config)|^sys 7045 |^sec 4697 "), "T1543"),
    (re.compile(r"^sec (4625|4771|4776) "), "T1110"),
    (re.compile(r"net(1)?(\.exe)?\"? view|^sec 5140 |netshareenum"), "T1135"),
    (re.compile(r"^sec 4769 [^\n]*cripto 0x17"), "T1558"),
    (re.compile(r"^sec 4624 [^\n]*logon (3|10)\b|psexe|winrm|wsmprovhost|^sec 5145 "), "T1021"),
    (re.compile(r"java[^|]*\| [^|]*(cmd|powershell|sh)\b"), "T1190"),
    (re.compile(r"runas|token|adjusttokenprivileges"), "T1134"),
]


def nome(caminho: str) -> str:
    return str(caminho or "").lower().replace("/", "\\").split("\\")[-1]


def _pid(v) -> int | None:
    try:
        s = str(v).strip().lower()
        return int(s, 16) if s.startswith("0x") else int(s)
    except ValueError:
        return None


def chave_tipo(texto: str) -> tuple[str, str]:
    p = texto.split(" |", 1)[0].split(" ")
    return (p[0], p[1] if len(p) > 1 else "")


def ambiente(datasets, linhagens=None) -> set[str]:
    """Assinaturas vistas em gravações de >= AMBIENTE_MIN_TECNICAS conjuntos de técnicas diferentes.

    Com `linhagens` (uma lista de booleanos por gravação), só contam as ocorrências FORA da linhagem do atacante:
    assim o payload do Metasploit, que aparece em sete gravações, não vira "pano de fundo"."""
    onde = defaultdict(set)
    for n, d in enumerate(datasets):
        t = tuple(d["tecnicas"])
        lin = linhagens[n] if linhagens is not None else None
        for i, texto in enumerate(d["textos"]):
            if lin is None or not lin[i]:
                onde[texto].add(t)
    return {k for k, v in onde.items() if len(v) >= AMBIENTE_MIN_TECNICAS}


# Só estes tipos de evento carregam o comportamento da técnica. Carregar DLL, fechar handle, sair do processo...
# também vêm do processo do atacante, mas não dizem nada sobre O QUE ele fez: ficam sem rótulo.
SEMPRE = {
    ("sysmon", x) for x in ("1", "8", "10", "17", "19", "20", "21", "25")} | {
    ("sec", x) for x in ("4688", "4697", "4698", "4699", "4700", "4702", "4720", "4722", "4724", "4728", "4732", "4738", "4756",
                         "4662", "4719", "1102", "4768", "4769", "4771", "4776", "4624", "4625", "4648", "5140", "5145", "4794")} | {
    ("sys", "7045"), ("sys", "7040"), ("sys", "104"), ("psop", "4104"), ("psop", "4103"), ("ps", "800"), ("ps", "400"),
    ("wmi", "5861"), ("task", "106"), ("task", "140"), ("task", "141"), ("task", "200"), ("bits", "3"), ("bits", "59")}
REGISTRO = {("sysmon", "12"), ("sysmon", "13"), ("sysmon", "14"), ("sec", "4656"), ("sec", "4663"), ("sec", "4657"), ("sec", "4661")}
REG_INTERESSE = re.compile(
    r"currentversion\\(run|runonce|policies|explorer\\shell folders|winlogon|image file execution)|\\services\\|\\control\\lsa|wdigest|"
    r"minint|\\eventlog|terminal server|userinitmprlogonscript|\\environment\\|\\sam\\|\\security\\|lsass|ntds|"
    r"\\classes\\(ms-settings|clsid|exefile)|\\software\\classes\\|appinit|silentprocessexit|\\safeboot|scripts|"
    r"\\windows defender|firewallpolicy|\\audit|\\wbem|\\credentials|\\vault|\\sam$|obj (sam|lsass|\\device)")
ARQUIVO = {("sysmon", "11"), ("sysmon", "15"), ("sysmon", "23"), ("sysmon", "26")}
ARQ_INTERESSE = re.compile(r"\.(exe|dll|ps1|psm1|bat|cmd|vbs|js|hta|sct|dmp|xsl|lnk|scr|xll|inf|sys|xml|job)\b|\\(sam|ntds\.dit|system|security)\b|startup|\\tasks\\")
REDE = {("sysmon", "3")}
REDE_INTERESSE = re.compile(r"dstporta (445|135|139|5985|5986|3389|88|389|636|22|1433|9389)\b")


REG_RUIDO = re.compile(r"\\services\\(bam|vss\\diag)|\\wmi\\autologger|\\systemcertificates")
ARQ_RUIDO = re.compile(r"__psscriptpolicytest|\\assembly\\nativeimages|\\prefetch\\|\\windows\\temp\\<guid>|\\inetcache\\"
                       r"|\\windows defender\\platform\\|\\atomicredteam\\tmp\\atomic-red-team|\\atomic-red-team-(local-)?master\\"
                       r"|\\amazon\\ec2-windows\\|\\splunkuniversalforwarder\\")
# ruído de laboratório (Splunk attack_data): o próprio forwarder, o agente da AWS, o download do repositório do Atomic Red Team
RUIDO_LAB = re.compile(r"splunkuniversalforwarder|\\amazon\\ssm\\|amazon-ssm-agent|btool server list|\\ec2-windows\\"
                       r"|\\atomicredteam\\tmp\\atomic-red-team|invoke-atomicredteam|install-atomicredteam")
OBJ_SEC = re.compile(r"lsass|\bsam\b|sam_(server|domain|user|alias|group)|ntds|\\config\\(sam|security|system)\b")


def campo(texto: str, rotulo: str) -> str:
    for parte in texto.split(" | ")[1:]:
        if parte.startswith(rotulo + " "):
            return parte[len(rotulo) + 1:]
    return ""


def informativo(texto: str) -> bool:
    k = chave_tipo(texto)
    if RUIDO_LAB.search(texto):
        return False
    if k in CRIACAO and nome(campo(texto, "img")) == "conhost.exe":
        return False
    if k in SEMPRE:
        return True
    if k in REGISTRO:
        if k[0] == "sec":
            return bool(OBJ_SEC.search(campo(texto, "obj")))
        chave = campo(texto, "reg")
        return bool(REG_INTERESSE.search(chave)) and not REG_RUIDO.search(chave)
    if k in ARQUIVO:
        arq = campo(texto, "arq")
        return bool(ARQ_INTERESSE.search(arq)) and not ARQ_RUIDO.search(arq)
    if k in REDE:
        return bool(REDE_INTERESSE.search(texto))
    return False


def infra(texto: str) -> str | None:
    for r, t in INFRA:
        if r.search(texto):
            return t
    return None


def pista(texto: str, permitidas) -> str | None:
    for r, t in PISTAS:
        if t in permitidas and r.search(texto):
            return t
    return None


def _ed(a):
    return ((a.get("data") or {}).get("win") or {}).get("eventdata") or {}


def _sis(a):
    return ((a.get("data") or {}).get("win") or {}).get("system") or {}


AGENTES = ("c:\\windowsazure\\", "c:\\packages\\", "c:\\program files\\windowsapps\\", "c:\\program files\\npcap\\",
           "c:\\program files\\wireshark\\", "c:\\program files\\microsoft monitoring agent\\",
           "c:\\program files\\splunkuniversalforwarder\\", "c:\\program files\\amazon\\", "c:\\programdata\\amazon\\")


def linhagem(d: dict, amb: set[str]) -> list[bool]:
    """Para cada evento: o ator é um processo do atacante? (sementes raras + descendentes, em ordem de tempo)"""
    alertas, textos = d["alertas"], d["textos"]
    ordem = sorted(range(len(alertas)), key=lambda i: alertas[i].get("timestamp", ""))
    guids, pids = set(), set()
    bg, bp = set(), set()  # linhagem benigna: agentes de nuvem/gestão e tudo o que eles criam
    for i in ordem:
        if chave_tipo(textos[i]) not in CRIACAO:
            continue
        e, h = _ed(alertas[i]), str(_sis(alertas[i]).get("computer", "")).lower()
        img = e.get("image") or e.get("newProcessName") or ""
        pai_guid = str(e.get("parentProcessGuid", "")).lower()
        if "newProcessId" in e:  # Security 4688: processId é o criador
            novo, pai_pid = _pid(e.get("newProcessId")), _pid(e.get("processId"))
        else:  # Sysmon 1
            novo, pai_pid = _pid(e.get("processId")), _pid(e.get("parentProcessId"))
        filho = pai_guid in guids or (h, pai_pid) in pids
        caminho = str(img).lower()
        pai = str(e.get("parentImage") or e.get("parentProcessName") or "").lower()
        benigno = (caminho.startswith(AGENTES) or pai.startswith(AGENTES) or pai_guid in bg or (h, pai_pid) in bp) and not filho
        if benigno:
            if e.get("processGuid"):
                bg.add(str(e["processGuid"]).lower())
            if novo is not None:
                bp.add((h, novo))
            continue
        semente = textos[i] not in amb and nome(img) not in SISTEMA
        if filho or semente or infra(textos[i]):
            if e.get("processGuid"):
                guids.add(str(e["processGuid"]).lower())
            if novo is not None:
                pids.add((h, novo))
    out = []
    for a, texto in zip(alertas, textos):
        e, s = _ed(a), _sis(a)
        h = str(s.get("computer", "")).lower()
        atores_guid = {str(e.get(k, "")).lower() for k in ("processGuid", "sourceProcessGuid", "sourceProcessGUID") if e.get(k)}
        atores_pid = {_pid(e.get(k)) for k in ("processId", "newProcessId", "sourceProcessId") if e.get(k)}
        if chave_tipo(texto)[0] in ("ps", "psop") and s.get("processID"):
            atores_pid.add(_pid(s["processID"]))
        out.append(bool(atores_guid & guids) or any((h, p) in pids for p in atores_pid if p))
    return out


def rotular_dataset(d: dict, amb: set[str], lin: list[bool]) -> list[str | None]:
    """Uma lista paralela a d['alertas'] com 'normal', uma técnica, ou None (sem rótulo)."""
    multi = len(d["tecnicas"]) > 1
    unica = d["tecnicas"][0] if d["tecnicas"] else None
    out = []
    for texto, do_atacante in zip(d["textos"], lin):
        t_infra = infra(texto)
        if t_infra:
            out.append(t_infra)
        elif texto in amb and not do_atacante:
            out.append("normal")
        elif do_atacante and texto not in amb and informativo(texto):
            out.append(pista(texto, d["tecnicas"]) if multi else unica)
        else:
            out.append(None)
    return out


CURADO_MAX = 200


def curado(d: dict) -> bool:
    """Arquivos pequenos do attack_data foram recortados à mão em volta do ataque: não há pano de fundo para separar."""
    return d.get("fonte") == "splunk" and len(d["textos"]) <= CURADO_MAX


def rotular(datasets) -> list[list[str | None]]:
    """As duas passadas: ambiente bruto -> linhagens -> ambiente só fora das linhagens -> rótulos."""
    amb0 = ambiente(datasets)
    lins = [[True] * len(d["textos"]) if curado(d) else linhagem(d, amb0) for d in datasets]
    amb = ambiente(datasets, lins)
    return [rotular_dataset(d, amb, lin) for d, lin in zip(datasets, lins)], amb


def resumo(rotulos) -> Counter:
    return Counter("sem rótulo" if r is None else r for r in rotulos)
