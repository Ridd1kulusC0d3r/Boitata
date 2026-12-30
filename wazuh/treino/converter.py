"""Converte eventos brutos (NXLog/HELK, Winlogbeat, Sysmon XML do Splunk attack_data) para o formato de alerta do Wazuh.

O Wazuh grava eventos do Windows em `data.win.system.*` e `data.win.eventdata.*`, com os nomes do EventData em
lowerCamelCase (CommandLine -> commandLine). Aqui reproduzimos esse formato para que o modelo treine com o mesmo
desenho de campo que vai encontrar no `wazuh-alerts-*` de verdade.

Os eventos convertidos NÃO passaram por um manager Wazuh: não há regra real disparada. O bloco `rule` é um marcador
(nível 0, id "boitata-conv") e nunca é usado como entrada do modelo.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

# Campos de cabeçalho do NXLog/HELK e do Winlogbeat: não são EventData.
SISTEMA_NX = {
    "EventID", "Channel", "Hostname", "SourceName", "ProviderGuid", "EventTime", "EventReceivedTime", "RecordNumber", "Task",
    "Opcode", "OpcodeValue", "Keywords", "Severity", "SeverityValue", "ThreadID", "ExecutionProcessID", "Version", "Category",
    "EventType", "EventTypeOrignal", "AccountType", "AccountName", "Domain", "UserID", "SourceModuleName", "SourceModuleType",
    "@timestamp", "@version", "host", "port", "tags", "Message", "ERROR_EVT_UNRESOLVED", "ActivityID", "RelatedActivityID",
    "Level", "EventIdx", "EventCountTotal", "TimeCreated",
}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def camel(nome: str) -> str:
    """CommandLine -> commandLine (é assim que o decodificador windows_eventchannel do Wazuh nomeia)."""
    return nome[:1].lower() + nome[1:] if nome else nome


def _ts(valor) -> str:
    """Qualquer carimbo de tempo comum -> formato do Wazuh (2020-09-21T23:26:21.517+0000)."""
    if isinstance(valor, (int, float)):
        d = datetime.fromtimestamp(float(valor), timezone.utc)
    else:
        s = str(valor).strip().replace(" ", "T")
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            d = datetime.fromisoformat(s)
        except ValueError:
            d = datetime(1970, 1, 1, tzinfo=timezone.utc)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}+0000"


def _alerta(ts, computador: str, sistema: dict, dados: dict, agente_id: str = "000") -> dict:
    curto = (computador or "desconhecido").split(".")[0].upper()
    canal = sistema.get("channel", "")
    grupos = ["windows"] + (["sysmon"] if "sysmon" in canal.lower() else [])
    return {
        "timestamp": _ts(ts),
        "agent": {"id": agente_id, "name": curto},
        "manager": {"name": "boitata-conversor"},
        "rule": {"id": "boitata-conv", "level": 0, "description": "Evento convertido (sem regra do Wazuh)", "groups": grupos},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "data": {"win": {"system": {k: v for k, v in sistema.items() if v not in (None, "")},
                         "eventdata": {camel(k): str(v) for k, v in dados.items() if v not in (None, "", "-")}}},
    }


def de_nxlog(e: dict) -> dict:
    """Evento do HELK/NXLog (formato da maioria dos datasets do OTRF)."""
    sistema = {
        "eventID": str(e.get("EventID", "")), "channel": e.get("Channel", ""), "providerName": e.get("SourceName", ""),
        "providerGuid": e.get("ProviderGuid", ""), "computer": e.get("Hostname", ""), "eventRecordID": str(e.get("RecordNumber", "")),
        "task": str(e.get("Task", "")), "processID": str(e.get("ExecutionProcessID", "")), "message": (e.get("Message") or "")[:2000],
    }
    dados = {k: v for k, v in e.items() if k not in SISTEMA_NX and not isinstance(v, (dict, list))}
    return _alerta(e.get("@timestamp") or e.get("EventTime") or e.get("TimeCreated"), e.get("Hostname", ""), sistema, dados)


def de_winlogbeat(e: dict) -> dict:
    """Evento do Winlogbeat 6.x (alguns datasets antigos do OTRF)."""
    w = e.get("winlog") or e
    sistema = {
        "eventID": str(w.get("event_id", "")), "channel": w.get("channel") or w.get("log_name", ""),
        "providerName": w.get("provider_name") or w.get("source_name", ""), "computer": w.get("computer_name", ""),
        "eventRecordID": str(w.get("record_id") or w.get("record_number", "")),
        "processID": str((w.get("process") or {}).get("pid") or w.get("process_id", "")), "message": (e.get("message") or "")[:2000],
    }
    return _alerta(e.get("@timestamp"), sistema["computer"], sistema, dict(w.get("event_data") or {}))


def de_xml(xml: str) -> dict | None:
    """Um <Event> do Windows em XML (Sysmon e Security do Splunk attack_data)."""
    try:
        raiz = ET.fromstring(xml)
    except ET.ParseError:
        return None
    s = raiz.find(f"{NS}System")
    if s is None:
        return None
    pega = lambda tag: (s.find(f"{NS}{tag}").text or "") if s.find(f"{NS}{tag}") is not None else ""  # noqa: E731
    prov = s.find(f"{NS}Provider")
    tempo = s.find(f"{NS}TimeCreated")
    sistema = {"eventID": pega("EventID"), "channel": pega("Channel"), "computer": pega("Computer"),
               "providerName": prov.get("Name", "") if prov is not None else "", "eventRecordID": pega("EventRecordID")}
    exe = s.find(f"{NS}Execution")
    if exe is not None:
        sistema["processID"] = exe.get("ProcessID", "")
    dados = {}
    ed = raiz.find(f"{NS}EventData")
    if ed is not None:
        for i, d in enumerate(ed.findall(f"{NS}Data")):
            dados[d.get("Name") or f"param{i + 1}"] = d.text or ""
    ud = raiz.find(f"{NS}UserData")
    if ud is not None:
        for d in ud.iter():
            if len(d) == 0 and d.text and d.text.strip():
                dados[d.tag.split("}")[-1]] = d.text.strip()
    ts = tempo.get("SystemTime") if tempo is not None else ""
    return _alerta(ts, sistema["computer"], sistema, dados)


def de_linux(linha: str, ts, host: str, decodificador: str = "syslog") -> dict:
    """Linha de log de Linux (syslog/auditd) -> alerta com full_log, como o Wazuh guarda."""
    return {"timestamp": _ts(ts), "agent": {"id": "000", "name": host.upper()}, "manager": {"name": "boitata-conversor"},
            "rule": {"id": "boitata-conv", "level": 0, "description": "Evento convertido (sem regra do Wazuh)", "groups": ["linux"]},
            "decoder": {"name": decodificador}, "location": "/var/log/syslog", "full_log": linha[:4000], "data": {}}


def converter(e: dict) -> dict:
    if "Channel" in e and "EventID" in e:
        return de_nxlog(e)
    if "event_data" in e or "winlog" in e:
        return de_winlogbeat(e)
    raise ValueError("formato de evento não reconhecido")
