"""Pacote de conhecimento do Boitatá: o que se consulta pelo ID da técnica (só biblioteca padrão).

Queries de hunting (SigmaHQ convertido com pySigma), estratégias de detecção do ATT&CK, mitigações, D3FEND, RE&CT,
regras ASR, controles do CTID e o mapa CVE→técnica do CISA KEV. Montado por ferramentas/montar_conhecimento.py.
"""
from __future__ import annotations

import gzip
import json
from datetime import date
from functools import cached_property
from pathlib import Path

AQUI = Path(__file__).resolve().parent
SIEMS = ("splunk", "elastic", "kql", "sentinel", "wazuh")
NOME_SIEM = {"splunk": "Splunk (SPL)", "elastic": "Elastic / OpenSearch (Lucene)", "kql": "Microsoft Defender XDR (KQL)",
             "sentinel": "Microsoft Sentinel (KQL)", "wazuh": "Wazuh (Lucene)"}
LINGUAGEM = {"splunk": "spl", "elastic": "lucene", "kql": "kql", "sentinel": "kql", "wazuh": "lucene"}
ORDEM_TATICAS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
                 "stealth", "defense-evasion", "defense-impairment", "credential-access", "discovery", "lateral-movement",
                 "collection", "command-and-control", "exfiltration", "impact"]
TATICA_PT = {"reconnaissance": "Reconhecimento", "resource-development": "Preparação de recursos", "initial-access": "Acesso inicial",
             "execution": "Execução", "persistence": "Persistência", "privilege-escalation": "Escalada de privilégio",
             "stealth": "Furtividade", "defense-evasion": "Evasão de defesas", "defense-impairment": "Neutralização de defesas",
             "credential-access": "Acesso a credenciais", "discovery": "Descoberta", "lateral-movement": "Movimento lateral",
             "collection": "Coleta", "command-and-control": "Comando e controle", "exfiltration": "Exfiltração", "impact": "Impacto"}


def ordem_tatica(t: str) -> int:
    return ORDEM_TATICAS.index(t) if t in ORDEM_TATICAS else len(ORDEM_TATICAS)


class Conhecimento:
    def __init__(self, arquivo: Path = AQUI / "modelo" / "conhecimento.json.gz"):
        self.arquivo = arquivo

    @cached_property
    def dados(self) -> dict:
        with gzip.open(self.arquivo, "rt", encoding="utf-8") as fh:
            return json.load(fh)

    def tecnica(self, t: str) -> dict:
        return self.dados["tecnicas"].get(t.upper().split(".")[0], {})

    def regras(self, t: str, siem: str | None = None, n: int = 3) -> list[dict]:
        """As n regras mais fortes da técnica que têm query para o SIEM pedido (ou qualquer uma, sem SIEM)."""
        out = []
        for i in self.tecnica(t).get("regras", []):
            r = self.dados["regras"][i]
            if siem is None or siem in r["q"]:
                out.append(r)
            if len(out) >= n:
                break
        return out

    def cobertura(self, tecnicas: list[str]) -> dict[str, dict[str, int]]:
        """Quantas regras cada técnica tem por SIEM."""
        return {t: {s: sum(1 for i in self.tecnica(t).get("regras", []) if s in self.dados["regras"][i]["q"]) for s in SIEMS} for t in tecnicas}

    def cve(self, cve: str) -> list[str]:
        return self.dados.get("kev", {}).get(cve.upper(), [])


# ---------------------------------------------------------------- DeTT&CT
def _y(s) -> str:
    """Escalar YAML seguro (aspas simples, como o DeTT&CT grava)."""
    return "'" + str(s).replace("'", "''") + "'"


def dettect_tecnicas(tecnicas: list[tuple[str, str]], nome: str) -> str:
    """Arquivo technique-administration (v1.2) do DeTT&CT com as técnicas do relatório, pontuação ainda por preencher (-1)."""
    linhas = ["version: 1.2", "file_type: technique-administration", f"name: {_y(nome)}", "domain: enterprise-attack",
              "platform:", "- all", "techniques:"]
    hoje = date.today().isoformat()
    for t, n in tecnicas:
        linhas += [f"- technique_id: {t}", f"  technique_name: {_y(n)}",
                   "  detection:", "  - applicable_to:", "    - all", "    location: []", f"    comment: {_y('Apontada pelo Boitatá em ' + hoje)}",
                   "    score_logbook:", "    - date:", "      score: -1", "      comment: ''",
                   "  visibility:", "  - applicable_to:", "    - all", "    comment: ''",
                   "    score_logbook:", "    - date:", "      score: 0", "      comment: ''", "      auto_generated: false"]
    return "\n".join(linhas) + "\n"


def dettect_fontes(componentes: list[str], nome: str) -> str:
    """Arquivo data-source-administration (v1.1) com os componentes de dados que as técnicas pedem, ainda não registrados."""
    linhas = ["version: 1.1", "file_type: data-source-administration", f"name: {_y(nome)}", "domain: enterprise-attack",
              "systems:", "  - applicable_to: all", "    platform:", "      - all", "data_sources:"]
    for c in sorted(set(componentes)):
        linhas += [f"  - data_source_name: {_y(c)}", "    data_source:", "      - applicable_to:", "          - all",
                   "        date_registered:", "        date_connected:", "        products: []",
                   "        available_for_data_analytics: false", f"        comment: {_y('Pedido pelas técnicas do relatório; confirme a coleta.')}",
                   "        data_quality:", "          device_completeness: 0", "          data_field_completeness: 0",
                   "          timeliness: 0", "          consistency: 0", "          retention: 0"]
    return "\n".join(linhas) + "\n"
