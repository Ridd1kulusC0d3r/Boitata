# Boitatá Wazuh · relatório de incidentes

Origem: `wazuh/exemplos/otrf_validacao.ndjson.gz` · gerado em 2026-12-30 02:53 UTC · modelo v1.0

| Eventos lidos | Hosts | Com técnica (modelo) | Com técnica (regra Wazuh) | Anômalos | Incidentes |
|---:|---:|---:|---:|---:|---:|
| 1,166 | 1 | 3 | 0 | 0 | 1 |

## BW-0001 · WORKSTATION5 · severidade **média**

2020-10-22T01:54:23.975+0000 → 2020-10-22T01:54:28.749+0000 · 3 evento(s) com técnica · 0 anômalo(s) · nível máximo da regra Wazuh: 0

Cadeia: T1505 → T1218

| Técnica | Nome | Táticas | Eventos | Confiança máx. | Fonte |
|---|---|---|---:|---:|---|
| [T1505](https://attack.mitre.org/techniques/T1505/) | Server Software Component | persistence | 1 | 62% | modelo |
| [T1218](https://attack.mitre.org/techniques/T1218/) | System Binary Proxy Execution | stealth | 2 | 86% | modelo |

<details><summary>Evidências</summary>

- `T1505` 2020-10-22T01:54:28.749+0000 · regra: Evento convertido (sem regra do Wazuh)  
  `sec 4688 | img c:\windows\system32\whoami.exe | cmd whoami | par c:\windows\system32\cmd.exe | quem <u>`
- `T1218` 2020-10-22T01:54:23.975+0000 · regra: Evento convertido (sem regra do Wazuh)  
  `sec 4688 | img c:\windows\system32\cmstp.exe | cmd "c:\windows\system32\cmstp.exe" /s c:\programdata\<tid>_uacbypass.inf /au | par c:\windows\system32\windowspowershell\v1.0\powershell.exe | quem <u>`
- `T1218` 2020-10-22T01:54:23.985+0000 · regra: Evento convertido (sem regra do Wazuh)  
  `sysmon 1 | img c:\windows\system32\cmstp.exe | cmd "c:\windows\system32\cmstp.exe" /s c:\programdata\<tid>_uacbypass.inf /au | par c:\windows\system32\windowspowershell\v1.0\powershell.exe | pcmd "c:\windows\system32\win`

</details>

---
Classificação automática para triagem: confira as evidências antes de agir. ATT&CK® é marca registrada da The MITRE Corporation.
