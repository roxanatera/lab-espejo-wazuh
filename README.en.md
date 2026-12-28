[Español](README.md) | [**English**](README.en.md)

# Mirror Lab — Detection on an Active Directory domain with Wazuh + Sysmon

> Cyber-defense laboratory: a fake company (`empresa.local`) built on VirtualBox, instrumented with a real SIEM (Wazuh 4.7.5) and process telemetry (Sysmon), with custom detection rules written specifically for the simulated company and verified against a real attack chain executed from Kali.

![Status](https://img.shields.io/badge/phase_1-✓_complete-brightgreen) ![Phase 2](https://img.shields.io/badge/phase_2-✓_complete-brightgreen) ![Platform](https://img.shields.io/badge/platform-VirtualBox_7.2-blue) ![SIEM](https://img.shields.io/badge/SIEM-Wazuh_4.7.5-blueviolet) ![Telemetry](https://img.shields.io/badge/telemetry-Sysmon_(SwiftOnSecurity)-orange) ![Phase 3](https://img.shields.io/badge/phase_3-✓_complete-brightgreen)

> 🔒 **Credential hygiene**: lab credentials and hashes are masked in this version (isolated environment, no real systems). Original images remain in the Git history.

---

## Executive summary

| | |
|---|---|
| **What it is** | A functional AD domain with *intentional* security flaws, monitored by a SIEM, used to train the full cycle **detect → alert → investigate**. |
| **What it demonstrates** | AD administration, SIEM agent deployment, custom Wazuh rule writing (XML + MITRE ATT&CK mapping), a real external kill chain execution, and hands-on operational debugging of the whole stack. |
| **Status** | **PHASES 1, 2 & 3 closed** (last: Dec 28, 2026): 11 custom rules deployed, 9 verified with real alerts, including **DCSync** detection (theft of the domain's entire credential database). |
| **Next** | Phase 4 — final report: full ATT&CK coverage, findings and hardening recommendations. |

## Skills demonstrated

- **Active Directory administration**: DC promotion, OUs, users, service accounts and deliberate flaws.
- **SIEM**: Wazuh all-in-one install, agent management, `wazuh-db`/`remoted`/`analysisd` troubleshooting.
- **Detection**: custom rules in `local_rules.xml` using the Windows/Sysmon decoder fields (`win.system.eventID`, `win.eventdata.image`) with MITRE ATT&CK mapping. Threshold correlation and translation of all 11 rules to Sigma.
- **Endpoint telemetry**: Sysmon with the SwiftOnSecurity config, `eventchannel`, source-side auditing (`auditpol`).
- **Offense (lab)**: nmap, impacket (GetNPUsers, wmiexec), netexec, smbclient — with documented friction (SMB signing, localized group names).
- **Operations**: 13 real incidents diagnosed and resolved in the [operations log](docs/informes/2026-12-20-diario-operacion.md) (Spanish).

## Architecture

```mermaid
flowchart LR
    subgraph VirtualBox["VirtualBox — host-only network 192.168.56.0/24"]
        KALI["kali-linux<br/>attacker<br/>192.168.56.101"]
        DC["DC-01<br/>Windows Server / AD DS<br/>192.168.56.10<br/>empresa.local"]
        WKS["WKS01<br/>Windows 11 Pro<br/>192.168.56.20"]
        SRV["WAZUH-SRV<br/>Ubuntu 22.04<br/>192.168.56.100"]
    end
    DC -- "Wazuh agent 4.7.5 + Sysmon (1514)" --> SRV
    WKS -- "Wazuh agent 4.7.5 + Sysmon (1514)" --> SRV
    KALI -. "kill chain (Phase 2)" .-> DC
```

| VM | OS | Role | IP (host-only) |
|----|----|------|----------------|
| **DC-01** | Windows Server (AD DS) | Domain controller `empresa.local`, DNS, "Compartido" share (Everyone write — intentional flaw) | `192.168.56.10` |
| **WKS01** | Windows 11 Pro | Domain-joined workstation | `192.168.56.20` |
| **WAZUH-SRV** | Ubuntu 22.04 | Wazuh manager (manager + indexer + dashboard), SSH + NAT | `192.168.56.100` |
| **kali** | Kali Linux 2026.3 | Attacker | `192.168.56.101` |

Full details (masked credentials, versions, networking, boot checklist): [docs/arquitectura.md](docs/arquitectura.md) (Spanish)

## Detection coverage (custom rules)

Rules in [`detection/wazuh/local_rules.xml`](detection/wazuh/local_rules.xml), designed around "what is suspicious in *this* company?":

| ID | Level | Detection | Event | MITRE |
|----|-------|-----------|--------|-------|
| 100001 | 10 | Brute force against the `serviciobackup` service account | 4625 (Security) | T1110 — Brute Force |
| 100002 | 8 | Access to the DC's "Compartido" share | 5140/5145 (Security) | T1078 — Valid Accounts |
| 100003 | 10 | PowerShell with `-enc` obfuscation | Sysmon EID 1 | T1027 — Obfuscated Files |
| 100004 | 6 | Domain account creation | 4720 (Security) | T1136 — Create Account |
| 100005 | 12 | User added to *Domain Admins* | 4728 (Security) | T1098 — Account Manipulation |
| 100006 | 9 | Kerberos TGT request (AS-REP roasting) | 4768 (Security) | T1558.004 — ASREPRoast |
| 100007 | 12 | Access to LSASS memory (credential dumping) | Sysmon EID 10 | T1003.001 — OS Credential Dumping |
| 100008 | 10 | Memory-dump file (`.dmp`) created in Temp | Sysmon EID 11 | T1003.001 — OS Credential Dumping |
| 100009 | 14 | Sustained brute force (threshold correlation) | correlation of 4625 | T1110 — Brute Force |
| 100010 | 14 | DCSync: domain credential replication | 4662 (Security) | T1003.006 — DCSync |
| 100011 | 10 | RemoteRegistry manipulation (pre-dumping) | Sysmon EID 13 | T1003.005 — Cached Credentials |

Each rule documented with expected false positives and its verification in: [attack/fases/](attack/fases/) (Spanish)

Verified with real alerts: 100001–100006 (Phases 1–2), 100010, 100011 and 100009 (Phase 3). Rules 100007/100008 remain unverified: the classic LSASS dump is blocked by PPL on Windows 11 (Phase 3).

## Roadmap

- [x] **Phase 1 — Fake company + detection layer** *(Dec 20, 2026)* — AD with OUs/users/intentional flaws, Wazuh + Sysmon deployed, 6 custom rules, A/B tests verified. [Report](attack/fases/01-fase1-empresa-y-deteccion.md)
- [x] **Phase 2 — Attack chain from Kali** *(Dec 20, 2026)* — recon + AS-REP roasting + SMB brute force + share access + admin backdoor: **all 6 rules fired**, 58 custom alerts in one day. [Report](attack/fases/02-fase2-ataques.md)
- [x] **Phase 3 — Credential theft and DCSync detection** *(Dec 28, 2026)* — PPL blocks the classic dump → pivot to secretsdump (T1003.005) and DCSync (T1003.006), **silent by default** → rules 100010 (level 14) and 100011 built from real events + **threshold correlation (100009)** + **all 11 rules translated to Sigma**. [Evidence in the Spanish README](README.md).
- [ ] **Phase 4 — Final report**: full ATT&CK coverage, findings and hardening recommendations.

## Repository map

```
lab-espejo/
├── README.md                  ← this file's Spanish version
├── README.en.md               ← English version (you are here)
├── docs/
│   ├── arquitectura.md        ← machines, network, masked credentials, versions
│   └── informes/
│       └── 2026-12-20-diario-operacion.md   ← 13 real incidents and lessons
├── detection/
│   ├── wazuh/local_rules.xml  ← the 11 custom rules (deployed on the manager)
│   ├── sysmon/sysmonconfig-export.xml ← SwiftOnSecurity config
│   └── sigma/                 ← the 11 rules translated to Sigma
├── attack/fases/              ← per-phase reports with evidence
├── scripts/dc/                ← agent fixes (PS/CMD)
└── capturas/                  ← 30 attack & detection evidence screenshots
```

---

## Phase 1 evidence — verification tests

| Test | Simulated attack | Expected alert | Result |
|------|------------------|----------------|--------|
| **A** | 5 failed logins against `EMPRESA\SERVICIO_BACKUP` from WKS01 | 100001 (level 10, T1110) | 5 alerts captured |
| **B** | `powershell -enc aABlAGwAbABvAA==` from WKS01 | 100003 (level 10, T1027) | 7 alerts with `commandLine` captured |

**Defense in depth**: the same actions fire both custom rules *and* native SIEM rules (Sysmon 92213, 92217).

### Test A — manual brute force: attack and detection

<p align="center">
  <img src="capturas/10-test-a-fuerzabruta.png" alt="5 runas attempts against SERVICIO_BACKUP with error 1326" width="700">
</p>
<p align="center">
  <img src="capturas/11-alerta-100001.png" alt="5 alerts from rule 100001 (level 10, T1110) in the Wazuh dashboard" width="700">
</p>

### Test B — obfuscated PowerShell: attack and detection

The red `hello` error is part of the evidence: it proves PowerShell decoded and executed the obfuscated command — exactly what the rule detects.

<p align="center">
  <img src="capturas/13-test-b-enc.png" alt="powershell -enc execution with the expected hello error" width="700">
</p>
<p align="center">
  <img src="capturas/14-alerta-100003.png" alt="Alert 100003 (level 10, T1027) and native Sysmon rules in the dashboard" width="700">
</p>

---

## Phase 2 evidence — the external kill chain, link by link

Each link: attack execution + the alert it triggered + what it demonstrates.

### Link 1 — Recon (no alert: normal noise)

A DC exposes Kerberos (88), RPC (135), LDAP (389 — **leaks the `empresa.local` domain**) and SMB (445). Port scanning alone does not trip the SIEM: scan detection = IDS/IPS goal (Phase 3).

<p align="center">
  <img src="capturas/20-fase2-recon.png" alt="nmap against DC-01: 88, 135, 389, 445 open, empresa.local domain visible" width="700">
</p>

### Link 2 — AS-REP Roasting of `mariatorres` → rule 100006 (T1558.004)

The account with "does not require Kerberos preauthentication" hands over its hash with no password and no session: `$krb5asrep$23$mariatorres@EMPRESA:...` — stealable and crackable offline. **Detection: 19 rule-100006 alerts** (level 9, Credential Access).

<p align="center">
  <img src="capturas/21-fase2-asrep-hash.png" alt="GetNPUsers obtains mariatorres' AS-REP hash" width="700">
</p>
<p align="center">
  <img src="capturas/28-alerta-100006-asrep.png" alt="Rule 100006 alerts in the dashboard: T1558.004 Credential Access" width="700">
</p>

*(The earlier `KDC_ERR_C_PRINCIPAL_UNKNOWN` failure is itself a user-enumeration technique via Kerberos errors — [screenshot](capturas/21a-fase2-asrep-error-flag.png).)*

### Link 3 — SMB brute force against `serviciobackup` → rule 100001 (T1110)

`hydra` **failed against the DC** (`invalid reply`): it does not support SMB signing. `netexec` (CrackMapExec successor) handles signing correctly. **Result: 24 rule-100001 alerts on DC-01 with external origin `192.168.56.101`** and a compromised account (`Pwn3d!`).

<p align="center">
  <img src="capturas/22a-fase2-hydra-invalid-reply.png" alt="hydra fails with invalid reply due to SMB signing" width="700">
</p>
<p align="center">
  <img src="capturas/22b-fase2-netexec-fallos.png" alt="netexec: 7 failed passwords against serviciobackup" width="700">
</p>
<p align="center">
  <img src="capturas/22-fase2-netexec-pwn3d.png" alt="netexec: empresa.local\serviciobackup:P@ss*** (Pwn3d!)" width="700">
</p>

### Link 4 — Write access to the "Compartido" share → rule 100002 (T1078)

With the compromised account, a file is written to the misconfigured share (flaw #2: Everyone write). The alert JSON keeps the full forensic picture (`shareName`, source IP, user).

<p align="center">
  <img src="capturas/23-fase2-share-put.png" alt="smbclient writes pruebadeescritura.txt to the DC share" width="700">
</p>
<p align="center">
  <img src="capturas/30-alerta-100002-json.png" alt="Alert 100002 JSON: shareName \\*\Compartido, origin 192.168.56.1" width="700">
</p>

### Link 5 — Escalation: domain-admin backdoor → rules 100004 + 100005

The service account **was a Domain Admin** (flaw #1): remote WMI shell (`wmiexec`) and a backdoor. Lesson learned: on a Spanish-language domain, `"Domain Admins"` does not exist — the builtin group is localized (`Admins. del dominio`); enumerate first (`net group /domain`), attack later.

<p align="center">
  <img src="capturas/24-fase2-wmiexec-backdoor.png" alt="wmiexec: backdoor created, first group attempt fails due to localized name" width="700">
</p>
<p align="center">
  <img src="capturas/25-fase2-grupos-dominio.png" alt="net group /domain: localized group list" width="700">
</p>
<p align="center">
  <img src="capturas/27-fase2-grupo-add-ok.png" alt="net group Admins. del dominio backdoor /add: completed successfully" width="700">
</p>

**The day's most severe alert, with full forensic detail** (who joined the group, from which session, which group):

<p align="center">
  <img src="capturas/26-alerta-100005-dashboard.png" alt="Alert 100005: T1098, level 12, memberName CN=backdoor" width="700">
</p>

### Bonus — the rules as rendered by the dashboard

Wazuh displays each custom rule with its source file and patterns — the visual bridge between the `local_rules.xml` XML and the alert.

<p align="center">
  <img src="capturas/34-regla-100001-detalle.png" alt="Rule 100001 in the dashboard: EventID 4625 + backup account regex" width="700">
</p>
<p align="center">
  <img src="capturas/35-regla-100002-detalle.png" alt="Rule 100002 in the dashboard: EventID 5140|5145 + ShareName" width="700">
</p>
<p align="center">
  <img src="capturas/36-regla-100004-detalle.png" alt="Rule 100004 in the dashboard: EventID 4720 and related rules" width="700">
</p>

---

## Lessons learned

1. **The lab network is part of the lab**: changing the manager's network mode silently breaks every agent (fixed IP). Documented in the operations log.
2. **The indexer can die at boot** (signal 9) if services compete for RAM: start it manually once the manager is up.
3. A dead `wazuh-db` = agents delivering events but with no state (*Unknown/Disconnected* while real traffic flows on 1514).
4. **No source-side auditing means no detection**: 5140/5145 did not exist until `auditpol` (File Share) was enabled — and Wazuh's SCA (CIS benchmark) was already flagging it.
5. `logall_json` is the definitive transport probe: it distinguishes "the event never arrives" from "it arrives but does not alert" in minutes.
6. **hydra does not support SMB signing**: against a DC, use `netexec`.
7. **Builtin groups are localized**: `"Domain Admins"` does not exist on a Spanish-language domain — enumerate (`net group /domain`) before attacking.
8. **Windows ping lies by default**: inbound ICMP is blocked out of the box — verify with real ports, not ping.
9. Kerberos as an enumeration oracle: `PRINCIPAL_UNKNOWN` vs `PREAUTH_REQUIRED` reveals valid accounts without credentials.
10. Classify and document every closure (TP/FP) as if another analyst will read it: timestamps, entities, justification.
11. **Default PPL defeats the classic LSASS dump**: vendor hardening protects out of the box — and forces attacker pivots (secretsdump, DCSync).
12. **Check GUIDs against the primary source**: the DCSync replication rights (`1131f6aa`/`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`) are identical in every domain (Microsoft Learn); a secondary source had them wrong. Write rules against real events and verify each GUID in the official docs.
13. **Backslash escaping in rules**: for pcre2 fields use the native Wazuh style (`Services\\\\RemoteRegistry`), not `Services\\...`.
14. **`wazuh-logtest` does not replicate Windows eventchannel decoding**: groups (`windows`, `sysmon_event_*`) are not assigned in the simulator — the only valid test is the real pipeline.
15. **Invisible-by-default detections**: secretsdump and DCSync generate zero native alerts — without custom rules, total credential theft is silent.
16. **Snapshots restore everything**: including missing Guest Additions (and a broken clipboard).
17. **In Wazuh, `frequency`/`timeframe` are attributes of `<rule>`**: as child elements, analysisd rejects the rule and the manager goes down — validate the XML before hot-restarting.
18. **Threshold test with no lockout risk**: brute-force a non-existent user that still matches the rule regex — 4625 records the attempted name either way.

---

*Lab and documentation: Julia Roxana Natera ([@roxanatera](https://github.com/roxanatera)) — December 2026. 100% controlled laboratory, no third-party systems.*
