[**Español**](README.md) | [English](README.en.md)

# Lab Espejo — Detección en dominio Active Directory con Wazuh + Sysmon

> Laboratorio de ciberdefensa: una empresa falsa (`empresa.local`) levantada en VirtualBox, instrumentada con un SIEM real (Wazuh 4.7.5) y telemetría de procesos (Sysmon), con reglas de detección propias escritas "a medida" de la empresa simulada y verificadas con una cadena de ataque real ejecutada desde Kali.

![Estado](https://img.shields.io/badge/fase_1-✓_completada-brightgreen) ![Fase 2](https://img.shields.io/badge/fase_2-✓_completada-brightgreen) ![Plataforma](https://img.shields.io/badge/plataforma-VirtualBox_7.2-blue) ![SIEM](https://img.shields.io/badge/SIEM-Wazuh_4.7.5-blueviolet) ![Telemetría](https://img.shields.io/badge/telemetría-Sysmon_(SwiftOnSecurity)-orange)

---

## Resumen ejecutivo

| | |
|---|---|
| **Qué es** | Un dominio AD funcional con fallos de seguridad *a propósito*, monitorizado por un SIEM, usado para entrenar el ciclo completo **detectar → alertar → investigar**. |
| **Qué demuestra** | Administración de AD, despliegue de agentes SIEM, escritura de reglas custom en Wazuh (XML + mapeo MITRE ATT&CK), ejecución de una kill chain real desde una máquina externa y debugging operativo de toda la stack. |
| **Estado** | **FASE 1 y FASE 2 cerradas** (20/12/2026): 6 reglas custom desplegadas y **las 6 verificadas con alertas reales** (58 alertas custom en el día), incluida una kill chain externa completa: reconocimiento → AS-REP roasting → fuerza bruta → acceso al share → escalada a admin del dominio. |
| **Siguiente** | FASE 3: dump de credenciales en WKS01, correlación por umbral y traducción de reglas a Sigma. |

## Qué habilidades demuestra este proyecto

- **Administración de Active Directory**: promoción de DC, OUs, usuarios, cuentas de servicio y fallos deliberados.
- **SIEM**: instalación all-in-one de Wazuh, gestión de agentes, diagnóstico de `wazuh-db`/`remoted`/`analysisd`.
- **Detección**: reglas custom en `local_rules.xml` con campos del decodificador Windows/Sysmon (`win.system.eventID`, `win.eventdata.image`) y mapeo a MITRE ATT&CK.
- **Telemetría de endpoints**: Sysmon con configuración SwiftOnSecurity, canal `eventchannel`, auditoría de origen (`auditpol`).
- **Ofensiva (laboratorio)**: nmap, impacket (GetNPUsers, wmiexec), netexec, smbclient — y sus tropiezos documentados (SMB signing, grupos localizados).
- **Operación**: diagnóstico y resolución de 13 incidencias reales documentadas en el [diario de operación](docs/informes/2026-12-20-diario-operacion.md).

## Arquitectura

```mermaid
flowchart LR
    subgraph VirtualBox["VirtualBox — red host-only 192.168.56.0/24"]
        KALI["kali-linux<br/>atacante<br/>192.168.56.101"]
        DC["DC-01<br/>Windows Server / AD DS<br/>192.168.56.10<br/>empresa.local"]
        WKS["WKS01<br/>Windows 11 Pro<br/>192.168.56.20"]
        SRV["WAZUH-SRV<br/>Ubuntu 22.04<br/>192.168.56.100"]
    end
    DC -- "agente Wazuh 4.7.5 + Sysmon (1514)" --> SRV
    WKS -- "agente Wazuh 4.7.5 + Sysmon (1514)" --> SRV
    KALI -. "kill chain (FASE 2)" .-> DC
```

| VM | SO | Rol | IP (host-only) |
|----|----|-----|----------------|
| **DC-01** | Windows Server (AD DS) | Controlador de dominio `empresa.local`, DNS, share "Compartido" (escritura Everyone — fallo a propósito) | `192.168.56.10` |
| **WKS01** | Windows 11 Pro | Estación de trabajo unida al dominio | `192.168.56.20` |
| **WAZUH-SRV** | Ubuntu 22.04 | Manager Wazuh (manager + indexer + dashboard), SSH + NAT | `192.168.56.100` |
| **kali** | Kali Linux 2026.3 | Atacante | `192.168.56.101` |

Detalles completos (credenciales *enmascaradas*, versiones, red, checklist de arranque): [docs/arquitectura.md](docs/arquitectura.md)

## Cobertura de detección (reglas custom)

Reglas en [`detection/wazuh/local_rules.xml`](detection/wazuh/local_rules.xml), diseñadas pensando en "¿qué es sospechoso en esta empresa concreta?":

| ID | Nivel | Detección | Evento | MITRE |
|----|-------|-----------|--------|-------|
| 100001 | 10 | Fuerza bruta sobre la cuenta de servicio `serviciobackup` | 4625 (Security) | T1110 — Brute Force |
| 100002 | 8 | Acceso al share "Compartido" del DC | 5140/5145 (Security) | T1078 — Valid Accounts |
| 100003 | 10 | PowerShell con ofuscación `-enc` | Sysmon EID 1 | T1027 — Obfuscated Files |
| 100004 | 6 | Creación de cuentas en el dominio | 4720 (Security) | T1136 — Create Account |
| 100005 | 12 | Usuario añadido a *Admins. del dominio* | 4728 (Security) | T1098 — Account Manipulation |
| 100006 | 9 | Petición de TGT Kerberos (AS-REP roasting) | 4768 (Security) | T1558.004 — ASREPRoast |

Cada regla documentada con sus falsos positivos esperados y su verificación en: [attack/fases/](attack/fases/)

## Roadmap

- [x] **FASE 1 — Empresa falsa + capa de detección** *(20/12/2026)* — AD con OUs/usuarios/fallos a propósito, Wazuh + Sysmon desplegados, 6 reglas custom, tests A/B verificados. [Informe](attack/fases/01-fase1-empresa-y-deteccion.md)
- [x] **FASE 2 — Cadena de ataque desde Kali** *(20/12/2026)* — recon + AS-REP roasting + fuerza bruta SMB + acceso al share + backdoor admin: **las 6 reglas detectaron**, 58 alertas custom el día. [Informe](attack/fases/02-fase2-ataques.md)
- [ ] **FASE 3 — Evasión y correlación**: dump de credenciales en WKS01 (fallo nº 3), evasión simple de reglas (timing, renombrado), correlación por umbral (100001 externo + volumen), reglas a Sigma.
- [ ] **FASE 4 — Informe final**: cobertura ATT&CK completa, hallazgos y hardening recomendado.

## Mapa del repositorio

```
lab-espejo/
├── README.md                  ← este fichero (ES)
├── README.en.md               ← versión en inglés
├── docs/
│   ├── arquitectura.md        ← máquinas, red, credenciales (enmascaradas), versiones
│   └── informes/
│       └── 2026-12-20-diario-operacion.md   ← 13 incidencias reales y sus lecciones
├── detection/
│   ├── wazuh/local_rules.xml  ← las 6 reglas custom (desplegadas en el manager)
│   ├── sysmon/sysmonconfig-export.xml ← config SwiftOnSecurity
│   └── sigma/                 ← (fase 3: traducción de reglas a Sigma)
├── attack/fases/              ← informes de cada fase con evidencias
├── scripts/dc/                ← fixes de agentes (PS/CMD)
└── capturas/                  ← 23 evidencias de ataques y detección
```

---

## Evidencias FASE 1 — tests de verificación

| Test | Ataque simulado | Alerta esperada | Resultado |
|------|-----------------|-----------------|-----------|
| **A** | 5 logins fallidos contra `EMPRESA\SERVICIO_BACKUP` desde WKS01 | 100001 (nivel 10, T1110) | 5 alertas capturadas |
| **B** | `powershell -enc aABlAGwAbABvAA==` desde WKS01 | 100003 (nivel 10, T1027) | 7 alertas con `commandLine` capturado |

**Defensa en profundidad**: los mismos hechos disparan reglas propias *y* reglas nativas del SIEM (92213, 92217 de Sysmon).

### Test A — fuerza bruta manual: ataque y detección

<p align="center">
  <img src="capturas/10-test-a-fuerzabruta.png" alt="5 intentos de runas contra SERVICIO_BACKUP con error 1326" width="700">
</p>
<p align="center">
  <img src="capturas/11-alerta-100001.png" alt="5 alertas de la regla 100001 (nivel 10, T1110) en el dashboard de Wazuh" width="700">
</p>

### Test B — PowerShell ofuscado: ataque y detección

El error rojo de `hello` es parte de la evidencia: demuestra que PowerShell descodificó y ejecutó el comando ofuscado — exactamente lo que la regla detecta.

<p align="center">
  <img src="capturas/13-test-b-enc.png" alt="Ejecución de powershell -enc con error esperado de hello" width="700">
</p>
<p align="center">
  <img src="capturas/14-alerta-100003.png" alt="Alerta 100003 (nivel 10, T1027) y reglas nativas de Sysmon en el dashboard" width="700">
</p>

---

## Evidencias FASE 2 — la kill chain externa, eslabón por eslabón

Cada eslabón: ejecución del ataque + alerta que generó + qué demuestra.

### Eslabón 1 — Reconocimiento (sin alerta: ruido normal)

Un DC expone Kerberos (88), RPC (135), LDAP (389 — **revela el dominio `empresa.local`**) y SMB (445). El escaneo en sí no dispara el SIEM: detección de scanning = objetivo IDS/IPS (FASE 3).

<p align="center">
  <img src="capturas/20-fase2-recon.png" alt="nmap contra DC-01: 88, 135, 389, 445 abiertos, dominio empresa.local visible" width="700">
</p>

### Eslabón 2 — AS-REP Roasting de `mariatorres` → regla 100006 (T1558.004)

La cuenta con "no requiere preautenticación Kerberos" entrega su hash sin contraseña ni sesión: `$krb5asrep$23$mariatorres@EMPRESA:...` — robable y crackeable offline. **Detección: 19 alertas 100006** (nivel 9, Credential Access).

<p align="center">
  <img src="capturas/21-fase2-asrep-hash.png" alt="GetNPUsers obtiene el hash AS-REP de mariatorres" width="700">
</p>
<p align="center">
  <img src="capturas/28-alerta-100006-asrep.png" alt="Lista de alertas 100006 en el dashboard: T1558.004 Credential Access" width="700">
</p>

*(El fallo previo `KDC_ERR_C_PRINCIPAL_UNKNOWN` es en sí una técnica de enumeración de usuarios por errores de Kerberos — [captura](capturas/21a-fase2-asrep-error-flag.png).)*

### Eslabón 3 — Fuerza bruta SMB sobre `serviciobackup` → regla 100001 (T1110)

`hydra` falló contra el DC (`invalid reply`): no soporta SMB signing. `netexec` (sucesor de CrackMapExec) sí lo gestiona. **Resultado: 24 alertas 100001 en DC-01 con origen externo `192.168.56.101`** y cuenta comprometida (`Pwn3d!`).

<p align="center">
  <img src="capturas/22a-fase2-hydra-invalid-reply.png" alt="hydra falla con invalid reply por SMB signing" width="700">
</p>
<p align="center">
  <img src="capturas/22b-fase2-netexec-fallos.png" alt="netexec: 7 contraseñas fallidas contra serviciobackup" width="700">
</p>
<p align="center">
  <img src="capturas/22-fase2-netexec-pwn3d.png" alt="netexec: empresa.local\serviciobackup:P@ss*** (Pwn3d!)" width="700">
</p>

### Eslabón 4 — Escritura en el share "Compartido" → regla 100002 (T1078)

Con la cuenta comprometida, se escribe un fichero en el share mal configurado (fallo nº 2: Everyone con escritura). El JSON de la alerta conserva el forense completo (`shareName`, IP de origen, usuario).

<p align="center">
  <img src="capturas/23-fase2-share-put.png" alt="smbclient escribe pruebadeescritura.txt en el share del DC" width="700">
</p>
<p align="center">
  <img src="capturas/30-alerta-100002-json.png" alt="JSON de la alerta 100002: shareName \\*\Compartido, origen 192.168.56.1" width="700">
</p>

### Eslabón 5 — Escalada: backdoor admin de dominio → reglas 100004 + 100005

La cuenta de servicio **era Admin del dominio** (fallo nº 1): shell WMI remota (`wmiexec`) y puerta trasera. Lección: en un dominio en español, `"Domain Admins"` no existe — el grupo builtin va localizado (`Admins. del dominio`); se enumera primero (`net group /domain`), se ataca después.

<p align="center">
  <img src="capturas/24-fase2-wmiexec-backdoor.png" alt="wmiexec: backdoor creado, primer intento de grupo falla por nombre localizado" width="700">
</p>
<p align="center">
  <img src="capturas/25-fase2-grupos-dominio.png" alt="net group /domain: lista localizada de grupos" width="700">
</p>
<p align="center">
  <img src="capturas/27-fase2-grupo-add-ok.png" alt="net group Admins. del dominio backdoor /add: completado correctamente" width="700">
</p>

**La alerta más grave del día, con detalle forense completo** (quién entró al grupo, desde qué sesión, contra qué grupo):

<p align="center">
  <img src="capturas/26-alerta-100005-dashboard.png" alt="Alerta 100005: T1098, nivel 12, memberName CN=backdoor" width="700">
</p>

### Bonus — las reglas tal y como las renderiza el dashboard

Wazuh muestra cada regla custom con su fichero de origen y sus patrones — el puente visual entre el XML de `local_rules.xml` y la alerta.

<p align="center">
  <img src="capturas/34-regla-100001-detalle.png" alt="Regla 100001 en el dashboard: EventID 4625 + regex de la cuenta de backup" width="700">
</p>
<p align="center">
  <img src="capturas/35-regla-100002-detalle.png" alt="Regla 100002 en el dashboard: EventID 5140|5145 + ShareName" width="700">
</p>
<p align="center">
  <img src="capturas/36-regla-100004-detalle.png" alt="Regla 100004 en el dashboard: EventID 4720 y reglas relacionadas" width="700">
</p>

---

## Lecciones aprendidas

1. **La red del lab es parte del lab**: cambiar el modo de red del manager rompe silenciosamente a todos los agentes (IP fija). Documentado en el diario.
2. El **indexer puede morir en el arranque** (signal 9) si los servicios compiten por RAM: arrancarlo en caliente cuando el manager ya está arriba.
3. `wazuh-db` caído = agentes que entregan eventos pero sin estado (*Unknown/Disconnected* con tráfico real por el 1514).
4. **Sin auditoría en origen no hay detección**: los 5140/5145 no existían hasta activar `auditpol` (File Share) — y el SCA de Wazuh (benchmark CIS) ya lo avisaba.
5. `logall_json` es la sonda definitiva de transporte: distingue "el evento no llega" de "llega y no alerta" en minutos.
6. **hydra no soporta SMB signing**: contra un DC, usa `netexec`.
7. **Los grupos builtin van localizados**: `"Domain Admins"` no existe en un dominio en español — enumera (`net group /domain`) antes de atacar.
8. **El ping de Windows miente por omisión**: ICMP entrante bloqueado por defecto — verifica con puertos reales, no con ping.
9. Kerberos como oráculo de enumeración: `PRINCIPAL_UNKNOWN` vs `PREAUTH_REQUIRED` delata cuentas válidas sin credenciales.
10. Clasifica y documenta cada cierre (TP/FP) como si lo fuera a leer otro analista: timestamps, entidades, justificación.

---

*Lab y documentación: Julia Roxana Natera ([@roxanatera](https://github.com/roxanatera)) — diciembre 2026. 100% laboratorio controlado, sin sistemas de terceros.*
