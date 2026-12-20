# 🖥️ Lab Espejo — Detección en dominio Active Directory con Wazuh + Sysmon

> Laboratorio de ciberdefensa: una empresa falsa (`empresa.local`) levantada en VirtualBox, instrumentada con un SIEM real (Wazuh 4.7.5) y telemetría de procesos (Sysmon), con reglas de detección propias escritas "a medida" de la empresa simulada y verificadas con ataques controlados.

![Estado](https://img.shields.io/badge/fase_1-completada-brightgreen) ![Plataforma](https://img.shields.io/badge/plataforma-VirtualBox_7.2-blue) ![SIEM](https://img.shields.io/badge/SIEM-Wazuh_4.7.5-blueviolet) ![Telemetría](https://img.shields.io/badge/telemetr%C3%ADa-Sysmon_(SwiftOnSecurity)-orange)

---

## 📌 Resumen ejecutivo

| | |
|---|---|
| **Qué es** | Un dominio AD funcional con fallos de seguridad *a propósito*, monitorizado por un SIEM, usado para entrenar el ciclo completo **detectar → alertar → investigar**. |
| **Qué demuestra** | Administración de AD, despliegue de agentes SIEM, escritura de reglas custom en Wazuh (XML + mapeo MITRE ATT&CK), y debugging operativo de la stack completa. |
| **Estado** | ✅ **FASE 1 cerrada** (20/12/2026): empresa montada, 6 reglas custom desplegadas, 2 tests de ataque verificados con alertas reales (regla 100001 — fuerza bruta, regla 100003 — PowerShell ofuscado). |
| **Siguiente** | 🔜 FASE 2: ataques reales desde Kali (fuerza bruta SMB/Kerberos, AS-REP roasting) capturados por las reglas. |

---

## 🧠 Qué habilidades demuestra este proyecto

- **Administración de Active Directory**: promoción de DC, OUs, usuarios, cuentas de servicio, GPOs básicas.
- **SIEM**: instalación all-in-one de Wazuh, gestión de agentes, `wazuh-db`, `remoted`, `analysisd`.
- **Detección**: reglas custom en `local_rules.xml` con campos del decodificador Windows/Sysmon (`win.system.eventID`, `win.eventdata.image`), mapeo a **MITRE ATT&CK**.
- **Telemetría de endpoints**: Sysmon con configuración SwiftOnSecurity, canal `eventchannel`.
- **Redes de laboratorio**: redes host-only vs. bridged, IP estática (netplan), troubleshooting de conectividad agente↔manager.
- **Operación**: diagnóstico de fallos reales (indexer killeado, agentes en backoff, canales de eventos rotos) — ver [diario de operación](docs/informes/2026-12-20-diario-operacion.md).

---

## 🗺️ Arquitectura

```mermaid
flowchart LR
    subgraph VirtualBox["VirtualBox — red host-only 192.168.56.0/24"]
        KALI["🎯 kali-linux<br/>atacante<br/>(FASE 2)"]
        DC["🏛️ DC-01<br/>Windows Server / AD DS<br/>192.168.56.10<br/>empresa.local"]
        WKS["💻 WKS01<br/>Windows 11 Pro<br/>192.168.56.20"]
        SRV["🛡️ WAZUH-SRV<br/>Ubuntu 22.04<br/>192.168.56.100"]
    end
    DC -- "agente Wazuh 4.7.5 + Sysmon (1514)" --> SRV
    WKS -- "agente Wazuh 4.7.5 + Sysmon (1514)" --> SRV
    KALI -. "ataques (fase 2)" .-> DC
    KALI -. "ataques (fase 2)" .-> WKS
```

| VM | SO | Rol | IP (host-only) |
|----|----|-----|----------------|
| **DC-01** | Windows Server (AD DS) | Controlador de dominio `empresa.local`, DNS, share "Compartido" | `192.168.56.10` |
| **WKS01** | Windows 11 Pro | Estación de trabajo unida al dominio | `192.168.56.20` |
| **WAZUH-SRV** | Ubuntu 22.04 | Manager Wazuh (manager + indexer + dashboard), SSH + NAT | `192.168.56.100` |
| **kali** | Kali Linux 2026.3 | Atacante (FASE 2) | (pendiente de fijar) |

Detalles completos (credenciales *enmascaradas*, versiones, configuración de red): [docs/arquitectura.md](docs/arquitectura.md)

---

## 🛡️ Cobertura de detección (reglas custom)

Reglas en [`detection/wazuh/local_rules.xml`](detection/wazuh/local_rules.xml), diseñadas pensando en *"¿qué es sospechoso en esta empresa concreta?"*:

| ID | Nivel | Detección | Evento | MITRE |
|----|-------|-----------|--------|-------|
| 100001 | 10 | Fuerza bruta sobre la cuenta de servicio `SERVICIO_BACKUP` | 4625 (Security) | T1110 — Brute Force |
| 100002 | 8 | Acceso al share "Compartido" del DC | 5140/5145 (Security) | T1078 — Valid Accounts |
| 100003 | 10 | PowerShell con ofuscación `-enc` | Sysmon EID 1 | T1027 — Obfuscated Files |
| 100004 | 6 | Creación de cuentas en el dominio | 4720 (Security) | T1136 — Create Account |
| 100005 | 12 | Usuario añadido a *Admins del dominio* | 4728 (Security) | T1098 — Account Manipulation |
| 100006 | 9 | Petición de TGT Kerberos (AS-REP roasting) | 4768 (Security) | T1558.004 — ASREPRoast |

Cada regla documentada con sus **falsos positivos esperados** en: [attack/fases/01-fase1-empresa-y-deteccion.md](attack/fases/01-fase1-empresa-y-deteccion.md)

---

## 📅 Roadmap de fases

- [x] **FASE 1 — Empresa falsa + capa de detección** *(20/12/2026)* — AD con OUs/usuarios/fallos a propósito, Wazuh + Sysmon desplegados, 6 reglas custom, tests A/B verificados.
- [x] **FASE 2 — Cadena de ataque desde Kali** *(20/12/2026)* — recon + AS-REP roasting + fuerza bruta SMB + acceso al share + backdoor admin: **las 6 reglas custom detectaron**, 58 alertas custom el día. [Informe](attack/fases/02-fase2-ataques.md)
- [ ] **FASE 3 — Evasión y correlación**: dump de credenciales en WKS01 (fallo nº 3), evasión simple de reglas (timing, renombrado), correlación por umbral (100001 externo + volumen), reglas a Sigma.
- [ ] **FASE 4 — Informe final**:ATT&CK coverage, hallazgos, hardening recomendado.

---

## 📁 Mapa del repositorio

```
lab-espejo/
├── README.md                  ← este fichero
├── docs/
│   ├── arquitectura.md        ← máquinas, red, credenciales (enmascaradas), versiones
│   └── informes/
│       └── 2026-12-20-diario-operacion.md   ← troubleshooting real del día
├── detection/
│   ├── wazuh/local_rules.xml  ← las 6 reglas custom (desplegadas en el manager)
│   ├── sysmon/sysmonconfig-export.xml ← config SwiftOnSecurity
│   └── sigma/                 ← (fase 2: traducción de reglas a Sigma)
├── attack/fases/
│   └── 01-fase1-empresa-y-deteccion.md ← informe completo de la fase 1
├── scripts/dc/                ← fixes de agentes (PS/CMD)
└── capturas/                  ← evidencias de los tests
```

---

## ✅ Evidencias clave (FASE 1)

| Test | Ataque simulado | Alerta esperada | Resultado |
|------|-----------------|-----------------|-----------|
| **A** | 5 logins fallidos contra `EMPRESA\SERVICIO_BACKUP` desde WKS01 | 100001 (nivel 10, T1110) | ✅ **5 alertas** capturadas |
| **B** | `powershell -enc aABlAGwAbABvAA==` desde WKS01 | 100003 (nivel 10, T1027) | ✅ **7 alertas** con `commandLine` capturado |
| — | Actividad normal de dominio | Reglas nativas de Sysmon | ✅ 92213 (61), 92217 (16), 60106 (190) |

**Defensa en profundidad en acción**: los mismos hechos disparan reglas propias *y* reglas nativas del SIEM.

### Ataque simulado (lo que ejecuté en WKS01)

<p align="center">
  <img src="capturas/10-test-a-fuerzabruta.png" alt="5 intentos de runas contra SERVICIO_BACKUP con error 1326" width="700">
</p>
<p align="center">
  <img src="capturas/13-test-b-enc.png" alt="Ejecución de powershell -enc con error esperado de hello" width="700">
</p>

### Detección (lo que vio el SOC)

<p align="center">
  <img src="capturas/11-alerta-100001.png" alt="5 alertas de la regla 100001 (nivel 10, T1110) en el dashboard de Wazuh" width="700">
</p>
<p align="center">
  <img src="capturas/14-alerta-100003.png" alt="Alerta 100003 (nivel 10, T1027) y reglas nativas de Sysmon en el dashboard" width="700">
</p>

*(El error rojo de `hello` en el Test B es parte de la evidencia: demuestra que PowerShell descodificó y ejecutó el comando ofuscado — que es exactamente lo que la regla detecta.)*

---

## ✅ Evidencias FASE 2 — la kill chain externa, eslabón por eslabón

Cada eslabón: **ejecución del ataque + alerta que generó + qué demuestra**. Informe completo: [attack/fases/02-fase2-ataques.md](attack/fases/02-fase2-ataques.md).

### 🔗 Eslabón 1 — Reconocimiento (sin alerta: ruido normal)

```bash
nmap -sV -p 88,135,389,445 192.168.56.10
```
Un DC expone Kerberos (88), RPC (135), LDAP (389 — **revela el dominio `empresa.local`**) y SMB (445). El escaneo en sí no dispara el SIEM: detección de *scanning* = objetivo IDS/IPS (FASE 3).

<p align="center">
  <img src="capturas/20-fase2-recon.png" alt="nmap contra DC-01: 88, 135, 389, 445 abiertos, dominio empresa.local visible" width="700">
</p>

### 🔗 Eslabón 2 — AS-REP Roasting de `mariatorres` → regla 100006 (T1558.004)

La cuenta con *"no requiere preautenticación Kerberos"* entrega su hash **sin contraseña ni sesión**:

```
$krb5asrep$23$mariatorres@EMPRESA:fefc30b2...   ← roba este hash y lo crackea offline
```

**Detección: 19 alertas 100006** (nivel 9, Credential Access) por las peticiones de TGT desde `192.168.56.101`.

<p align="center">
  <img src="capturas/21-fase2-asrep-hash.png" alt="GetNPUsers obtiene el hash AS-REP de mariatorres" width="700">
</p>
<p align="center">
  <img src="capturas/28-alerta-100006-asrep.png" alt="Lista de alertas 100006 en el dashboard: T1558.004 Credential Access" width="700">
</p>

*(Captura adicional con el fallo previo `KDC_ERR_C_PRINCIPAL_UNKNOWN`: enumerar usuarios por errores de Kerberos es en sí una técnica de descubrimiento — ver [captura](capturas/21a-fase2-asrep-error-flag.png).)*

### 🔗 Eslabón 3 — Fuerza bruta SMB sobre `serviciobackup` → regla 100001 (T1110)

- `hydra` **falló contra el DC** (`invalid reply`): no soporta **SMB signing** — lección de ofensa.
- `netexec` (sucesor de CrackMapExec) gestiona las firmas y prueba el diccionario completo:

<p align="center">
  <img src="capturas/22a-fase2-hydra-invalid-reply.png" alt="hydra falla con invalid reply por SMB signing" width="700">
</p>
<p align="center">
  <img src="capturas/22b-fase2-netexec-fallos.png" alt="netexec: 7 contraseñas fallidas contra serviciobackup" width="700">
</p>

**Resultado: cuenta comprometida** — 24 alertas 100001 en DC-01 con **origen externo** `192.168.56.101`:

<p align="center">
  <img src="capturas/22-fase2-netexec-pwn3d.png" alt="netexec: empresa.local\serviciobackup:P@ss*** (Pwn3d!)" width="700">
</p>

### 🔗 Eslabón 4 — Escritura en el share "Compartido" → regla 100002 (T1078)

Con la cuenta comprometida, se escribe un fichero en el share mal configurado (fallo nº 2: *Everyone* con escritura). **1 alerta 100002** (nivel 8).

<p align="center">
  <img src="capturas/23-fase2-share-put.png" alt="smbclient escribe pruebadeescritura.txt en el share del DC" width="700">
</p>
<p align="center">
  <img src="capturas/30-alerta-100002-json.png" alt="JSON de la alerta 100002: shareName \\*\Compartido, origen 192.168.56.1" width="700">
</p>

*(El JSON de la alerta conserva el forense completo: `shareName`, `ipAddress` de origen, `subjectUserName: serviciobackup`.)*

### 🔗 Eslabón 5 — Escalada: backdoor admin de dominio → reglas 100004 + 100005

La cuenta de servicio **era Admin del dominio** (fallo nº 1): shell WMI remota y puerta trasera:

```cmd
net user backdoor P@ss*** /add                          → 4720 → ALERTA 100004
net group "Admins. del dominio" backdoor /add           → 4728 → ALERTA 100005 (nivel 12)
```

<p align="center">
  <img src="capturas/24-fase2-wmiexec-backdoor.png" alt="wmiexec: backdoor creado, primer intento de grupo falla por nombre localizado" width="700">
</p>

**Lección**: en un dominio en español, `"Domain Admins"` no existe — el grupo es `Admins. del dominio` (grupos builtin localizados). Enumerar antes de atacar:

<p align="center">
  <img src="capturas/25-fase2-grupos-dominio.png" alt="net group /domain: lista localizada de grupos" width="700">
</p>
<p align="center">
  <img src="capturas/27-fase2-grupo-add-ok.png" alt="net group Admins. del dominio backdoor /add: completado correctamente" width="700">
</p>

**La alerta más grave del día, con detalle forense completo** (quién, a qué grupo, desde qué sesión):

<p align="center">
  <img src="capturas/26-alerta-100005-dashboard.png" alt="Alerta 100005: T1098, nivel 12, memberName CN=backdoor" width="700">
</p>

### 🎛️ Bonus — las reglas tal y como las ve el dashboard

Wazuh muestra cada regla custom con su fichero de origen y patrones (el `local_rules.xml` renderizado), junto al resto de la familia:

<p align="center">
  <img src="capturas/34-regla-100001-detalle.png" alt="Regla 100001 en el dashboard: EventID 4625 + regex de la cuenta de backup" width="700">
</p>
<p align="center">
  <img src="capturas/35-regla-100002-detalle.png" alt="Regla 100002 en el dashboard: EventID 5140|5145 + ShareName" width="700">
</p>
<p align="center">
  <img src="capturas/36-regla-100004-detalle.png" alt="Regla 100004 en el dashboard: EventID 4720 y reglas relacionadas" width="700">
</p>

## 🔧 Lecciones aprendidas (resumen)

1. **La red del lab es parte del lab**: cambiar el modo de red de la VM manager rompe silenciosamente a todos los agentes (apuntan a una IP fija). Documentado en el diario.
2. El **indexer se puede morir en el arranque** si los servicios compiten por RAM: en ese caso arrancarlo manualmente cuando el manager ya está arriba.
3. `wazuh-db` caído = agentes recibidos pero sin estado (aparecen como *Unknown/Disconnected* aunque el tráfico fluya por el 1514).
4. Sin Guest Additions no hay portapapeles ni control remoto del invitado: instalarlas temprano en el lab.
5. `logall` es la herramienta de diagnóstico definitiva para saber si un evento *llega* aunque *no alerte*.

---

*Lab y documentación: Julia Roxana Natera ([@roxanatera](https://github.com/roxanatera)) —dic. 2026. 100% laboratorio controlado, sin sistemas de terceros.*
