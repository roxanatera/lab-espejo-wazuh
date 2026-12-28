[**Español**](README.md) | [English](README.en.md)

# Lab Espejo — Detección en dominio Active Directory con Wazuh + Sysmon

> Laboratorio de ciberdefensa: una empresa falsa (`empresa.local`) levantada en VirtualBox, instrumentada con un SIEM real (Wazuh 4.7.5) y telemetría de procesos (Sysmon), con reglas de detección propias escritas "a medida" de la empresa simulada y verificadas con una cadena de ataque real ejecutada desde Kali.

![Estado](https://img.shields.io/badge/fase_1-✓_completada-brightgreen) ![Fase 2](https://img.shields.io/badge/fase_2-✓_completada-brightgreen) ![Plataforma](https://img.shields.io/badge/plataforma-VirtualBox_7.2-blue) ![SIEM](https://img.shields.io/badge/SIEM-Wazuh_4.7.5-blueviolet) ![Telemetría](https://img.shields.io/badge/telemetría-Sysmon_(SwiftOnSecurity)-orange) ![Fase 3](https://img.shields.io/badge/fase_3-✓_completada-brightgreen)

> 🔒 **Higiene de credenciales**: las capturas con credenciales u hashes del laboratorio aparecen tapados en esta versión (entorno aislado, sin sistemas reales). Las imágenes originales permanecen en el historial de Git.

---

## Resumen ejecutivo

| | |
|---|---|
| **Qué es** | Un dominio AD funcional con fallos de seguridad *a propósito*, monitorizado por un SIEM, usado para entrenar el ciclo completo **detectar → alertar → investigar**. |
| **Qué demuestra** | Administración de AD, despliegue de agentes SIEM, escritura de reglas custom en Wazuh (XML + mapeo MITRE ATT&CK), ejecución de una kill chain real desde una máquina externa y debugging operativo de toda la stack. |
| **Estado** | **FASES 1, 2 y 3 cerradas** (última: 28/12/2026): 11 reglas custom desplegadas, 9 verificadas con alertas reales, incluida la detección de **DCSync** (robo de la base de datos de credenciales del dominio). |
| **Siguiente** | FASE 4 — informe final: cobertura ATT&CK completa, hallazgos y hardening recomendado. |

## Qué habilidades demuestra este proyecto

- **Administración de Active Directory**: promoción de DC, OUs, usuarios, cuentas de servicio y fallos deliberados.
- **SIEM**: instalación all-in-one de Wazuh, gestión de agentes, diagnóstico de `wazuh-db`/`remoted`/`analysisd`.
- **Detección**: reglas custom en `local_rules.xml` con campos del decodificador Windows/Sysmon (`win.system.eventID`, `win.eventdata.image`) y mapeo a MITRE ATT&CK. Correlación por umbral y traducción de las 11 reglas a Sigma.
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
| 100007 | 12 | Acceso a la memoria de LSASS (dump de credenciales) | Sysmon EID 10 | T1003.001 — OS Credential Dumping |
| 100008 | 10 | Fichero de volcado (`.dmp`) creado en Temp | Sysmon EID 11 | T1003.001 — OS Credential Dumping |
| 100009 | 14 | Fuerza bruta sostenida (correlación por umbral) | correlación de 4625 | T1110 — Brute Force |
| 100010 | 14 | DCSync: replicación de credenciales del dominio | 4662 (Security) | T1003.006 — DCSync |
| 100011 | 10 | Manipulación de RemoteRegistry (pre-volcado) | Sysmon EID 13 | T1003.005 — Cached Credentials |

Cada regla documentada con sus falsos positivos esperados y su verificación en: [attack/fases/](attack/fases/)

Verificadas con alertas reales: 100001–100006 (FASES 1–2), 100010, 100011 y 100009 (FASE 3). Las reglas 100007/100008 quedaron sin verificar: el volcado clásico de LSASS está bloqueado por PPL en Windows 11 (FASE 3).

## Roadmap

- [x] **FASE 1 — Empresa falsa + capa de detección** *(20/12/2026)* — AD con OUs/usuarios/fallos a propósito, Wazuh + Sysmon desplegados, 6 reglas custom, tests A/B verificados. [Informe](attack/fases/01-fase1-empresa-y-deteccion.md)
- [x] **FASE 2 — Cadena de ataque desde Kali** *(20/12/2026)* — recon + AS-REP roasting + fuerza bruta SMB + acceso al share + backdoor admin: **las 6 reglas detectaron**, 58 alertas custom el día. [Informe](attack/fases/02-fase2-ataques.md)
- [x] **FASE 3 — Robo de credenciales y detección DCSync** *(28/12/2026)* — PPL bloquea el dump clásico → pivote a secretsdump (T1003.005) y DCSync (T1003.006) **invisibles por defecto** → reglas 100010 (nivel 14) y 100011 escritas sobre eventos reales + **correlación por umbral (100009)** + **traducción a Sigma de las 11 reglas**. [Evidencias](#evidencias-fase-3--robo-de-credenciales-y-detección-dcsync)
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
│   ├── wazuh/local_rules.xml  ← las 11 reglas custom (desplegadas en el manager)
│   ├── sysmon/sysmonconfig-export.xml ← config SwiftOnSecurity
│   └── sigma/                 ← las 11 reglas traducidas a Sigma
├── attack/fases/              ← informes de cada fase con evidencias
├── scripts/dc/                ← fixes de agentes (PS/CMD)
└── capturas/                  ← 30 evidencias de ataques y detección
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

## Evidencias FASE 3 — robo de credenciales y detección DCSync

La cadena más valiosa del lab: explotar el fallo nº 3 (admin del dominio con credenciales expuestas en la workstation) hasta replicar la base de datos completa de contraseñas — y hacerla visible en el SIEM.

### 3.1 El dump clásico de LSASS está muerto: PPL por defecto

`RunAsPPL = 0x2` en WKS01: LSASS corre como *Protected Process Light* (protección por defecto de Windows 11). El volcado clásico con `comsvcs.dll` falla silenciosamente — incluso como SYSTEM. **El hardening por defecto del fabricante derrota la técnica T1003.001 clásica.**

### 3.2 `secretsdump` sobre WKS01 — credenciales cacheadas (T1003.005)

`impacket-secretsdump` extrae, por SMB puro (sin tocar LSASS ni PPL): hashes locales, **credenciales cacheadas de dominio (DCC2)** — incluida la de `adminjefe`, el admin del dominio logado en la workstation —, LSA secrets y claves DPAPI.

<p align="center">
  <img src="capturas/42-fase3-secretsdump-wks01.png" alt="secretsdump en WKS01: SAM, DCC2 de adminjefe, LSA secrets y DPAPI" width="700">
</p>

> ⚠️ Las capturas muestran hashes de un **laboratorio aislado y sin servicios reales**. En producción jamás se documentaría así.

### 3.3 DCSync contra DC-01 — la base de datos entera del dominio (T1003.006)

Con la cuenta de servicio siendo *Admins. del dominio*, `secretsdump` contra el DC replica la base de datos NTDS completa vía **DRSUAPI**: todos los hashes NTLM, incluido **`krbtgt`** — la llave con la que se forjan *Golden Tickets*.

<p align="center">
  <img src="capturas/43-fase3-dcsync.png" alt="secretsdump contra DC-01: DRSUAPI y hash de krbtgt" width="700">
</p>

### 3.4 El SOC por defecto fue ciego — y lo hicimos ver

**Hallazgo de la fase**: ni una sola alerta nativa por estos dos ataques (ni el volcado local ni el DCSync). Con la telemetría por defecto, un atacante roba toda la base de datos de contraseñas **sin que el SIEM diga nada**.

Solución: reglas custom **basadas en los eventos reales observados** (lección: testear contra el pipeline real, no contra documentación):

| Regla | Detecta | Técnica | Nivel |
|-------|---------|---------|-------|
| **100010** | Evento 4662 con GUID de replicación DRSUAPI (`1131f6aa...00c04fc2dcd2` — GUIDs canónicos de Microsoft: DS-Replication-Get-Changes / -All) | T1003.006 — DCSync | **14** |
| **100011** | Sysmon 13 tocando `Services\RemoteRegistry\` (el secretsdump activa el servicio para volcar) | T1003.005 | 10 |

**Resultado: el DCSync detectado — 52 alertas 100010 (nivel 14) en una sola ejecución:**

<p align="center">
  <img src="capturas/44-alerta-100010-dcsync.png" alt="Alertas 100010: DCSync T1003.006 nivel 14 en el dashboard" width="700">
</p>

### 3.5 Nota de troubleshooting

El intento de habilitar la auditoría de directorio con `auditpol` falló con `0x00000057` (nombres de subcategoría no válidos en esta build localizada) — documentado como pendiente de resolver por GUID (`auditpol /list /subcategory:*`).

<p align="center">
  <img src="capturas/45-fase3-auditpol-error.png" alt="auditpol falla con parametro no correcto en ambas variantes" width="700">
</p>

> *Curiosidad operativa: la ventana muestra que DC-01 corre desde el snapshot `fase2-limpia-2026-12-20` — otro recordatorio de que los snapshots restauran también sus Guest Additions (y su ausencia de portapapeles).*

### 3.6 Correlación por umbral — regla 100009 (T1110)

Regla compuesta: **más de 5 alertas 100001 en una ventana de 2 minutos** → escalado a nivel 14 ("fuerza bruta sostenida"). La sintaxis de Wazuh para la agregación: `frequency` y `timeframe` van como **atributos** de la etiqueta `<rule>`, no como elementos hijos.

Test seguro contra bloqueo de cuentas: fuerza bruta contra un usuario **inexistente que matchea la regex** de la regla (`svc_backup_test`) — los 4625 registran el nombre intentado exista o no, y así no se toca la cuenta real:

```bash
printf 'svc_backup_test\n' > users.txt
printf 'wrong1\n...\nwrong7\n' > pass.txt
netexec smb 192.168.56.10 -u users.txt -p pass.txt --continue-on-success
```

<p align="center">
  <img src="capturas/47-fase3-netexec-umbral.png" alt="netexec: 7 fallos contra svc_backup_test en una ventana" width="700">
</p>

**La escalada disparó — nivel 14 al superar el umbral:**

<p align="center">
  <img src="capturas/48-alerta-100009-umbral.png" alt="Alerta 100009: fuerza bruta sostenida, nivel 14, T1110" width="700">
</p>

### 3.7 Reglas a Sigma — portabilidad entre SIEMs

Las 11 reglas custom traducidas a formato Sigma en [`detection/sigma/`](detection/sigma/) (una por fichero, con MITRE incluido), para poder portarlas a Elastic, Splunk, LimaCharlie… sin reescribirlas.

### 3.8 Verificación final de la 100011

Repetición del secretsdump sobre WKS01 con la regla corregida (backslashes al estilo nativo): **2 alertas 100011** (T1003.005) — una por la activación del servicio y otra por su desactivación. Y de nuevo **defensa en profundidad**: junto a ellas la nativa 61104 (*Service startup type was changed*).

<p align="center">
  <img src="capturas/46-alerta-100011-dashboard.png" alt="Alertas 100011 junto a la nativa 61104 en el dashboard" width="700">
</p>

## Cuadro final de la FASE 3

| Técnica | Regla | Verificación |
|---------|-------|--------------|
| T1003.001 — dump clásico de LSASS | 100007/100008 | Bloqueada por **PPL** por defecto (documentado) |
| T1003.005 — secretsdump local (SAM/LSA/DCC2) | **100011** | ✅ 2 alertas |
| T1003.006 — DCSync (NTDS completa + krbtgt) | **100010** | ✅ 52 alertas (nivel 14) |
| T1110 — fuerza bruta sostenida (umbral) | **100009** | ✅ 1 alerta de escalado (nivel 14) |

### FASE 3 — pendiente

- [x] Verificar la **100011** con una repetición del secretsdump sobre WKS01 *(2 alertas)*
- [x] **Correlación por umbral** (100009): fuerza bruta sostenida → escalado a nivel 14 verificado
- [x] **Reglas a Sigma**: las 11 reglas traducidas en [`detection/sigma/`](detection/sigma/)
- [ ] Auditoría de directorio por GUID (para que la 100010 dependa menos del estado por defecto del DC)
- [ ] Verificar **100007/100008** con un volcado de LSASS (el dump clásico está bloqueado por PPL)
- [ ] Reducir falsos positivos: filtrar el grupo en 100005, la preautenticación en 100006 y excluir cuentas de equipo (`$`, replicación legítima DC↔DC) en 100010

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
11. **PPL por defecto derrota el dump clásico de LSASS**: el hardening del fabricante protege sin intervención del SOC — y obliga al atacante a pivotes (secretsdump, DCSync).
12. **Contrasta los GUID con la fuente primaria**: los derechos de replicación que usa DCSync (`1131f6aa`/`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`) son los mismos en todos los dominios (Microsoft Learn); una fuente secundaria los daba mal. La lección real se mantiene: escribe las reglas contra los eventos reales y verifica cada GUID en la documentación oficial.
13. **El escape de backslashes en las reglas**: para pcre2, `Services\\\\RemoteRegistry` (estilo nativo de Wazuh), no `Services\\...`.
14. **`wazuh-logtest` no replica el decoding de eventchannel de Windows**: los grupos (`windows`, `sysmon_event_*`) no se asignan en el simulador — la única prueba válida es el pipeline real.
15. **Las detecciones invisibles por defecto**: secretsdump y DCSync no generan ni una alerta nativa — sin reglas custom, el robo total de credenciales es silencioso.
16. **Los snapshots restauran TODO**: incluidas las Guest Additions ausentes (y su portapapeles roto).
17. **En Wazuh, `frequency`/`timeframe` son atributos de `<rule>`**: como elementos hijos, el analysisd rechaza la regla y el manager cae — valida el XML antes de reiniciar en caliente.
18. **Test de umbral sin riesgo de bloqueo**: fuerza bruta contra un usuario inexistente que matchea la regex — el 4625 registra el nombre intentado igual.

---

*Lab y documentación: Julia Roxana Natera ([@roxanatera](https://github.com/roxanatera)) — diciembre 2026. 100% laboratorio controlado, sin sistemas de terceros.*
