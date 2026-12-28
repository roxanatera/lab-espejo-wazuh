# FASE 1 — Empresa falsa + capa de detección

> **Estado: ✅ CERRADA — 20/12/2026.** Criterio de cierre: *generar un evento manualmente y ver la alerta en Wazuh*. Superado con los tests A y B (ambos dispararon, con evidencia).

---

## 1. Objetivos

1. Montar una "empresa falsa" realista en un dominio AD: OUs, usuarios, cuentas de servicio y **fallos de seguridad a propósito**.
2. Instrumentarla con un SIEM real: Wazuh (manager + indexer + dashboard) + Sysmon en los endpoints.
3. Escribir **reglas de detección propias** pensadas para *esta* empresa ("¿qué es sospechoso aquí?"), no reglas genéricas.
4. Verificar el ciclo completo: **evento → decodificador → regla → alerta → dashboard**.

## 2. La empresa falsa (`empresa.local`)

- **DC-01**: rol AD DS, dominio `empresa.local`.
- **OUs**: `Empleados`, `Finanzas`, `IT`, `Servicios` (cuentas de servicio).
- **~10 usuarios** repartidos por departamento, con un admin de dominio (`adminjefe`) y usuarios normales.
- **WKS01** unida al dominio; sesiones iniciadas con usuario normal.

### Fallos a propósito (superficie de detección)

| # | Fallo | Por qué duele | MITRE asociado |
|---|-------|---------------|----------------|
| 1 | `SERVICIO_BACKUP` con contraseña débil (`Backup****`) **y** miembro de *Admins del dominio* | Cuenta de servicio con privilegios de dominio = objetivo nº1 de fuerza bruta | T1110 |
| 2 | Share `Compartido` en DC-01 con **escritura para Everyone** | Lateralización y staging de malware sin privilegios | T1078 |
| 3 | `adminjefe` inicia sesión en WKS01 | Credencial de admin expuesta en una workstation (robo con mimikatz-style) | T1003 |
| 4 | Usuario **AS-REP roastable** (sin preautenticación Kerberos) | Cualquiera puede pedir su hash y romperlo offline | T1558.004 |
| 5 | Sin cuentas de administrador local separadas | Contaminación de credenciales en todo el dominio | — |

## 3. La capa de detección

### Stack

- **WAZUH-SRV** (Ubuntu 22.04, `192.168.56.100`): Wazuh 4.7.5 all-in-one (manager, indexer, dashboard).
- **Agentes 4.7.5** en DC-01 y WKS01 + **Sysmon** con config [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config) ([`detection/sysmon/sysmonconfig-export.xml`](../../detection/sysmon/sysmonconfig-export.xml)).
- Canal Sysmon en el agente (`eventchannel` → `Microsoft-Windows-Sysmon/Operational`) — ver fix en [scripts/dc](../../scripts/dc/).

### Reglas custom (`/var/ossec/etc/rules/local_rules.xml`)

Fichero versionado: [`detection/wazuh/local_rules.xml`](../../detection/wazuh/local_rules.xml)

| ID | Nivel | Dispara con | Fuente del log | MITRE | Falsos positivos esperados |
|----|-------|-------------|----------------|-------|-----------------------------|
| 100001 | 10 | Login fallido sobre cuenta que matchea `servicio.?backup\|svc.?backup` | 4625 (Security) | T1110 | Un usuario tecleando mal su contraseña con la sesión de la cuenta de backup abierta (raro). Threshold actual: 1 evento (nivel 10); afinable a `frequency` si genera ruido. |
| 100002 | 8 | Acceso al share `Compartido` | 5140/5145 | T1078 | Copias de seguridad legítimas del propio sistema de backup. |
| 100003 | 10 | Proceso `powershell.exe` con `-enc` en la línea de comandos | Sysmon EID 1 | T1027 | Scripts de administración legítimos con encodedcommand (aquí no hay: si aparece, es incidente). |
| 100004 | 6 | Creación de cuenta de usuario | 4720 | T1136 | Creación por IT legítima (aceptable: nivel bajo, solo visibilidad). |
| 100005 | 12 | Miembro añadido a *Admins del dominio* | 4728 | T1098 | Ninguno esperado: operación reservada a cambio controlado. |
| 100006 | 9 | Petición de TGT | 4768 | T1558.004 | Cualquier login de dominio genera 4768: **esta regla está pendiente de afinar** con detección explícita de cifrado RC4/pre-auth (FASE 2-3). |

## 4. Tests de verificación (cierre de la fase)

### Test A — Fuerza bruta contra la cuenta de backup

**Ejecución (WKS01):** 5 × `runas /user:EMPRESA\SERVICIO_BACKUP cmd` con contraseña incorrecta → 5 × evento 4625 → **5 alertas 100001 (nivel 10, T1110)** registradas en el dashboard y en `alerts.json`.

![Test A - intentos de runas fallidos](../../capturas/10-test-a-fuerzabruta.png)
![Alertas 100001 en el dashboard](../../capturas/11-alerta-100001.png)

**Evidencia del manager** (`/var/ossec/logs/alerts/alerts.json`, 20/12/2026):

| Regla | Alertas | Agente |
|-------|---------|--------|
| 100001 | 5 | WKS01 |

### Test B — PowerShell ofuscado (`-enc`)

**Ejecución (WKS01):** `powershell -enc aABlAGwAbABvAA==` (decodifica a `hello`, inofensivo). El error rojo *"'hello' no se reconoce..."* **es la prueba de ejecución**: PowerShell descodificó y ejecutó el payload. Lo que detecta la regla no es el resultado, es el **patrón de ofuscación en la línea de comandos**.

![Test B - ejecución de powershell -enc](../../capturas/13-test-b-enc.png)

**Resultado:** alerta **100003 (nivel 10, T1027 Defense Evasion)** con la evidencia completa capturada en el campo `win.eventdata.commandLine`:

```
"C:\WINDOWS\...\powershell.exe" -enc aABlAGwAbABvAA==
```

![Alertas 100003 y bonus en el dashboard](../../capturas/14-alerta-100003.png)

**Evidencia del manager:**

| Regla | Alertas | Agente | Nota |
|-------|---------|--------|------|
| 100003 | 7 | WKS01 | 1º intento (13:54 local) no alertó: el agente estaba parado — ver diario |
| 92213 (nativa) | 61 (35 DC-01 / 26 WKS01) | ambas | "Executable dropped in folder commonly used by malware" — nivel 15 |
| 92217 (nativa) | 16 | ambas | Sysmon EID 11 — ficheros escritos |
| 60106 (nativa) | 190 | ambas | Logons correctos (ruido de fondo normal del dominio) |

**Defensa en profundidad**: los mismos hechos disparan reglas propias (100001/100003) *y* reglas nativas de Sysmon (92213/92217). En un SOC, esto permite correlacionar: la 92213 de nivel 15 junto a una 100003 elevaría la prioridad del caso.

## 5. Troubleshooting del día (resumen)

El ciclo completo incluyó depuración real de la plataforma (más detalle en el [diario de operación](../../docs/informes/2026-12-20-diario-operacion.md)):

1. Manager en modo *bridged* → agentes huérfanos → restauración de host-only + netplan por MAC.
2. `wazuh-indexer` killeado al arranque (signal 9) → arranque manual cuando el manager ya está arriba.
3. `wazuh-db` sin arrancar → agentes *Unknown/Disconnected* aunque el 1514 recibiera tráfico → `systemctl restart wazuh-manager`.
4. Agente de WKS01 parado tras el fix → `net start wazuhsvc` en elevado.
5. Técnica de diagnóstico: `logall_json` temporal para distinguir *"el evento no llega"* de *"el evento llega pero no alerta"*.

## 6. Qué viene (FASE 2)

- Fijar Kali en la red host-only y ejecutar desde él:
  - **Hydra** contra SMB con la cuenta `SERVICIO_BACKUP` → debe disparar 100001 con *más* volumen y desde una IP externa (criterio distinto: alerta por origen no-confiable).
  - **GetNPUsers** (Impacket) para AS-REP roasting del usuario roastable → debe disparar 100006 (afinar regla).
  - Acceso y escritura al share `Compartido` → 100002.
  - Creación de usuario + incorporación a Admins del dominio vía PowerShell remoto → 100004/100005.
- Traducir las reglas a formato **Sigma** (`detection/sigma/`).
