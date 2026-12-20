# 📔 Diario de operación — 20/12/2026: reconexión del lab y cierre de FASE 1

> Registro cronológico del troubleshooting real del día. Objetivo: mostrar no solo el resultado, sino **cómo se depura una stack de SIEM en producción (de laboratorio)**.

## Contexto

El lab llevaba parado desde el 21/11/2026. Ese día quedamos a medias: reglas `local_rules.xml` v2 desplegadas y test de la regla 100003 en curso, sin confirmar. Hoy: arrancar el lab, reconectar agentes, terminar los tests y cerrar FASE 1.

## Timeline de incidencias y resolución

### 11:31 — Descubrimiento: el manager cambió de red

- Síntoma: dashboard accesible (por la IP de red doméstica), agentes **Disconnected**.
- Diagnóstico (`VBoxManage showvminfo WAZUH-SRV`): NIC1 en **bridged sobre WiFi** (`wlp0s20f3`), no en host-only. Los agentes apuntan a la IP fija `192.168.56.100` → imposible que conecten.
- **Lección 1**: en un lab con agentes que apuntan a IP fija, el modo de red del manager es configuración crítica. Documentarlo y no tocarlo "de paseo".

### 11:40 — Cambio a host-only "en caliente" y sus efectos

- `VBoxManage controlvm "WAZUH-SRV" nic1 hostonly vboxnet0` — el host-only del anfitrión (`192.168.56.1`) queda correcto.
- Pero el huésped no re-aplica su red al cambiar la NIC en caliente → ping a `192.168.56.100` = *Host Unreachable* (ARP FAILED).
- Resolución: **reset de la VM** para que netplan (IP estática por MAC) aplique al arranque. → PING OK.
- **Lección 2**: cambio de NIC en caliente + netplan = reinicio del huésped para converger.

### 12:44 — `wazuh-indexer` muere en el arranque (signal 9 / KILL)

- `wazuh-manager` activo, pero indexer y dashboard `failed`. `journalctl`: `Main process exited, code=killed, status=9/KILL` a los 5 s de arrancar.
- Sin rastro de OOM-killer del kernel en `dmesg`; RAM disponible 3.2G una vez el manager está solo arriba. Interpretación: presión de memoria durante la **carrera de arranque** (los 3 servicios compiten).
- Resolución: `sudo systemctl start wazuh-indexer` **cuando el manager ya está activo** → active estable; después el dashboard.
- **Lección 3**: en all-in-one con 4 GB, si el indexer muere al boot, arrancarlo en caliente. (FASE 2: subir RAM de la VM a 6 GB o bajar heap de la JVM para evitarlo.)

### 12:58 — Agentes "Unknown/Disconnected" con tráfico real por el 1514

- `tcpdump -i any port 1514` mostraba **paquetes de eventos** desde `192.168.56.10` y `192.168.56.20`… pero `agent_control -l` los daba por *Unknown*.
- Diagnóstico: `wazuh-remoted` logueaba `Cannot connect to 'queue/db/wdb'` — **`wazuh-db` no estaba vivo**: los eventos entraban, pero nadie les asignaba estado.
- Resolución: `systemctl restart wazuh-manager` → `wazuh-db`, `analysisd`, `remoted` arriba → agentes **Active**.
- **Lección 4**: estado de agente ≠ conectividad TCP. Sin `wazuh-db`, el manager no mantiene el estado de los agentes. Symptom: "Active/Disconnected" contradictorio con el tráfico observado.

### 13:11 — Test A (fuerza bruta) ✅

- 5 × `runas /user:EMPRESA\SERVICIO_BACKUP cmd` con contraseña errónea desde WKS01.
- **5 alertas 100001** (nivel 10, T1110) visibles en el dashboard y en `alerts.json`. La regla diseñada el 21/11 funcionó a la primera.

### 13:35 — El agente de WKS01 se queda parado tras el fix

- Al ejecutar el fix del canal Sysmon en WKS01 desde una consola **no elevada**, el script imprime `YA_EXISTE` pero `net stop wazuhsvc` (que sí paró el servicio) y el `net start` fallaron en silencio → agente **Disconnected** con último keepalive 13:37.
- Resolución: `net start wazuhsvc` en PowerShell **como Administrador** → **Active**.
- **Lección 5**: los scripts de fix deben verificar el resultado real (`Get-Service`) y no solo imprimir el mensaje final. (Mejora pendiente del script.)

### 13:54 → 14:47 — Test B: de "no llega" a "alerta doble"

- Primer `powershell -enc` (13:54): sin alerta — el agente estaba parado (incidencia anterior).
- Diagnóstico con técnica determinista: **`<logall_json>yes</logall_json>` temporal** en el manager + reinicio → distinguir *"el evento no llega"* de *"llega y no alerta"*.
- Resultado del muestreo: **0 eventos de WKS01** (agente parado, ya resuelto) vs. **eventos Sysmon de DC-01 fluyendo** con el esquema correcto (`win.system.eventID`, `win.eventdata...`).
- Tras arrancar el agente y repetir el test: **6 alertas 100003** (nivel 10, T1027) con `commandLine` completo capturado, **más las nativas 92213 (nivel 15, T1105)** de Sysmon.
- `logall` devuelto a `no` y manager reiniciado → agentes Active.
- **Lección 6**: `logall` es la sonda definitiva de transporte. Úsalo minutos, no para siempre (ruido).

### 12:00-14:00 — Guest Additions: el puente perdido

- Sin GA: sin portapapeles anfitrión↔invitado y sin `VBoxManage guestcontrol` (los fixes manuales en consola eran inevitables).
- GA instalada en WKS01 y DC-01 (ISO montado en caliente, `--type dvddrive`), portapapeles bidireccional, y el control remoto vuelve a estar disponible para las próximas fases.
- **Lección 7**: instala GA *antes* de necesitarla. Credenciales de guestcontrol: volver a dejar un `passwordfile` temporal bien guardado o documentar la cuenta de servicio para automatización.

## Estado final del día

- Manager, indexer, dashboard: **activos y estables**.
- DC-01 y WKS01: **Active**, con Sysmon fluyendo.
- Reglas 100001 y 100003 **verificadas con alertas reales** (y nativas de Sysmon de bonus).
- FASE 1: **cerrada**. Siguiente: FASE 2 (ataques desde Kali).

## Métricas del día

| Métrica | Valor |
|---------|-------|
| Incidencias diagnosticadas y resueltas | 6 |
| Alertas custom verificadas | 12 (5 × 100001 + 7 × 100003) |
| Reglas nativas que dispararon de fondo | 92213 (61), 92217 (16), 60106 (190) |
| Cambios de configuración revertidos | 1 (logall) |
