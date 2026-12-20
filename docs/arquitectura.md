# 🗺️ Arquitectura del lab

> Última actualización: 2026-12-20 (reconexión y cierre de FASE 1)

## Máquinas

| VM | SO | Rol | IP host-only | Notas |
|----|----|-----|--------------|-------|
| **DC-01** | Windows Server 2019+ (AD DS) | Controlador de dominio `empresa.local`, DNS, share `Compartido` (escritura Everyone — fallo a propósito) | `192.168.56.10` | MAC `08:00:27:B4:70:3B` |
| **WKS01** | Windows 11 Pro (build 26300) | Estación de trabajo del dominio, sede de los tests | `192.168.56.20` | MAC `08:00:27:0A:E5:B0` |
| **WAZUH-SRV** | Ubuntu Server 22.04 | Manager Wazuh 4.7.5 (manager + indexer + dashboard all-in-one) | `192.168.56.100` | MAC `08:00:27:C0:A8:6C`; NIC2 NAT con port-forward `2222→22` para acceso de emergencia |
| **kali** | Kali Linux 2026.3 | Atacante (FASE 2 — pendiente de configurar en host-only) | TBD | |

## Red

- **Adaptador 1** de todas las VMs: **host-only** sobre `vboxnet0` (`192.168.56.1` en el anfitrión).
  - ⚠️ Lección del 20/12: si WAZUH-SRV pasa a *bridged* (p. ej. sobre WiFi `wlp0s20f3`), los agentes pierden al manager y quedan *Disconnected*. La IP `192.168.56.100` es **fija por netplan** (`/etc/netplan/99-hostonly.yaml`, match por MAC).
- **NIC2 de WAZUH-SRV**: NAT con regla `ssh,tcp,,2222,,22` → acceso SSH de emergencia vía `ssh -p 2222 wazuh@127.0.0.1` aunque la red host-only reviente.

## Puertos clave

| Puerto | Servicio | Dónde |
|--------|----------|-------|
| 1514/TCP | `wazuh-remoted` (eventos de agentes) | WAZUH-SRV |
| 1515/TCP | `wazuh-authd` (enrolamiento) | WAZUH-SRV |
| 55000/TCP | Wazuh API | WAZUH-SRV |
| 443/TCP | Dashboard (https, cert autofirmado) | WAZUH-SRV |

## Versiones

| Componente | Versión |
|------------|---------|
| Wazuh manager / agent | 4.7.5 |
| Wazuh indexer (OpenSearch) | 2.8.0 |
| Sysmon | 15.x (MSI `wazuh-agent-4.7.5-1.msi` + config SwiftOnSecurity) |
| VirtualBox (anfitrión Fedora) | 7.2.22 |

## Credenciales (ENMASCARADAS — no commit de reales)

| Cuenta | Dónde | Uso | Contraseña |
|--------|-------|-----|-------------|
| `wazuh` | WAZUH-SRV (local) | SSH y sudo | `1948**-**` (en gestor personal) |
| `Administrador` | Dominio EMPRESA | Administración DC-01 | (en gestor personal) |
| `adminjefe` | Dominio EMPRESA | Usuario admin para tests | (en gestor personal) |
| `SERVICIO_BACKUP` | Dominio EMPRESA | Cuenta de servicio — **débil + admin de dominio a propósito** | `Backup****` |

> 🔒 Regla del repo: las contraseñas reales no se commitean nunca. Este fichero usa máscaras; los valores están en el gestor de contraseñas personal.

## Fallos de seguridad a propósito (superficie de detección de FASE 1)

1. `SERVICIO_BACKUP` con contraseña débil + membresía en *Admins del dominio*.
2. Share `Compartido` en DC-01 con escritura para *Everyone*.
3. Usuario admin del dominio que inicia sesión en WKS01 (credencial expuesta en workstation).
4. Usuario AS-REP roastable ("no requiere preautenticación Kerberos" activado).
5. Usuarios trabajando sin cuenta de administrador local separada.

## Instrumentación

- **Agente Wazuh 4.7.5** en DC-01 y WKS01 (MSI con `WAZUH_MANAGER='192.168.56.100'`), servicio `WazuhSvc`.
- **`ossec.conf` de ambos** incluye además de los canales por defecto:
  ```xml
  <localfile>
    <log_format>eventchannel</log_format>
    <location>Microsoft-Windows-Sysmon/Operational</location>
  </localfile>
  ```
  (fix aplicado en DC-01 el 21/11/2026 y verificado en WKS01 el 20/12/2026 — script: [scripts/dc/fix_wks01_sysmon.ps1](../scripts/dc/fix_wks01_sysmon.ps1))
- **Guest Additions** instaladas en WKS01 y DC-01 (20/12/2026): portapapeles bidireccional y control remoto `VBoxManage guestcontrol`.

## Estado de arranque saludable (checklist)

```bash
# En WAZUH-SRV:
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard   # active ×3
/var/ossec/bin/agent_control -l                                   # agentes Active
ss -ln | grep -E '1514|1515'                                      # escuchando
```

Si el indexer muere al arrancar (signal 9/KILL), arrancarlo en caliente cuando el manager ya esté arriba: `sudo systemctl start wazuh-indexer` — ver [diario de operación](informes/2026-12-20-diario-operacion.md).
