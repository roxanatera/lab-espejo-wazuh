# Fix WKS01: anade el canal de Sysmon al ossec.conf del agente Wazuh y reinicia el servicio
# (equivalente al fix3_dc01.ps1 aplicado en DC-01 el 21/11/2026)

$f = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
$c = Get-Content $f -Raw

if ($c -match 'Microsoft-Windows-Sysmon/Operational') {
    Write-Output 'YA_EXISTE'
} else {
    $block = "`r`n  <localfile>`r`n    <log_format>eventchannel</log_format>`r`n    <location>Microsoft-Windows-Sysmon/Operational</location>`r`n  </localfile>`r`n"
    $idx = $c.IndexOf('</ossec_config>')
    $c = $c.Insert($idx, $block)
    Set-Content -Path $f -Value $c -Encoding ASCII
    Write-Output 'CORREGIDO'
}

net stop wazuhsvc 2>$null
net start wazuhsvc
Write-Output 'SERVICIO_ARRANCADO'
