#Requires -RunAsAdministrator
# ============================================================================
#  Install-Lab-DC.ps1  -  Bootstrap de un Domain Controller desde cero
#  Promueve un Windows Server limpio a DC de un bosque nuevo.
#  Paso 1 (una vez). REINICIA la VM al terminar. Luego corre Setup-VulnLab.ps1.
#
#  Agnostico: parametros con defaults del lab, pero cambia lo que quieras.
#  Ej. bosque propio:
#     .\Install-Lab-DC.ps1 -DomainName LAB.LOCAL -NetbiosName LAB -IPAddress 10.0.0.10 -Gateway 10.0.0.1
# ============================================================================
param(
    [string]$DomainName       = 'ANTI.LOCAL',
    [string]$NetbiosName      = 'ANTI',
    [string]$IPAddress        = '192.168.1.100',
    [int]   $PrefixLength     = 24,
    [string]$Gateway          = '192.168.1.1',
    [string]$SafeModePassword = 'DSRM_P@ssw0rd!2024',   # password de Directory Services Restore Mode
    [switch]$SkipStaticIP                                 # -SkipStaticIP si tu red ya te da IP fija
)

# --- Pre-vuelo ---
if ((Get-WmiObject Win32_OperatingSystem).ProductType -eq 1) {
    throw "Esto es Windows cliente, no Server. Install-ADDSForest necesita Windows Server."
}
if ((Get-WmiObject Win32_ComputerSystem).DomainRole -ge 4) {
    Write-Host "[i] Esta maquina YA es un Domain Controller. Nada que hacer aqui -> corre Setup-VulnLab.ps1." -ForegroundColor Yellow
    return
}

# --- IP estatica (un DC no debe usar DHCP). El propio DC sera su DNS. ---
if (-not $SkipStaticIP) {
    $if = (Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1)
    if (-not $if) { throw "No encontre un adaptador de red activo." }
    Write-Host "[*] IP estatica $IPAddress/$PrefixLength en '$($if.Name)' (DNS = si mismo)..." -ForegroundColor Cyan
    Remove-NetIPAddress -InterfaceIndex $if.ifIndex -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetRoute -InterfaceIndex $if.ifIndex -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress $IPAddress -PrefixLength $PrefixLength -DefaultGateway $Gateway -ErrorAction SilentlyContinue | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses '127.0.0.1'
}

# --- Instalar rol AD DS + promover a bosque nuevo ---
Write-Host "[*] Instalando rol AD DS..." -ForegroundColor Cyan
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null

Import-Module ADDSDeployment
$dsrm = ConvertTo-SecureString $SafeModePassword -AsPlainText -Force

Write-Host "[*] Promoviendo a DC del bosque '$DomainName' (NetBIOS $NetbiosName). LA VM SE REINICIARA." -ForegroundColor Yellow
Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetbiosName `
    -SafeModeAdministratorPassword $dsrm `
    -InstallDns `
    -DomainMode WinThreshold `
    -ForestMode WinThreshold `
    -Force

# Install-ADDSForest reinicia solo. Al volver: correr Setup-VulnLab.ps1 como admin.
