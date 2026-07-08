#Requires -RunAsAdministrator
# ============================================================================
#  Setup-VulnLab.ps1  -  Lab AD vulnerable "ANTI.LOCAL"  (v2)
#  Idempotente. Correr en el DC. Red host-only / aislada. Snapshot despues.
#  Siembra vulnerabilidades AD independientes en UN solo Domain Controller.
#  ADCS (ESC1 + Shadow Credentials) es un modulo aparte: Setup-VulnLab-ADCS.ps1
# ============================================================================
$ErrorActionPreference = 'SilentlyContinue'
Import-Module ActiveDirectory

Set-Service Netlogon -StartupType Automatic
Start-Service Netlogon

# --- Endurecimiento invertido: bajar defensas para que el lab sea explotable ---
Set-MpPreference -DisableRealtimeMonitoring $true -DisableIOAVProtection $true
New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name DisableAntiSpyware -Value 1 -PropertyType DWord -Force | Out-Null
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 0
Enable-PSRemoting -Force
Set-Service RemoteRegistry -StartupType Automatic
Start-Service RemoteRegistry

$dom = Get-ADDomain
$dns = $dom.DNSRoot
$dn  = $dom.DistinguishedName
$nb  = $dom.NetBIOSName
$hostname = $env:COMPUTERNAME

# vuln: sin lockout, pw corta, sin complejidad, sin expiracion -> spraying viable
Set-ADDefaultDomainPasswordPolicy -Identity $dns -LockoutThreshold 0 -MinPasswordLength 7 -ComplexityEnabled $false -MaxPasswordAge '0.00:00:00'

function Ensure-User($sam, $pw, $name) {
    $sec = ConvertTo-SecureString $pw -AsPlainText -Force
    if (Get-ADUser -Filter "SamAccountName -eq '$sam'") {
        Set-ADAccountPassword -Identity $sam -Reset -NewPassword $sec
        Enable-ADAccount -Identity $sam
    } else {
        New-ADUser -Name $name -SamAccountName $sam -UserPrincipalName "$sam@$dns" -AccountPassword $sec -Enabled $true -PasswordNeverExpires $true
    }
}

# ---------------------------------------------------------------------------
#  Usuarios sembrados
# ---------------------------------------------------------------------------
Ensure-User 'j.smith'    'promise1'    'John Smith'
Ensure-User 'svc_sql'    'monsoon'     'SQL Service'
Ensure-User 'a.turner'   'prison'      'Alice Turner'
Ensure-User 'svc_web'    'portugal1'   'Web Service'
Ensure-User 'bkp_local'  'poodie'      'Backup Local'
Ensure-User 'h.potter'   'november27'  'Harry Potter'
Ensure-User 'r.weasley'  'november27'  'Ron Weasley'
Ensure-User 'svc_backup' 'mouse123'    'Backup Service'

# --- Mod 3: AS-REP roasting (sin preauth) ---
Set-ADAccountControl -Identity 'j.smith' -DoesNotRequirePreAuth $true

# --- Mod 6: Kerberoasting + es Domain Admin ---
Set-ADUser -Identity 'svc_sql' -ServicePrincipalNames @{Replace = "MSSQLSvc/$hostname.$dns:1433" }
Add-ADGroupMember -Identity "$($dom.DomainSID.Value)-512" -Members 'svc_sql'

# --- Mod 4: fuga de pw en atributo description ---
Set-ADUser -Identity 'a.turner' -Description 'Cuenta temporal migracion - pw: prison (rotar despues del corte)'

# --- Mod 11: delegacion NO restringida ---
Set-ADAccountControl -Identity 'svc_web' -TrustedForDelegation $true

# --- Mod 8: Backup Operators ---
Add-ADGroupMember -Identity 'S-1-5-32-551' -Members 'bkp_local'

# --- Mod 9: ACL GenericAll  j.smith -> a.turner ---
$aturnerDN = (Get-ADUser 'a.turner').DistinguishedName
& dsacls $aturnerDN /G "${nb}\j.smith:GA" | Out-Null

# --- Mod 10: DCSync  (a.turner con derechos de replicacion) ---
& dsacls $dn /G "${nb}\a.turner:CA;Replicating Directory Changes" | Out-Null
& dsacls $dn /G "${nb}\a.turner:CA;Replicating Directory Changes All" | Out-Null

# --- Mod 2: enumeracion anonima por LDAP (dSHeuristics + ACL anon) ---
$dsService = "CN=Directory Service,CN=Windows NT,CN=Services," + (Get-ADRootDSE).configurationNamingContext
Set-ADObject -Identity $dsService -Replace @{dSHeuristics = '0000002' }
$anon = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-7').Translate([System.Security.Principal.NTAccount]).Value
& dsacls $dn /I:T /G "${anon}:GR" | Out-Null

# --- Mod 7: GPP cpassword en SYSVOL (MS14-025) ---
$gppDir = "C:\Windows\SYSVOL\sysvol\$dns\Policies\{AAAAAAAA-1111-2222-3333-444444444444}\Machine\Preferences\Groups"
New-Item -Path $gppDir -ItemType Directory -Force | Out-Null
@'
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator (built-in)" image="2" changed="2023-01-01 00:00:00" uid="{EF57DA28-5F69-4530-A59E-AAB58578219D}"><Properties action="U" newName="" fullName="" description="" cpassword="RX33H9QQRiRROhueVlC9+w==" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="Administrator (built-in)"/></User></Groups>
'@ | Set-Content -Path "$gppDir\Groups.xml" -Encoding UTF8

# ===========================================================================
#  NUEVOS MODULOS (v2)
# ===========================================================================

# --- Mod 13: cuenta de equipo Pre-Windows 2000  (pw = nombre en minusculas) ---
$pre2kName = 'WS01PRE2K'
$pre2kSam  = "$pre2kName`$"
$pre2kSec  = ConvertTo-SecureString ($pre2kName.ToLower()) -AsPlainText -Force   # 'ws01pre2k'
if (Get-ADComputer -Filter "SamAccountName -eq '$pre2kSam'") {
    Set-ADAccountPassword -Identity $pre2kSam -Reset -NewPassword $pre2kSec
    Enable-ADAccount -Identity $pre2kSam
} else {
    New-ADComputer -Name $pre2kName -SamAccountName $pre2kSam -AccountPassword $pre2kSec -Enabled $true -PasswordNeverExpires $true
}

# --- Mod 14: delegacion RESTRINGIDA (KCD) con transicion de protocolo ---
#   svc_backup puede delegar a CIFS del DC + tiene TrustedToAuthForDelegation
#   -> S4U2self/S4U2proxy para suplantar a un DA contra CIFS/LDAP del DC.
Set-ADUser -Identity 'svc_backup' -ServicePrincipalNames @{Replace = "BACKUP/$hostname.$dns" }
Set-ADUser -Identity 'svc_backup' -Replace @{'msDS-AllowedToDelegateTo' = @("CIFS/$hostname.$dns", "CIFS/$hostname") }
Set-ADAccountControl -Identity 'svc_backup' -TrustedToAuthForDelegation $true

# --- Mod 15: RBCD sobre el DC  (h.potter puede escribir el atributo RBCD) ---
#   MachineAccountQuota=10 (default) -> h.potter crea un equipo, lo pone en el
#   RBCD del DC y hace S4U -> DA. dsacls concede WP sobre el atributo.
$dcDN = (Get-ADComputer -Identity $hostname).DistinguishedName
& dsacls $dcDN /G "${nb}\h.potter:WP;msDS-AllowedToActOnBehalfOfOtherIdentity" | Out-Null

# --- Mod 16: abuso de GPO  (r.weasley tiene derechos de edicion sobre una GPO) ---
#   La GPO 'Lab-Deploy' esta enlazada a la OU Domain Controllers -> aplica al DC.
#   Editarla (immediate scheduled task) = ejecucion como SYSTEM en el DC.
Import-Module GroupPolicy -ErrorAction SilentlyContinue
$gpo = Get-GPO -Name 'Lab-Deploy' -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name 'Lab-Deploy' }
New-GPLink -Guid $gpo.Id -Target "OU=Domain Controllers,$dn" -LinkEnabled Yes -ErrorAction SilentlyContinue | Out-Null
Set-GPPermission -Guid $gpo.Id -TargetName 'r.weasley' -TargetType User -PermissionLevel GpoEditDeleteModifySecurity -ErrorAction SilentlyContinue | Out-Null

# ===========================================================================
#  FLAG final gateada por Domain Admin  (Mod 12: prueba de dominancia)
#  Solo legible con SYSTEM / Domain Admins. Verificable con sha256.
# ===========================================================================
$lootDir  = 'C:\Loot'
$flagFile = "$lootDir\flag_domain_admin.txt"
New-Item -Path $lootDir -ItemType Directory -Force | Out-Null
Set-Content -Path $flagFile -Value 'ANTI{d0m4in_4dmin_ach1eved_ANTI_LOCAL}' -Encoding ASCII
# ACL: solo SYSTEM + Domain Admins pueden leer
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
# SIDs (agnosticos al idioma del SO): SYSTEM, BUILTIN\Administrators, <dominio>\Domain Admins
$sids = @('S-1-5-18', 'S-1-5-32-544', "$($dom.DomainSID.Value)-512")
foreach ($s in $sids) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier $s
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl -Path $lootDir -AclObject $acl

Write-Host "`n[LAB READY] ANTI.LOCAL v2 cargado." -ForegroundColor Green
Write-Host "  Modulos base 1-12 + nuevos 13-16 (Pre2k / KCD / RBCD / GPO)." -ForegroundColor Green
Write-Host "  MachineAccountQuota=10 y Timeroasting son inherentes al DC (ver guia)." -ForegroundColor DarkGray
Write-Host "  ADCS ESC1 + Shadow Creds: correr Setup-VulnLab-ADCS.ps1 (opcional)." -ForegroundColor DarkGray
Write-Host "[!] Snapshot AHORA. Solo red host-only / aislada." -ForegroundColor Yellow
