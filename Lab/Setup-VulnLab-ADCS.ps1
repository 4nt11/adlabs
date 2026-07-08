#Requires -RunAsAdministrator
# ============================================================================
#  Setup-VulnLab-ADCS.ps1  -  Modulo OPCIONAL: AD CS (ESC1) + Shadow Credentials
#  Instala una Enterprise Root CA en el DC y publica una plantilla vulnerable.
#
#  *** EXPERIMENTAL ***  El clonado de plantilla via ADSI NO fue validado en
#  vivo. Si Add-CATemplate falla o la plantilla no aparece, usar el fallback
#  por GUI (certtmpl.msc) documentado en GUIA-INSTRUCTOR.md, seccion ADCS.
#  Correr DESPUES de Setup-VulnLab.ps1. Snapshot antes por si acaso.
# ============================================================================
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$dom = Get-ADDomain
$dns = $dom.DNSRoot
$nb  = $dom.NetBIOSName

# --- 1. Instalar la CA empresarial (+ Web Enrollment para ESC8) ---
Install-WindowsFeature ADCS-Cert-Authority, ADCS-Web-Enrollment -IncludeManagementTools | Out-Null
try {
    Install-AdcsCertificationAuthority -CAType EnterpriseRootCa -CACommonName 'ANTI-LOCAL-CA' `
        -KeyLength 2048 -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 5 -Force | Out-Null
} catch { Write-Host "[i] CA ya instalada o requiere reinicio: $($_.Exception.Message)" -ForegroundColor DarkYellow }
try { Install-AdcsWebEnrollment -Force | Out-Null } catch {}

# --- 2. ESC1: clonar la plantilla 'User' y hacerla vulnerable ---
#   Vuln = ENROLLEE_SUPPLIES_SUBJECT + EKU Client Auth (heredada de User) +
#          sin aprobacion de manager + Domain Users puede enrolar.
$conf = (Get-ADRootDSE).configurationNamingContext
$tmplContainer = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$conf"
$tmplName = 'ESC1-Vuln'
$tmplDN   = "CN=$tmplName,$tmplContainer"

# Los 3 flags que convierten la plantilla en ESC1
$esc1 = @{
    'msPKI-Certificate-Name-Flag' = 1   # CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
    'msPKI-Enrollment-Flag'       = 0   # sin PEND_ALL_REQUESTS (aprobacion de manager)
    'msPKI-RA-Signature'          = 0   # sin firmas autorizadas
}

$existing = Get-ADObject -SearchBase $tmplContainer -Filter "cn -eq '$tmplName'" -ErrorAction SilentlyContinue
if ($existing) {
    # Idempotente: la plantilla ya existe -> solo reasegura los flags ESC1
    Set-ADObject -Identity $existing.DistinguishedName -Replace $esc1
} else {
    # Clonado ATOMICO de 'User' (trae los byte-arrays de periodos/EKU ya validos,
    # incluida la EKU Client Authentication). New-ADObject en UNA sola operacion.
    $src = Get-ADObject -SearchBase $tmplContainer -Filter "cn -eq 'User'" -Properties *
    # Atributos sinteticos/operacionales que NO son LDAP escribibles:
    $skip = @('cn','distinguishedName','name','objectGUID','objectCategory','objectClass',
              'instanceType','uSNCreated','uSNChanged','whenCreated','whenChanged',
              'dSCorePropagationData','showInAdvancedViewOnly','nTSecurityDescriptor',
              'CanonicalName','created','createTimeStamp','modified','modifyTimeStamp',
              'Deleted','sDRightsEffective','ProtectedFromAccidentalDeletion',
              # propiedades sinteticas de .NET que NO son atributos LDAP (rompen New-ADObject):
              'AddedProperties','RemovedProperties','ModifiedProperties','PropertyNames','PropertyCount')
    $other = @{}
    foreach ($p in $src.PSObject.Properties) {
        if ($skip -contains $p.Name -or $null -eq $p.Value) { continue }
        $other[$p.Name] = $p.Value
    }
    $other['displayName'] = $tmplName
    foreach ($k in $esc1.Keys) { $other[$k] = $esc1[$k] }
    # Si New-ADObject se queja de UN atributo concreto, agregalo a $skip y reintenta,
    # o usa el fallback GUI (certtmpl.msc) -> es 2 min y garantizado.
    New-ADObject -Name $tmplName -Type 'pKICertificateTemplate' -Path $tmplContainer -OtherAttributes $other
}

# Domain Users puede enrolar (extended right Certificate-Enrollment)
& dsacls $tmplDN /G "${nb}\Domain Users:CA;Enroll" | Out-Null

# Publicar la plantilla en la CA
try { Add-CATemplate -Name $tmplName -Force } catch {
    Write-Host "[!] Add-CATemplate fallo. Publicar a mano: certsrv.msc -> New -> Template to Issue -> $tmplName" -ForegroundColor Yellow
}

# --- 3. Shadow Credentials: h.potter escribe msDS-KeyCredentialLink de svc_sql (DA) ---
#   Requiere PKINIT -> por eso vive aqui (necesita la CA). h.potter -> pywhisker
#   sobre svc_sql -> PKINIT/UnPAC-the-hash -> credencial de un Domain Admin.
$svcSqlDN = (Get-ADUser 'svc_sql').DistinguishedName
& dsacls $svcSqlDN /G "${nb}\h.potter:WP;msDS-KeyCredentialLink" | Out-Null

Write-Host "`n[ADCS READY] Plantilla '$tmplName' (ESC1) + Shadow Credentials sembradas." -ForegroundColor Green
Write-Host "  Verificar: certutil -template | findstr ESC1-Vuln   /   certipy find -vulnerable" -ForegroundColor DarkGray
Write-Host "[!] Snapshot." -ForegroundColor Yellow
