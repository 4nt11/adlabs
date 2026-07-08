# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Qué es esto

Laboratorio de hacking de **Active Directory** para docencia. NO es una app: el "producto"
es un Domain Controller Windows deliberadamente vulnerable (`ANTI.LOCAL`, `192.168.1.100`),
sembrado por scripts de PowerShell. No hay build/test/lint — el artefacto es el DC. La
"ejecución" es correr los scripts en el DC y atacarlo desde Kali.

## Estructura

- `Lab/Install-Lab-DC.ps1` — bootstrap opcional (paso 0). Promueve un Windows Server limpio a DC
  de un bosque nuevo (`Install-ADDSForest`) y fija IP estática. **Reinicia la VM.** Parametrizable
  (`-DomainName/-NetbiosName/-IPAddress/-Gateway`). NO instala AD DS el `Setup-VulnLab.ps1`.
- `Lab/Setup-VulnLab.ps1` — script principal. Se corre EN el DC como admin. Siembra los
  módulos 1-16 (usuarios, ACLs, SPNs, GPP, RBCD, KCD, GPO, Pre2k) y baja las defensas.
  **Idempotente**: resetea passwords y reaplica config sin duplicar.
- `Lab/Setup-VulnLab-ADCS.ps1` — módulo opt-in: instala Enterprise CA + plantilla ESC1 +
  shadow credentials (M17-M18). Marcado EXPERIMENTAL (clonado de plantilla vía ADSI sin
  validar en vivo; hay fallback GUI en la guía).
- `Lab/GUIA-INSTRUCTOR.md` — **clave de explotación. INTERNA, no distribuir a alumnos.**
  Comandos de ataque, credenciales sembradas, clave de flags, mapa de caminos a DA, reset.
- `Estudiante/` — material que SÍ reciben los alumnos: `README.md` (setup + reglas + scoring),
  `MODULOS.md` (18 módulos con objetivo/dificultad/pistas escalonadas), `flags.sha256`
  (auto-verificación de flags sin servidor).

## Invariantes al editar

- **Un solo host.** Todo módulo debe explotarse contra el único DC (red host-only aislada).
  No introducir workstations/member servers ni infra de despliegue: fue una decisión de diseño.
  Nuevos módulos deben caber en un DC (tweaks de atributos/ACL, o roles instalables como ADCS).
- **Idempotencia.** Cualquier cosa que agregues a `Setup-VulnLab.ps1` debe soportar
  re-ejecución (patrón `Ensure-*` / `if (Get-AD...) {reset} else {create}`).
- **Separación de audiencia.** Respuestas, cpasswords y la clave van SOLO en `Lab/GUIA-INSTRUCTOR.md`.
  `Estudiante/` no debe filtrar secretos en claro (las pistas escalonan; `flags.sha256` solo lleva hashes).
- **Modelo de flags.** Módulos de *credencial* → la flag es el secreto recuperado, verificable
  por `sha256` contra `Estudiante/flags.sha256`. Módulos de *acceso* → la prueba es leer la flag
  final `ANTI{...}` en `C:\Loot\flag_domain_admin.txt` (ACL solo Domain Admins/SYSTEM). Si cambias
  un secreto estático o la flag final, **recalcula su sha256** y actualiza `flags.sha256` + la
  tabla de la guía.

## Gotchas verificados (documentados en la guía)

- DC en **español**: el RID 500 es `Administrador`, no `Administrator`.
- `secretsdump.py ...@IP -just-dc` falla con `ERROR_DS_DRA_BAD_DN` apuntando por IP; usar
  `nxc smb <IP> ... --ntds` (resuelve el DN solo) o autenticar por FQDN/Kerberos.
- `reg.py backup -o` espera una ruta UNC **remota** (levantar `smbserver.py`), no local.
- Kerberos exige reloj sincronizado (<5 min de skew) — sincronizar Kali contra el DC.

## Al añadir un módulo nuevo

1. Sembrarlo en `Setup-VulnLab.ps1` (idempotente, comentado con `# --- Mod NN: ... ---`).
2. Documentar ataque + aprendizaje en `Lab/GUIA-INSTRUCTOR.md`.
3. Añadir entrada en `Estudiante/MODULOS.md` con dificultad, puntos y pistas escalonadas.
4. Si tiene flag estática: recalcular sha256 y añadirla a `Estudiante/flags.sha256`.
5. Actualizar la sección "Reset del lab" con lo que haya que limpiar.
