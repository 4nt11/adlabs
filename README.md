# Lab AD — `ANTI.LOCAL`

Un laboratorio de **Active Directory deliberadamente vulnerable** montado sobre un
único Domain Controller. Es un **CTF know-nothing**: no hay guía, ni pistas, ni lista
de vulnerabilidades. Solo el objetivo y tú.

**Objetivo:** el DC `ANTI.LOCAL` en `192.168.1.100` (red host-only / aislada).
Múltiples caminos independientes llegan a Domain Admin. Encuéntralos.

> Todo lo que necesitas es reconocimiento, un diccionario y paciencia. El resto
> lo descubres tú.

## Formato de las flags

- **Flag final** — un token con el formato `ANTI{...}`. Vive en el DC y solo se puede
  leer con privilegios de Domain Admin. Consíguela y ganaste.
- **Flags intermedias** — secretos que vas recuperando por el camino (credenciales,
  material que se filtra o se rompe). No tienen formato `ANTI{...}`: son el propio
  secreto en claro.

No hay auto-verificación ni lista de comprobación: la **única** forma de confirmar una
flag es **presentársela al instructor**. Cuando creas tener una, anótala y muéstrala.

---

> ⚠️ Solo para uso educativo en un entorno aislado que controles. No apuntes estas
> técnicas a sistemas que no sean tu propio laboratorio.
