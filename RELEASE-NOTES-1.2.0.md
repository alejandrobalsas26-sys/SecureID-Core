# SecureID Core 1.2.0 — notas de la versión (remediación de la auditoría final en VM)

Base: 1.1.0 (`secureid-core-docker-final-2026-11-24.zip`, commit `58c4dce`). Rama `release/final`.
La evidencia completa está en el paquete aparte `SecureID-Final-Validation-Evidence.zip`.

## Estado de los hallazgos

Leyenda:
- **Implementado**: el código o la configuración están cambiados.
- **Probado**: hay tests automáticos que fallan sin la corrección.
- **Verificado en despliegue**: ejecutado contra la imagen final en la VM QEMU.
- **Parcial**: solo una parte está resuelta.
- **Abierto**: sin corregir.

| ID | Sev. | Corrección | Estado |
|---|---|---|---|
| F-01 | Media | El registro rechaza en silencio el dominio reservado `@secureid.lab` (respuesta uniforme 202). Usa el mismo predicado que el guard SEC-08, aplicado a la forma normalizada que se almacena (variantes Unicode, mayúsculas y espacios). El smoke test usa su propio dominio | Implementado · Probado · **Verificado en despliegue** |
| F-02 | Media | `maintenance bootstrap-admin`: operador y ticket obligatorios, credencial temporal en un archivo 0600 en el volumen `bootstrap`, nunca en logs, con caducidad. La regla PDP `BOOTSTRAP` deniega lo privilegiado hasta tener MFA y haber cambiado la contraseña. El cambio de contraseña exige MFA. Hardened exige `REQUIRE_MFA_FOR_PRIVILEGED=true`. Migración `0003` | Implementado · Probado · **Verificado en despliegue** (instalación hardened limpia y lab→hardened) |
| F-03 | Media | `backup-anchor`, `list-backups` y `restore-anchor`: manifiesto firmado Ed25519, verificación de firmas, cadena y coherencia con PostgreSQL; rechazo de backups no auténticos, corruptos, incompletos, incompatibles u obsoletos; `--accept-db-tail` explícito y registrado; aplicación atómica reanudable; evento `audit.anchor_restored` | Implementado · Probado · **Verificado en despliegue** · *Pendiente*: replicación remota append-only |
| F-04 | Baja | Se reenvían a los contenedores los tunables `AUDIT_*` documentados (y los nuevos) | Implementado · **Verificado en despliegue** |
| F-05 | Media | Readiness con flag compartido en Redis (cualquier worker, TTL, lo limpia un checkpoint durable) más sondas de espacio y escritura del volumen del ancla. Devuelve `audit_reason` | Implementado · Probado (2 workers uvicorn reales y ENOSPC real en tmpfs) · **Verificado en despliegue** |
| F-06 | Baja | Una escritura que no converge deja una línea CRITICAL saneada | Implementado · Probado |
| F-07 | Baja | Sumidero secundario sin emails en claro y con límite de N líneas por minuto (el resto, resumido) | **Parcial**: los archivos de evidencia por intento fallido siguen escribiéndose en el volumen del ancla |
| F-08 | Baja | `verify_deployment`: ABAC-02 sin token de admin → SKIP explícito, nunca PASS con un 401 | Implementado · **Verificado en despliegue** (hardened) |
| F-09 | Baja | — (la desactivación masiva de cuentas demo sigue sin evento en la cadena) | **Abierto** |
| F-10 | Baja | db y redis con `cap_drop: [ALL]` y `cap_add` mínimo. Redis necesita `DAC_READ_SEARCH` para su healthcheck (hallado en la VM) | Implementado · Verificado en despliegue **con imágenes sustitutas** · *Pendiente de validar con las imágenes oficiales* (`scripts/official-images-check.*`) |
| F-11 | Baja | Swagger UI servido desde la imagen (swagger-ui-dist 5.36.0 verificado contra la integridad npm), sin script inline, CSP `script-src 'self'`, lista blanca de assets. Desactivado en hardened | Implementado · Probado · **Verificado en despliegue** (navegador real con todo tráfico externo bloqueado) |
| F-12 | Info | `init: true` en la app (tini recoge los huérfanos) | Implementado · Evaluado en la VM (sin init: 1 zombi; con init: 0) · El churn de workers en hardware real sigue sin verificar |
| F-13 | Info | RR-05 (cola sin anclar) | Riesgo residual por diseño, documentado |
| F-14 | Info | Bloqueo por TOTP erróneo | Por diseño |
| F-15 | Info | La suite en contenedor ya no hereda `ABAC_*` del `.env`. El test de concurrencia tolera CPU lenta y muestra los errores de los hilos | Implementado · **VM: 0 fallos** |
| R-01 | — | *Nuevo en la validación*: la evidencia puesta en cuarentena por un worker solo la registraba ese worker. Ahora cualquier worker la detecta (mtime del directorio compartido) | Implementado · Probado · Verificado en despliegue |

## Cambios operativos
- Imagen `secureid-core:1.2.0`, API 1.2.0, migración `0003_admin_bootstrap` (no destructiva).
- Volúmenes nuevos que solo monta `maintenance`: `anchor-backups` y `bootstrap`. `maintenance` depende ahora de
  `init`, `db` y `redis`.
- Nuevos ajustes: `AUDIT_FAILURE_WINDOW_SECONDS` (30), `AUDIT_ANCHOR_MIN_FREE_BYTES` (64 KiB), `AUDIT_FAILURE_LOG_BURST` (20) y
  `BOOTSTRAP_TTL_HOURS` (24).
- Documentación: `docs/security-hardening/06-08`, `docs/WINDOWS-OFFICIAL-IMAGES.md`.

## Antes de producción (fuera del alcance de esta versión)
Replicación remota del ancla, auditoría de la desactivación masiva (F-09), evidencia acotada en el volumen del
ancla (F-07), validación con las imágenes oficiales, rendimiento en hardware real, KMS/HSM para las claves y un
pentest externo independiente.
