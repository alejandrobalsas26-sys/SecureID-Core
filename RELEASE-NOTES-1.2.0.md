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
| R-02 | — | *Nuevo en la validación*: con `cap_drop: [ALL]`, el healthcheck de redis (root) no podía leer `redis_password` y el contenedor quedaba unhealthy | Corregido antes de la entrega (`DAC_READ_SEARCH`) · Verificado en despliegue |
| R-03 | — | *Nuevo en la validación*: el primer borrador de `official_images_check.py` renderizaba con el nombre de proyecto por defecto y habría reutilizado (y borrado con `down -v`) volúmenes `secureid-core_*` | Corregido antes de la entrega, con una red de seguridad que aborta si algún recurso no lleva el prefijo aislado · Autoprueba con volumen señuelo intacto |
| R-01 | — | *Nuevo en la validación*: la evidencia puesta en cuarentena por un worker solo la registraba ese worker. Ahora cualquier worker la detecta (mtime del directorio compartido) | Implementado · Probado · Verificado en despliegue |
| R-04 | — | *Nuevo en la validación*: el script de imágenes oficiales construía la app como `secureid-core:1.2.0` y así **re-etiquetaba la imagen del laboratorio** (mismo contenido, otra configuración). Ahora construye `secureid-offval-<ts>/secureid-core:1.2.0`, la red de seguridad rechaza cualquier `secureid-core:*` sin prefijo y la limpieza borra solo esas etiquetas | Corregido · Autoprueba en la VM: imagen del laboratorio con el mismo ID antes y después |
| R-05 | — | *Nuevo en la validación*: `verify_deployment.py` comprobaba la redirección HTTP→HTTPS en `localhost:80` fijo. En una verificación aislada (puertos libres) sondeaba **el proxy de otro despliegue**, y «proxy publica 443 y 80» se daba por buena con puertos no estándar. Nuevo `--http-port` | Corregido · Autoprueba en la VM con el 80 libre: `proxy publica 18443 y 18444` y `HTTP → 301` contra el despliegue aislado |

## Validación (resumen; detalle y evidencias en el paquete B)

| Prueba | Resultado | Entorno |
|---|---|---|
| Suite completa (contenedor `tests`) | **430 tests · 429 passed · 0 failed · 0 errors · 1 skipped**. El omitido necesita montar tmpfs y se ejecutó aparte en la VM con `--cap-add SYS_ADMIN`: **1 passed** | VM QEMU, imagen final |
| Suite completa en el host | **430/430 passed** | Host del sandbox (PostgreSQL + Redis nativos) |
| E2E F01–F18 en **una** ejecución continua | **21/21 comprobaciones PASS (18 casos)** | VM, HTTPS real, imagen final |
| `verify_deployment.py` en lab (root + comprobaciones privilegiadas) | 43/43 | VM, build 1 |
| `verify_deployment.py` en hardened migrado / hardened limpio | 39/39 · 39/39 (ABAC-02 desde la LAN = **SKIP** explícito, F-08) | VM, imagen final |
| Pentest acotado (regresión) | 23 DEFENDED + 2 INFO de 25. PT-A09 dio VULN por precondición (cuenta bloqueada por PT-A08) y en el re-test quedó DEFENDED | VM, build 1, lab |
| ENOSPC real (tmpfs de 8 KiB) | 16/16 readiness 503 durante el fallo; 16/16 en 200 tras ampliar el volumen; con la sonda activa sigue en 503 mientras el volumen está lleno, también tras 45 s sin tráfico | VM, imagen final |
| Backup → pérdida del volumen → restauración | Obsoleto y alterado rechazados (exit 2); válido aplicado; API sana; VALID | VM, imagen final |
| Bootstrap de admin (hardened limpio y lab→hardened) | 403 hasta MFA + cambio de contraseña; después 200; duplicado rechazado; VALID | VM, imagen final |
| Autoprueba de `official-images-check` (`--skip-pull --skip-suite`) | PASS=10 FAIL=0 SKIP=6 (origen y suite omitidos por diseño de la autoprueba). Imagen del laboratorio, volúmenes y señuelo intactos; 0 restos | VM, imágenes **sustitutas**, commit `b6f9843` |

Builds en la VM:
- Build 1: base 1.2.0.
- Build 2: + R-01.
- **Build 3 (final)**: + timeout de healthcheck de workers.

Los commits posteriores al build 3 solo cambian
`scripts/official_images_check.py`, `scripts/verify_deployment.py` y documentación. Ninguno entra en la imagen
(el `Dockerfile` copia una lista explícita de scripts).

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
