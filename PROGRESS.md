# PROGRESS.md — Estado de SecureID Core

**Última actualización:** 2026-11-16 · **Sesión:** 2 (hardening de seguridad)

## Resumen
| Fase | Peso | Estado |
|---|---|---|
| 1 · Modelado de amenazas y política | 20 % | **Completa** (actualizada con el hardening: STRIDE S-08/S-09, R-04/R-05, I-07/I-08, D-06, E-09/E-10) |
| 2 · Implementación AuthN/AuthZ | 40 % | **Implementada, endurecida y verificada en un despliegue Docker real** (con sustitutos locales de las imágenes públicas) |
| 3 · Auditoría cruzada | 25 % | Metodología y plantillas listas (ahora sobre HTTPS); ejecución depende del equipo emparejado |
| 4 · Remediación y defensa | 15 % | Flujo de remediación listo; guion de demo ampliado (D13 truncado detectado, D14 fail-closed) |

## Checklist de requisitos
Detalle: `docs/requirements/traceability.md`.

- [x] F1-01…F1-06 Arquitectura, matriz 4 roles (72 celdas testeadas), RBAC + ABAC-01/02 + MFA-01, política, STRIDE
- [x] F2-03 Argon2id · [x] F2-04 TOTP cifrado · [x] F2-05 RS256 15 m / 7 d · [x] F2-05b TLS + cookie `Secure`
- [x] F2-06/09 Secretos solo por entorno · [x] F2-07 Lockout · [x] F2-08 Rate limit 5/min (normalizado, atómico)
- [x] F2-10/12 PEP middleware + PDP · [x] F2-11 Predicados SQL (sin canal lateral) · [x] F2-13 Endpoints documentados
- [x] F2-14/15/16 Audit INSERT-only + fail-closed + checkpoints firmados + endpoint solo auditor
- [~] F2-02 Compose de un comando — **verificado desde cero con `compose.yaml` y `Dockerfile` reales** (39/39), pero con imágenes base sustituidas; falta repetir con las oficiales en la VM
- [x] F3-01/02 Metodología + plantillas Burp · [ ] F3-03 Informe con hallazgos del equipo auditor
- [ ] F4-01 Fixes de hallazgos externos · [~] F4-02 Presentación (guion listo; faltan hallazgos externos)

## Hitos de la sesión 2 (hardening)
1. **Línea base:** 256 passed; 7 PoCs reproducidos; `pip-audit` sin advisories (`docs/security-hardening/evidence/`).
2. **SEC-02:** audit fail-closed con política documentada; sink secundario CRITICAL; readiness.
3. **SEC-03:** checkpoints Ed25519 + ancla externa; migración `0002` (no destructiva).
4. **SEC-04/06/07:** IDOR sin oráculo de coste; verificación de Origin; registro uniforme; normalización en el limitador.
5. **SEC-01/05/08:** nginx TLS, PKI de laboratorio, redes `frontend`/`edge`/`backend`, allowlist estricta, perfil `hardened`, override HTTP aislado.
6. **Verificación real:** despliegue limpio + `scripts/verify_deployment.py` 39/39; suite dentro del contenedor 314 passed.
7. **Hallazgo durante el ensayo de la demo:** BD caída ⇒ 500 genérico → corregido a 503 (`test_database_outage_is_503_not_500`).

## Hitos de la sesión 3 (remediación final del ancla, 24 nov. 2026) — `05-anchor-recovery.md`
1. **Línea base `b464c28` reproducida:** ENOSPC a mitad de escritura y crashes reales dejaban el audit bloqueado sin vía
   de recuperación; `/audit/verify` bloqueaba escritores 15,5 s con 100k eventos; escritura O(n) (35 ms con 100k).
2. **P1:** intent atómico + truncado al offset base + reparación automática solo de fragmentos (evidencia en
   `quarantine/` + evento en la cadena); salud basada en estado compartido; lock de sesión del escritor.
3. **P2:** snapshot REPEATABLE READ fijado tras un lock de sesión breve; liberación garantizada; `lock_timeout`;
   `/audit/verify` con límite por sujeto + single-flight tras el PEP.
4. **P3:** `scripts/audit_reconcile.py` (status / quarantine-orphan, dry-run por defecto, evidencia, idempotente ante crash).
5. **P4:** guardia de escritura O(1) (cola acotada + firma); conteo de líneas en C solo antes de cada append.
6. **Fase adversarial:** 12/12 mutaciones detectadas; 3 hallazgos nuevos corregidos (readiness como vector de DoS,
   symlinks en el volumen del ancla, memoria no acotada).

## Hitos de la sesión 4 (integración Docker, 24 nov. 2026)
1. `audit_reconcile.py` incluido en la imagen de runtime (faltaba en el `Dockerfile`).
2. Servicio `maintenance` (perfil propio): recuperación con la API detenida o en bucle de reinicio.
3. `_locked_connection`: 2 defectos reproducidos y corregidos (conexión filtrada si vence el lock; lock de sesión
   retenido si falla el COMMIT); 6 tests de regresión.
4. Regresión propia corregida: el primer checkpoint fallaba si el directorio del ancla no existía (entornos nuevos).
5. `.env.example` incluido solo en la etapa `test` (un test de `b464c28` fallaba dentro del contenedor).

## Resultados de pruebas (ejecutadas de verdad)
| Prueba | Resultado |
|---|---|
| `./scripts/dev_stack.sh test` (nativo, BD aislada `secureid_test`) | **314 passed**, 0 failed, 0 skipped |
| `docker compose --profile test run --rm tests test` (dentro del despliegue) | **314 passed** |
| `scripts/verify_deployment.py --privileged-checks` en despliegue limpio (`secureid-verify3`) | **39/39** (incl. smoke E2E HTTPS 26/26, sonda LAN netns, aislamiento L4, CapEff=0) |
| nginx TLS nativo | TLS 1.0/1.1 rechazados; 1.2/1.3 OK; HSTS; 301; 6 cabeceras de IP falsificadas → 403 |
| PoCs de la línea base tras corregir | 6/7 ya no se reproducen; el 7.º = ventana residual documentada (RR-05) |
| Transición lab → hardened sobre volúmenes existentes | 10 cuentas demo desactivadas, `/docs` 404, sin pérdida de datos |
| `pip-audit -r requirements.txt` | Sin vulnerabilidades conocidas (2026-11-16) |
| **24 nov.** `./scripts/dev_stack.sh test` (nativo) sobre la remediación del ancla | **368 passed**, 0 failed (`evidence/2026-11-24/tests-native.txt`) |
| **24 nov.** crashes reales (`os._exit`) y 3 procesos concurrentes | recuperación automática o rechazo seguro en todos los puntos; ver `05-anchor-recovery.md` §1–§4 |
| **24 nov.** benchmarks antes/después | `evidence/2026-11-24/bench.md` |
| **24 nov. (s4)** suite nativa | **374 passed** |
| **24 nov. (s4)** suite dentro del contenedor (`--profile test run --rm tests`) | **374 passed** |
| **24 nov. (s4)** `verify_deployment.py --privileged-checks`, despliegue nuevo `secureid-verify4` | **39/39** (antes y después de las recuperaciones) |
| **24 nov. (s4)** recuperación en Docker con la API detenida | huérfano reconciliado vía `maintenance`; fragmento reparado al arrancar |
| **24 nov. (s4)** actualización en sitio de `secureid-verify3` (volúmenes de la sesión 2) | datos idénticos (8 usuarios, 50 eventos, 5 checkpoints, SHA-256 del ancla igual); 37/37 + 2 SKIP (MFA sin secretos) |

**No verificado aquí:** imágenes oficiales de Docker Hub (bloqueado), capacidades del nginx oficial, entrega real de
correo en Mailpit, medición estadística de tiempos en login/reset. De la sesión 3: no se ejecutó dentro de Docker
(sin Docker en el entorno), ni con ENOSPC de un volumen realmente lleno, ni ante corte de energía real.

## Trabajo pendiente
1. **En la VM** (con Docker Hub): fijar `TLS_SANS` y `PUBLIC_BASE_URL` con la IP de la VM en `.env` → `docker compose up -d --build`
   → `sudo python3 scripts/verify_deployment.py --privileged-checks` (guardar la salida como evidencia) →
   `docker compose --profile test run --rm tests`. Si pasa, marcar F2-02 `[x]`.
2. Confirmar que existen las etiquetas `axllent/mailpit:v1.21` y `nginx:1.27-alpine` en el `pull`.
3. Decidir la red de gestión: añadir la IP `/32` de la laptop del equipo a `ADMIN_ALLOWED_NETWORKS` (y valorar quitar el gateway, RR-07).
4. Fase 3: auditoría contra el equipo emparejado. Entregarle la URL https, una credencial estándar y `ca.crt`.
5. Fase 4: aplicar fixes con `remediation-workflow.md`; asignar responsables en la agenda de la presentación.
6. En la VM (imágenes oficiales): `docker compose --profile maintenance run --rm maintenance status` y repetir `verify_deployment.py`.

## Problemas conocidos / riesgos residuales
Lista completa y razonada en `docs/security-hardening/README.md` §6 (RR-01…RR-11). Los más relevantes:
- RR-05: ventana residual del audit (< 10 eventos sin anclar, informada como `unanchored_tail`).
- RR-12: un huérfano (commit fallido tras `fsync`) deja el audit en 503 hasta que el operador ejecute `audit_reconcile.py` (decisión deliberada; §7 de `05-anchor-recovery.md`).
- RR-06: root del host puede reescribir el ancla (solución real: replicarla fuera de la VM).
- RR-07: contenedores del mismo host llegan como el gateway (necesitan igualmente token + MFA).
- RR-08: refresh concurrente revoca la familia (detección estricta deliberada).
- K-04: FastAPI fijado en 0.136.3 (la 0.137+ cambia el registro de rutas; el arranque falla de forma segura).

## Siguiente paso accionable
En la VM: `docker compose up -d --build && sudo python3 scripts/verify_deployment.py --privileged-checks`.

## 2026-11-25 — Release 1.2.0 (remediación de la auditoría final en VM)
Correcciones F-01…F-15 (ver `RELEASE-NOTES-1.2.0.md`), bootstrap de admin, backup/restore del ancla, readiness
compartida, Swagger local. Validado en VM QEMU: suite 429 passed / 1 skipped (que pasa aparte con SYS_ADMIN), E2E F01–F18
21/21 en una ejecución, verify_deployment lab 43/43 y hardened 39/39. Pendiente: imágenes oficiales
(`scripts/official-images-check.*`), F-09, F-07 parcial y replicación remota del ancla.
Tras empaquetar, una nueva autoprueba en la VM sacó a la luz **R-04** (el script re-etiquetaba `secureid-core:1.2.0` del
laboratorio) y **R-05** (verify_deployment medía HTTP en `:80` fijo). Ambos están corregidos y la autoprueba final
da PASS=10 FAIL=0 SKIP=6, con la imagen, los volúmenes y el señuelo intactos.

