# Intervención de hardening — Informe de hallazgos y remediación

> **Actualización posterior (24 nov. 2026):** este informe y sus cifras de 314 tests y 39/39 de despliegue son la evidencia **histórica** de la versión anterior. La ronda de correcciones al anclaje del log, `.env.example` y OpenAPI se documenta en [`04-final-review.md`](04-final-review.md), y la remediación final del ancla (recuperación ante ENOSPC y crashes, huérfanos, verificación sin bloqueo, coste por escritura) en [`05-anchor-recovery.md`](05-anchor-recovery.md): **368 passed** en ejecución nativa, con evidencia en `evidence/2026-11-24/`.

**Fecha:** 2026-11-16 · **Base:** commit `e62bbd6` · **Resultado:** commits `7e84671`, `11d4a5c` y siguientes
**Naturaleza:** autoevaluación Blue Team del equipo sobre su propio sistema. **No** es el informe de la auditoría
cruzada (Fase 3): ese lo produce el equipo contrario. Las severidades son estimaciones internas.

## 1. Línea base

| Elemento | Resultado | Evidencia |
|---|---|---|
| Suite existente | 256 passed | `evidence/baseline-tests.txt` |
| PoCs de debilidades sospechadas | 7 PoCs; 6 se reprodujeron siempre y el canal lateral de tiempo en 2 de 3 corridas | `evidence/baseline-poc.txt`, `evidence/baseline_pocs.py` |
| `pip-audit -r requirements.txt` | Sin vulnerabilidades conocidas | `evidence/baseline-pip-audit.txt` |

## 2. Clasificación

| ID | Tipo | Hallazgo | Severidad (interna) | Estado |
|---|---|---|---|---|
| HV-01 | **Vulnerabilidad confirmada** | Fallos de escritura del audit log se descartaban: acciones privilegiadas se aplicaban sin rastro (repudio) | Alta | Corregido |
| HV-02 | **Vulnerabilidad confirmada** | Borrado de la cola del audit log indetectable | Media | Corregido (ventana residual acotada) |
| HV-03 | **Vulnerabilidad confirmada** | Bypass del rate limit por identidad con variantes Unicode del dominio del email | Baja (el lockout seguía activo) | Corregido |
| HV-04 | **Vulnerabilidad confirmada** | Enumeración de cuentas en `/register` (409 vs 201) | Baja | Corregido |
| DW-01 | Debilidad de diseño | Oráculo de existencia por coste: ID ajeno existente hacía 2 consultas + 1 INSERT; inexistente, 1 consulta | Baja (UUIDv4) | Corregido |
| DW-02 | Debilidad de diseño | Endpoints autenticados por cookie sin verificación de origen (solo SameSite=Strict) | Baja | Corregido |
| DW-03 | Debilidad de diseño | Cuentas demo podían permanecer activas en un despliegue "endurecido" | Media | Corregido |
| CR-01 | Riesgo de configuración | Despliegue en HTTP plano; cookie sin `Secure`; tokens en claro en la LAN | Alta | Corregido |
| CR-02 | Riesgo de configuración | Allowlist ABAC-02 por defecto `172.16.0.0/12`: admitía cualquier contenedor o LAN 172.x | Media | Corregido |
| CR-03 | Riesgo de configuración | La app publicaba su puerto directamente (sin capa de borde) | Media | Corregido |
| DW-04 | Debilidad de diseño (hallada al ensayar la demo) | Con la BD caída el PEP respondía `500 Error interno` en vez de un 503 explícito (fail-closed correcto, pero opaco) | Baja | Corregido |
| CR-04 | Riesgo de configuración | `# syntax=docker/dockerfile:1` obligaba a descargar una imagen externa en cada build | Baja (supply chain/disponibilidad) | Corregido |
| HY-* | Hipótesis no confirmadas | Ver §5 | — | Sin acción |

## 3. Detalle por hallazgo

### HV-01 · Audit silencioso ante fallos (SEC-02)
- **Reproducción (línea base):** con la conexión del escritor de auditoría caída, `PATCH /admin/users/{id}` devolvía 200, el rol cambiaba y el log quedaba sin ningún evento (`test_poc_sec02_audit_failure_is_silent`).
- **Corrección:** `record()` lanza `AuditWriteError`. La política fail-closed está documentada en `02-audit-reliability.md`:
  - el PEP no ejecuta el endpoint si no puede registrar `authz.allowed` (503 + `Retry-After`);
  - los eventos de éxito se escriben **antes** del `commit` de negocio, así un fallo revierte la operación;
  - las denegaciones y revocaciones siguen funcionando (best-effort), porque negar o revocar ya es el resultado seguro. Su pérdida se emite como log `CRITICAL` con el evento saneado y degrada `/health/ready`;
  - `logout-all` y `revoke-sessions` nunca se bloquean.
- **Por qué funciona:** ninguna transición de estado relevante puede confirmarse sin su evento. El único desajuste posible es el inverso (evento escrito y `commit` de negocio fallido), que sobre-registra en lugar de ocultar.
- **Regresión:** `tests/security/test_audit_reliability.py` (10 tests: caída de BD, 503 ante BD caída, rollback de negocio, login fail-closed, denegación sigue en 403, readiness, revocación, recuperación, 80 escritores concurrentes, saneamiento).

### HV-02 · Truncado de cola del audit (SEC-03)
- **Reproducción:** borrar la última fila con privilegios de superusuario dejaba `verify` en `valid: true`.
- **Corrección:** cada `AUDIT_CHECKPOINT_EVERY` eventos (10 por defecto) se firma con **Ed25519** un checkpoint `{last_audit_id, last_row_hash, prev_checkpoint_hash}`. Se guarda en `audit_checkpoints` (solo INSERT, con trigger) y se añade a un **ancla externa** JSONL en un volumen que solo monta `app`. `verify_integrity` contrasta la cadena, los checkpoints y el ancla. Modelo de amenazas en `03-audit-checkpoints.md`.
- **Por qué funciona:** un atacante con privilegios de BD no tiene la clave de firma, que vive solo en el volumen `secrets` de la app. Tampoco puede tocar el ancla, que está en otro contenedor. Si borra filas, checkpoints o ambos, la verificación lo detecta.
- **Regresión:** `tests/security/test_audit_checkpoints.py` (12 tests: modificación, borrado intermedio, reordenamiento, truncado tras checkpoint, truncado + borrado de checkpoints, checkpoint falsificado, permisos del rol app, trigger, ancla corrupta, ventana residual).
- **Residual:** las filas posteriores al último checkpoint (≤ 9) quedan expuestas. `verify` las informa como `unanchored_tail`.

### HV-03 · Bypass del rate limit por Unicode (SEC-07)
- **Reproducción:** 7 intentos contra `victim@secureid.lab` usando `victim@ＳECUREID.lab`, `victim@sＥCUREID.lab`… desde IPs distintas: ninguno recibió 429. El limitador indexaba la cadena cruda, mientras que el login normaliza el email con email-validator (IDNA/NFKC).
- **Corrección:** el limitador normaliza el email con la misma función que el endpoint (`normalize_email`).
- **Regresión:** `test_abuse_hardening.py::test_unicode_domain_variants_share_one_bucket` y `::test_variant_and_canonical_target_same_account`.

### HV-04 · Enumeración en registro (SEC-07)
- **Corrección:** `/register` responde siempre `202` con el mismo cuerpo. Argon2 se calcula en ambos caminos y ambos envían un correo en segundo plano: "Cuenta creada" o "Intento de registro" al dueño real.
- **Regresión:** `test_auth_flow.py::test_register_duplicate_is_indistinguishable`, `test_abuse_hardening.py::test_register_does_not_reveal_existing_email_even_with_bad_name`.

### DW-01 · Oráculo de existencia en IDOR (SEC-04)
- **Medición en la línea base:** mediana 1.55× y 1.25× más lenta para IDs ajenos existentes (2 de 3 corridas).
- **Corrección:** `explain_miss()` evalúa la visibilidad en el servidor con **una** consulta `CASE` y escribe **un** evento en ambos caminos (`authz.idor_attempt` o `resource.not_found`). El detalle de obligaciones y estado solo se evalúa y se revela si el objeto es visible para quien pregunta.
- **Por qué funciona:** el trabajo realizado es el mismo en ambos caminos. La regresión no depende del cronómetro (que es ruidoso) sino de contar las sentencias SQL.
- **Regresión:** `test_idor_side_channel.py` (mismo estado, cuerpo, cabeceras y **número de sentencias SQL** en GET/PATCH/DELETE/approve; la detección interna se conserva).
- Tras la corrección, el PoC de tiempo dio 1.01 / 1.33 / 0.65: solo ruido, sin sesgo sistemático.

### DW-02 · CSRF en endpoints con cookie (SEC-06)
- **Corrección:** el PEP verifica `Origin` (debe pertenecer a `PUBLIC_BASE_URL` o a `CSRF_TRUSTED_ORIGINS`) y, si falta, rechaza `Sec-Fetch-Site: cross-site`. Afecta solo a `auth:refresh` y `auth:logout`. Los clientes sin navegador (curl, Burp) siguen funcionando, y `SameSite=Strict` se mantiene como primera capa.
- **Regresión:** `test_csrf_cookies.py` (incluye refresh concurrente: gana exactamente uno y la familia queda revocada).

### DW-03 · Cuentas demo en despliegue endurecido (SEC-08)
- **Corrección:** con `DEPLOYMENT_PROFILE=hardened`, `migrate` nunca siembra, desactiva las cuentas `@secureid.lab`, revoca sus sesiones y borra `demo_credentials.txt`. La app se niega a arrancar si queda alguna cuenta demo activa. Además, la configuración exige `COOKIE_SECURE=true`, `ENABLE_DOCS=false` y `PUBLIC_BASE_URL` https.
- **Regresión:** `tests/integration/test_demo_accounts.py`, `tests/unit/test_config_hardening.py`. Verificado en un despliegue real: `evidence/hardened-profile.txt`.

### DW-04 · BD caída ⇒ 500 genérico
- **Reproducción (en vivo):** `docker compose stop db` → `GET /users/me` con token válido → `500`.
- **Corrección:** el PEP captura `SQLAlchemyError` al cargar el sujeto y responde `503 + Retry-After`. Se añade un handler global de `OperationalError` → 503 sin detalles internos.
- **Regresión:** `test_audit_reliability.py::test_database_outage_is_503_not_500`. Verificado en vivo (`evidence/hardened-profile.txt`).

### CR-01/CR-03 · Transporte y borde (SEC-01)
- **Corrección:** nginx es el único servicio expuesto (443/80):
  - TLS 1.2/1.3 con cifrados ECDHE-AEAD, HSTS y redirección 80→443;
  - `X-Forwarded-For` **sobrescrito** con la IP del peer; se borran `X-Real-IP`, `Forwarded`, `X-Original-URL` y `X-Rewrite-URL`;
  - `server_tokens off`, `limit_req` como capa extra;
  - cookie `Secure` por defecto. Procedimiento de confianza de la CA en `01-tls-network.md`.
  - `compose.http-dev.yaml` deja un modo HTTP aislado, solo en 127.0.0.1.
- **Verificación real:** `evidence/tls-proxy-native.txt` y `evidence/deployment-verification.txt`. TLS 1.0/1.1 rechazados, HSTS presente, cookie `Secure`, y 6 variantes de cabeceras falsificadas → 403.

### CR-02 · Allowlist amplia (SEC-05)
- **Corrección:** el valor por defecto de la app es solo loopback. En compose, solo la propia VM (`172.30.10.1/32`, gateway del bridge `frontend`). Al arrancar se rechazan prefijos más amplios que /24 (IPv4) o /64 (IPv6) salvo `ALLOW_BROAD_ADMIN_NETWORKS=true`, y cualquier `TRUSTED_PROXIES` amplio. La app solo confía en `X-Forwarded-For` que llegue desde la IP fija del proxy (`172.30.20.10`).
- **Verificación real:** un host LAN emulado (netns 10.99.0.2, IP origen preservada por el DNAT de Docker) recibe 403 en `/admin/users` incluso con token admin+MFA válido y cabeceras falsificadas. Con `ADMIN_ALLOWED_NETWORKS=…,10.99.0.2/32` recibe 200.

## 4. Verificación

| Prueba | Resultado |
|---|---|
| Suite completa (nativa, BD aislada) | **314 passed** (255 previos —1 retirado por obsoleto, 1 reescrito— + 59 nuevos de regresión) |
| Suite completa **dentro de los contenedores** del despliegue | **314 passed** (`evidence/tests-in-container.txt`) |
| `scripts/verify_deployment.py --privileged-checks` sobre `docker compose up -d --build` desde cero | **39/39** (incluye smoke E2E sobre HTTPS 26/26) |
| PoCs de la línea base re-ejecutados | 6/7 ya no se reproducen; el 7.º es la ventana residual documentada (`evidence/after-fix-poc.txt`) |
| Migración 0002 sobre una BD existente | Aplicada sin pérdida de datos (solo crea una tabla) |
| Transición lab → hardened sobre volúmenes existentes | OK, sin borrar datos (`evidence/hardened-profile.txt`) |

## 5. Hipótesis investigadas y no confirmadas
| Hipótesis | Resultado |
|---|---|
| Inyección `kid`/`jku`/`jwk`, alg confusion, `alg=none` | Bloqueado (tests existentes y nuevos) |
| SQLi en filtros/IDs | Bloqueado (parámetros ligados + validación) |
| Bypass del PEP por normalización de rutas | Bloqueado (8 variantes) |
| Carrera en el rate limiter (Lua) | Atómico: 15 intentos concurrentes → exactamente 5 pasan |
| Fijación de sesión | No aplicable (login emite familia nueva) |
| Diferencia de tiempo en login para usuario inexistente | Mitigada por hash señuelo; no se midió con precisión estadística (queda como hipótesis) |
| Diferencia de tiempo en `/reset-password` (el camino existente hace escrituras extra) | No medida; el correo sale en segundo plano. Hipótesis abierta de bajo impacto |

## 6. Riesgos residuales (transparencia)
| ID | Riesgo | Mitigación / motivo |
|---|---|---|
| RR-01 | CA de laboratorio autofirmada: los clientes deben confiar en ella explícitamente | Procedimiento en `01-tls-network.md`. En producción, certificado de una CA real |
| RR-05 | Ventana residual del audit: ≤ `AUDIT_CHECKPOINT_EVERY − 1` eventos sin anclar | Se informa como `unanchored_tail`; se puede bajar el intervalo |
| RR-06 | Quien controle el **host** (root en la VM) puede reescribir el ancla y leer la clave de firma | Fuera del modelo de amenazas de la app. Mitigación real: enviar checkpoints a un SIEM o almacenamiento WORM externo |
| RR-07 | Otros contenedores del mismo host que lleguen al puerto publicado aparecen como el gateway (`172.30.10.1`) por el MASQUERADE de Docker, y heredan la confianza "la propia VM" (observado: `evidence/deployment-verification.txt`). Igual con docker-proxy en localhost | Siguen necesitando token admin + MFA. Para máxima estrictez, quitar `172.30.10.1/32` y listar solo la IP de la estación de gestión |
| RR-08 | Refresh concurrente desde dos pestañas revoca la familia (detección estricta de reuso) | Trade-off deliberado de seguridad, documentado y probado |
| RR-09 | Lockout dirigido (DoS de cuenta) durante 15 min | Temporal, se levanta por admin o por reset. No hay bloqueo permanente |
| RR-10 | Fallo de commit tras escribir el evento de éxito ⇒ el log registra una operación que no se confirmó | Sobre-registro preferible a sub-registro; el `request_id` permite correlacionar |
| RR-11 | Parte del despliegue no se verificó con imágenes oficiales (ver §7) | Repetir `verify_deployment.py` en la VM |

## 7. Qué NO se verificó aquí
- Imágenes **oficiales** `postgres:16-alpine`, `redis:7-alpine`, `nginx:1.27-alpine`, `axllent/mailpit:v1.21` y `python:3.13-slim`. Docker Hub está bloqueado en este entorno: se usaron equivalentes locales con los mismos UID (`docker/verify/`). El `compose.yaml` y el `Dockerfile` probados son los reales.
- Capacidades efectivas de nginx oficial con `cap_add: [CHOWN, SETUID, SETGID]` (el sustituto corre otro binario).
- Entrega real de correo por Mailpit (el sustituto es inerte).
- Medición estadística de tiempos de login/reset (§5).

Comando en la VM: `docker compose up -d --build && python3 scripts/verify_deployment.py --privileged-checks`.
