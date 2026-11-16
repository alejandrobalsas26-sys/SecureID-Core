# Modelo de amenazas STRIDE — SecureID Core

**Fase 1 — Entregable: modelo STRIDE con las seis categorías, mitigación planificada y su implementación en Fase 2.**
Método: STRIDE por elemento sobre el DFD de `docs/architecture/architecture.md` (TB1–TB5).
Escala: Probabilidad (P) y Impacto (I) en Baja / Media / Alta. Riesgo = combinación cualitativa.

## DFD de referencia

```mermaid
flowchart LR
    EXT(["Actor externo"]) -- "TB1: HTTP" --> P1["P1 API + middleware"]
    P1 -- "TB2: SQL" --> D1[("D1 PostgreSQL")]
    P1 -- "TB3: RESP" --> D2[("D2 Redis")]
    P1 -- "SMTP" --> P2["P2 Mailpit"]
    SEC[("D3 Volumen secrets")] -- "TB5" --> P1
    PRX(["Proxy (opcional)"]) -. "TB4: X-Forwarded-For" .-> P1
```

## S — Spoofing (suplantación)

| ID | Escenario | Componente | P | I | Mitigación (F2) | Implementación | Validación |
|---|---|---|---|---|---|---|---|
| S-01 | Fuerza bruta / credential stuffing contra `/login` | P1 auth | Alta | Alta | Rate limit 5/min por IP **y** por email; lockout 15 min tras 5 fallos; Argon2id | `app/middleware/ratelimit.py`, `app/services/auth_service.py` | `tests/security/test_ratelimit_lockout.py` |
| S-02 | Robo de contraseña reutilizada | P1 auth | Media | Alta | MFA TOTP; obligatorio para admin/auditor (MFA-01) | `app/auth/totp.py`, `app/policies/pdp.py` | `tests/integration/test_mfa.py`, `tests/unit/test_pdp.py` |
| S-03 | Token JWT forjado con `alg=none` o firma eliminada | P1 PEP | Alta | Alta | `jwt.decode(algorithms=["RS256"])` fijo; firma obligatoria | `app/auth/tokens.py` | `tests/security/test_jwt_attacks.py::test_alg_none_rejected`, `::test_signature_stripped_rejected` |
| S-04 | Confusión de algoritmo: HS256 firmado con la clave pública RSA | P1 PEP | Media | Alta | Lista blanca de un solo algoritmo; la clave pública nunca se usa como secreto HMAC | `app/auth/tokens.py` | `test_jwt_attacks.py::test_hs256_with_public_key_rejected` |
| S-05 | Reuso de refresh token robado | P1 auth, D1 | Media | Alta | Rotación + detección de reuso que revoca la familia; cookie HttpOnly | `app/services/auth_service.py::refresh` | `tests/security/test_sessions.py::test_refresh_reuse_revokes_family` |
| S-06 | Replay de un código TOTP observado | P1 auth, D2 | Baja | Media | Time-step de un solo uso (`SET NX`) | `app/auth/totp.py` | `test_mfa.py::test_totp_replay_rejected` |
| S-08 | CSRF sobre `/auth/refresh` o `/auth/logout` desde otro sitio | P1 auth | Baja | Media | SameSite=Strict + verificación de `Origin`/`Sec-Fetch-Site` en el PEP | `app/middleware/pep.py::_origin_allowed` | `tests/security/test_csrf_cookies.py` |
| S-09 | Robo de credenciales/tokens por sniffing en la LAN (HTTP plano) | TB0 | Alta | Alta | nginx TLS 1.2/1.3, HSTS, 80→301, cookie `Secure` | `docker/nginx/nginx.conf`, `compose.yaml` | `scripts/verify_deployment.py` (TLS 1.1 rechazado, HSTS, redirección) |
| S-07 | Suplantar IP permitida vía `X-Forwarded-For` | P1 PEP | Alta | Alta | XFF ignorado salvo peer ∈ `TRUSTED_PROXIES`; uvicorn con `--no-proxy-headers` | `app/core/network.py`, `scripts/entrypoint.sh` | `tests/security/test_abac.py::test_xff_spoofing_ignored` |

## T — Tampering (manipulación)

| ID | Escenario | Componente | P | I | Mitigación (F2) | Implementación | Validación |
|---|---|---|---|---|---|---|---|
| T-01 | Modificar claims del JWT (`sub`, `role`) | P1 PEP | Alta | Alta | Firma RS256; el rol **no** se toma del token sino de la BD | `app/middleware/pep.py` | `test_jwt_attacks.py::test_modified_payload_rejected` |
| T-02 | Mass assignment: enviar `role` o `owner_id` en el cuerpo | P1 endpoints | Media | Alta | Esquemas Pydantic `extra="forbid"`; `owner_id` siempre del sujeto | `app/schemas/*.py` | `tests/security/test_vertical_escalation.py::test_register_cannot_set_role`, `test_idor.py::test_cannot_set_owner_on_create` |
| T-03 | Inyección SQL en filtros | P1 → D1 | Media | Alta | SQLAlchemy con parámetros ligados; sin SQL concatenado | `app/services/*.py` | `tests/security/test_idor.py::test_sql_injection_in_filters` |
| T-04 | Alterar/borrar registros de auditoría | D1 | Media | Alta | GRANT sin UPDATE/DELETE; trigger; hash-chain | `migrations/versions/0001_initial_schema.py`, `app/audit/service.py` | `tests/security/test_audit_immutability.py` |
| T-05 | Manipular estado de un gasto ya aprobado | P1 expenses | Media | Media | Predicado `status='submitted'` en update/delete/review | `app/services/expense_service.py` | `tests/integration/test_expenses.py::test_cannot_modify_reviewed` |

## R — Repudiation (repudio)

| ID | Escenario | Componente | P | I | Mitigación (F2) | Implementación | Validación |
|---|---|---|---|---|---|---|---|
| R-01 | Usuario niega haber aprobado un gasto | P1, D1 | Media | Media | Evento `expense.approved` con actor, IP, request-id; `reviewed_by` en la fila | `app/audit/service.py` | `tests/integration/test_audit.py::test_review_is_audited` |
| R-02 | Admin borra su rastro | D1 | Media | Alta | Admin sin `audit:*`; log inmutable; hash-chain detecta manipulación directa | `app/policies/model.py`, migración | `test_audit_immutability.py::test_hash_chain_detects_tampering` |
| R-03 | Intentos denegados no quedan registrados por rollback | P1 | Media | Media | Auditoría en transacción independiente | `app/audit/service.py` | `test_audit.py::test_denied_access_logged` |
| R-04 | Evento de auditoría perdido en silencio (BD degradada) ⇒ acción sin rastro | P1, D1 | Media | Alta | Fail-closed: `AuditWriteError`, audit antes del commit, 503; denegaciones best-effort con sink CRITICAL | `app/audit/service.py`, `app/middleware/pep.py` | `tests/security/test_audit_reliability.py` |
| R-05 | Borrado de la cola del log (o de checkpoints) por un superusuario de BD | D1 | Baja | Alta | Checkpoints Ed25519 encadenados + ancla externa fuera de la BD | `app/audit/service.py::verify_integrity`, migración `0002` | `tests/security/test_audit_checkpoints.py` |

## I — Information Disclosure (divulgación)

| ID | Escenario | Componente | P | I | Mitigación (F2) | Implementación | Validación |
|---|---|---|---|---|---|---|---|
| I-01 | IDOR: empleado A lee gasto de B cambiando el UUID | P1 expenses | Alta | Alta | Predicado `owner_id = :uid` en la consulta; 404 indistinguible | `app/services/expense_service.py` | `tests/security/test_idor.py` |
| I-02 | Enumeración de usuarios en login/reset | P1 auth | Alta | Media | Mensaje y código únicos; hash señuelo; reset siempre 202 | `app/services/auth_service.py` | `test_ratelimit_lockout.py::test_login_no_user_enumeration`, `tests/security/test_password_reset.py::test_reset_no_enumeration` |
| I-03 | Secretos en logs / errores | P1 | Media | Alta | Logging sin cuerpos ni cabeceras sensibles; handler genérico de 500 | `app/core/logging.py`, `app/core/errors.py` | `test_audit.py::test_no_secrets_in_audit_details` |
| I-04 | Secreto TOTP legible si se filtra la BD | D1 | Baja | Alta | AES-256-GCM con AAD=user_id | `app/auth/crypto.py` | `tests/unit/test_crypto_passwords.py::test_totp_secret_encryption_roundtrip_and_aad_binding` |
| I-05 | Token de reset filtrado en BD | D1 | Baja | Alta | Solo se guarda SHA-256; uso único; 15 min | `app/services/auth_service.py` | `test_password_reset.py::test_token_single_use` |
| I-07 | Oráculo de existencia por coste (ID ajeno vs inexistente) | P1 | Baja | Baja | Una consulta de clasificación + un evento en ambos caminos | `app/services/scoping.py::explain_miss` | `tests/security/test_idor_side_channel.py` |
| I-08 | Enumeración de emails en registro | P1 auth | Media | Baja | Respuesta uniforme 202 + Argon2 en ambos caminos | `app/services/auth_service.py::register` | `test_auth_flow.py::test_register_duplicate_is_indistinguishable` |
| I-06 | Gerente lee gastos de otro departamento | P1 | Media | Media | Predicado `department_id = :dept` | `expense_service.py` | `test_idor.py::test_manager_cannot_read_other_department` |

## D — Denial of Service

| ID | Escenario | Componente | P | I | Mitigación (F2) | Implementación | Validación |
|---|---|---|---|---|---|---|---|
| D-01 | Inundar `/login` para agotar CPU (Argon2 es caro) | P1 | Alta | Media | Rate limit **antes** de verificar el hash | `app/middleware/ratelimit.py` | `test_ratelimit_lockout.py::test_login_rate_limited` |
| D-02 | Bloqueo malicioso de cuentas ajenas (lockout DoS) | P1 | Media | Media | Lockout temporal (15 min), desbloqueo por admin o reset; documentado como trade-off | `auth_service.py` | `test_ratelimit_lockout.py::test_lockout_expires` |
| D-03 | Cuerpos o paginación enormes | P1 | Media | Baja | Límites Pydantic (`max_length`), `limit ≤ 100` | `app/schemas/*.py` | `test_expenses.py::test_pagination_bounds` |
| D-04 | Redis caído desactiva el rate limit | D2 | Baja | Media | Fail-closed (503) en endpoints limitados | `app/auth/ratelimit.py` | `tests/unit/test_infra.py::test_ratelimit_fails_closed` |
| D-06 | Bypass del límite por email con variantes Unicode | P1 | Media | Baja | Normalización idéntica a la del endpoint | `app/middleware/ratelimit.py::normalize_email` | `test_abuse_hardening.py::test_unicode_domain_variants_share_one_bucket` |
| D-05 | Agotamiento de recursos del host | Compose | Baja | Media | Health checks, `restart: unless-stopped`, límites de memoria | `compose.yaml` | Validación de despliegue (manual en VM) |

## E — Elevation of Privilege

| ID | Escenario | Componente | P | I | Mitigación (F2) | Implementación | Validación |
|---|---|---|---|---|---|---|---|
| E-01 | Empleado invoca `/admin/*` | P1 PEP | Alta | Alta | PEP + PDP deny; evento `authz.privilege_escalation_attempt` | `pep.py`, `pdp.py` | `test_vertical_escalation.py` |
| E-02 | Endpoint nuevo sin control (punto ciego) | P1 | Media | Alta | Registro obligatorio; la app no arranca si falta una ruta; deny-by-default | `app/policies/registry.py` | `tests/unit/test_infra.py::test_registry_every_route_registered`, `::test_unregistered_route_blocks_startup` |
| E-03 | Admin lee/borra audit log | P1 | Media | Alta | Solo `auditor` tiene `audit:read` | `model.py` | `test_vertical_escalation.py::test_admin_cannot_read_audit` |
| E-04 | Gerente aprueba su propio gasto | P1 | Media | Media | Obligación `exclude_own` en SQL | `expense_service.py` | `test_idor.py::test_manager_cannot_approve_own` |
| E-05 | Admin se auto-asigna `auditor` | P1 | Baja | Alta | Obligación `exclude_self` en `user:update` | `user_service.py` | `test_vertical_escalation.py::test_admin_cannot_modify_self` |
| E-06 | Bypass ABAC horario manipulando la hora | P1 | Media | Media | Hora del servidor, nunca del cliente | `pdp.py`, `pep.py` | `test_abac.py::test_client_date_header_ignored` |
| E-07 | Privilegio persistente tras degradación de rol | P1 | Media | Alta | Rol leído de BD en cada request + `tokens_valid_after` | `pep.py` | `test_sessions.py::test_role_change_effective_immediately` |
| E-09 | Allowlist de gestión demasiado amplia (contenedores o LAN 172.x tratados como gestión) | P1 | Media | Alta | Default = solo la VM; prefijos > /24 rechazados al arrancar; proxy único confiable | `app/core/config.py` | `tests/unit/test_config_hardening.py`, sonda LAN en `verify_deployment.py` |
| E-10 | Cuentas demo activas en un despliegue endurecido | Despliegue | Media | Alta | Perfil `hardened`: desactiva, revoca y la app no arranca si quedan | `app/core/demo.py`, `scripts/seed.py` | `tests/integration/test_demo_accounts.py` |
| E-08 | Access token válido tras desactivación | P1 | Media | Alta | PEP verifica `is_active` en cada request | `pep.py` | `test_sessions.py::test_disabled_user_rejected` |

## Riesgos residuales aceptados
| ID | Riesgo | Motivo |
|---|---|---|
| RR-01 | CA de laboratorio autofirmada (requiere confianza explícita) | Procedimiento documentado; en producción CA pública |
| RR-02 | (Cerrado) Enumeración en `/register` | Corregido (I-08) |
| RR-03 | Lockout DoS dirigido | Trade-off clásico; ventana corta y desbloqueo administrativo |
| RR-04 | Un superusuario de PostgreSQL puede desactivar el trigger | Se detecta con `/audit/verify` (hash-chain) |
| RR-05 | Truncado de cola **dentro de la ventana** posterior al último checkpoint (< `AUDIT_CHECKPOINT_EVERY` eventos) | Reportado como `unanchored_tail`; fuera de la ventana se detecta (`test_audit_checkpoints.py::test_residual_window_is_reported_not_hidden`) |
| RR-06 | Root del host puede leer la clave de firma y reescribir el ancla | Replicar el ancla fuera de la VM (SIEM/WORM) |
| RR-07 | Contenedores del mismo host llegan al proxy enmascarados como el gateway (`172.30.10.1`) | Siguen necesitando token+MFA; para máxima estrictez, allowlist solo con la IP de la estación de gestión |
