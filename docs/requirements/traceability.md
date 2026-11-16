# Matriz de trazabilidad de requisitos

Fuente: `Semestral 20261.docx`. Estado: `[x]` verificado con evidencia ejecutada · `[~]` implementado, verificación pendiente
fuera de este entorno · `[ ]` pendiente. "Evidencia" apunta a tests reales (resultados en `PROGRESS.md`).

## Fase 1 — Modelado de amenazas y política (20 %)

| ID | Requisito (enunciado) | Componente | Verificación | Estado | Evidencia |
|---|---|---|---|---|---|
| F1-01 | Diagrama de arquitectura (API, BD, caché, middleware de políticas) | `docs/architecture/architecture.md` | Revisión | [x] | §1, §7 (Mermaid) |
| F1-02 | Matriz de control de acceso con admin, gerente, empleado, auditor y permisos explícitos por recurso | `docs/security-policy/access-control-model.md` §3 | Test celda a celda | [x] | `tests/unit/test_pdp.py::test_policy_matrix_cell` (72 casos) |
| F1-03 | Modelo RBAC + ≥ 2 reglas ABAC con condición, recurso y acción | `access-control-model.md` §4–5 (ABAC-01, ABAC-02, MFA-01) | Unit + seguridad | [x] | `test_pdp.py::test_working_hours_boundaries`, `::test_ip_allowlist`, `tests/security/test_abac.py` |
| F1-04 | Política: menor privilegio, separación de funciones | `docs/security-policy/security-policy.md` §1 | Tests SoD | [x] | `test_idor.py::test_manager_cannot_approve_own`, `test_vertical_escalation.py::test_admin_cannot_modify_self`, `::test_admin_cannot_read_audit` |
| F1-05 | Ciclo de vida: registro, caducidad de sesiones, reset, revocación | `security-policy.md` §2 | Integración | [x] | `test_auth_flow.py`, `test_password_reset.py`, `test_sessions.py` |
| F1-06 | STRIDE (6 categorías) con mitigación e implementación en F2 | `docs/threat-model/stride.md` | Cada amenaza → test | [x] | Columna "Validación" (referencias comprobadas automáticamente) |

## Fase 2 — Implementación (40 %)

| ID | Requisito | Componente | Verificación | Estado | Evidencia |
|---|---|---|---|---|---|
| F2-01 | Stack aprobado | Python + FastAPI | — | [x] | `requirements.txt` |
| F2-02 | Docker Compose: app + BD + caché con un solo comando, sin configuración adicional | `compose.yaml`, `Dockerfile`, `scripts/generate_secrets.py`, `scripts/entrypoint.sh` | `docker compose up -d --build` desde cero + `scripts/verify_deployment.py` | [~] | `compose.yaml` y `Dockerfile` reales levantados desde cero y verificados (39/39, suite en contenedor 314 passed) usando **sustitutos locales** de las imágenes públicas (`docker/verify/`). **Falta repetir con las imágenes oficiales en la VM** |
| F2-03 | Registro e inicio de sesión con Argon2id (salt y factores adecuados); sin MD5/SHA-1/texto plano | `app/auth/passwords.py` | Unit | [x] | `test_crypto_passwords.py::test_argon2id_format_and_unique_salt` |
| F2-04 | MFA TOTP con secreto cifrado en BD | `app/auth/totp.py`, `app/auth/crypto.py` | Integración | [x] | `test_mfa.py::test_mfa_enrollment_and_login`, `test_crypto_passwords.py::test_totp_secret_encryption_roundtrip_and_aad_binding` |
| F2-05b | Transporte seguro de credenciales y tokens (hardening SEC-01) | `docker/nginx/nginx.conf`, `compose.yaml` | Despliegue real | [x] | `docs/security-hardening/evidence/deployment-verification.txt` (TLS 1.1 rechazado, HSTS, 301, cookie Secure) |
| F2-05 | JWT RS256 (no HS256); access 15 min; refresh 7 d en cookie HttpOnly | `app/auth/tokens.py`, `app/api/auth.py` | Unit + integración | [x] | `test_tokens.py::test_roundtrip_and_claims`, `::test_header_is_rs256`, `test_auth_flow.py::test_refresh_cookie_attributes` |
| F2-06 | Clave privada como variable de entorno, nunca en código | `app/core/config.py`, `scripts/entrypoint.sh` | Inspección + script | [x] | Sin defaults de secretos; `git ls-files` sin PEM; entrypoint exporta `JWT_PRIVATE_KEY` |
| F2-07 | Bloqueo de cuenta tras intentos fallidos | `app/services/auth_service.py` | Seguridad | [x] | `test_ratelimit_lockout.py::test_account_lockout_after_5_failures`, `::test_lockout_expires` |
| F2-08 | Rate limit en `/login` y `/reset-password`: máx. 5/min | `app/middleware/ratelimit.py` | Seguridad | [x] | `::test_login_rate_limited`, `::test_reset_password_rate_limited`, bypass por IP/email/XFF |
| F2-09 | Ninguna credencial/clave/cadena de conexión hardcodeada | `config.py` (campos requeridos), `.gitignore` | Inspección | [x] | La app no arranca sin variables; `.env.example` sin valores reales |
| F2-10 | AuthZ como middleware PEP que intercepta antes del endpoint; sin checks en el cuerpo | `app/middleware/pep.py`, `app/policies/registry.py` | Unit + seguridad | [x] | `test_infra.py::test_registry_every_route_registered`, `::test_unregistered_route_blocks_startup`, `test_vertical_escalation.py` |
| F2-11 | Condición de propiedad en la consulta (`WHERE id=? AND owner_id=?`) | `app/services/scoping.py`, `expense_service.py` | Seguridad | [x] | `tests/security/test_idor.py` |
| F2-12 | PDP y PEP como módulos separados; políticas desacopladas del negocio | `app/policies/pdp.py` (sin I/O), `app/middleware/pep.py` | Unit | [x] | `tests/unit/test_pdp.py` sin BD ni HTTP |
| F2-13 | Cada endpoint documentado con rol y condiciones ABAC | `docs/architecture/endpoints.md` (generado del registro) | Script | [x] | `scripts/gen_endpoint_docs.py` |
| F2-14 | Audit log INSERT-only; ningún endpoint con UPDATE/DELETE | Migraciones 0001/0002 (GRANT + trigger), `app/audit/service.py` | Seguridad | [x] | `test_audit_immutability.py::test_app_role_cannot_update_or_delete`, `::test_trigger_blocks_even_table_owner`, `::test_no_api_route_modifies_audit`, `test_audit_checkpoints.py`, `test_audit_reliability.py` |
| F2-15 | Registrar accesos permitidos/denegados, escalada, logins fallidos | PEP + servicios | Integración | [x] | `test_audit.py::test_allowed_access_logged`, `::test_denied_access_logged`, `::test_login_success_and_failure_audited` |
| F2-16 | Endpoint de consulta del audit log solo para auditor | `app/api/audit.py` + política `audit:read` | Seguridad | [x] | `test_audit.py::test_auditor_can_query_audit_log`, `test_vertical_escalation.py::test_only_auditor_reads_audit` |

## Fase 3 — Auditoría cruzada (25 %)

| ID | Requisito | Componente | Estado | Evidencia |
|---|---|---|---|---|
| F3-01 | Metodología: IDOR, escalada vertical, reset, fijación de sesión, JWT (alg confusion, firma, expirado), ABAC | `docs/audit/pentest-methodology.md` | [x] preparado | Casos H/V/A/P/S/J/B con autoevaluación |
| F3-02 | Peticiones HTTP para Burp | `docs/audit/burp-templates.md` | [x] preparado | — |
| F3-03 | Informe con CVSS 3.1 (calculadora NIST), reproducción con request de Burp, remediación | `docs/audit/vulnerability-report-template.md` | [ ] | **Requiere la auditoría real contra el equipo emparejado** |

## Fase 4 — Remediación y defensa (15 %)

| ID | Requisito | Componente | Estado | Evidencia |
|---|---|---|---|---|
| F4-01 | Parche por vulnerabilidad confirmada con commit y explicación; no deshabilitar endpoints | `docs/audit/remediation-workflow.md` | [ ] | Proceso listo; **depende del informe recibido** |
| F4-02 | Presentación 15 min con demo desde cero, arquitectura AuthZ, hallazgos y fixes | `docs/presentation/defense-outline.md` | [~] | Guion y recuperación listos; hallazgos/fixes pendientes de F3 |
