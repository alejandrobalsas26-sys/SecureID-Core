# CLAUDE.md — Instrucciones persistentes del proyecto SecureID Core

> Leer este archivo y `PROGRESS.md` antes de cada sesión de trabajo. Retomar, no reiniciar.

## Propósito
API REST de identidad y control de acceso empresarial (proyecto semestral UTP, "SecureID Core").
Fuente de verdad: `Semestral 20261.docx` (resumido en `docs/requirements/traceability.md`).
Si este archivo contradice el enunciado, manda el enunciado.

## Stack
| Capa | Elección | Motivo |
|---|---|---|
| API | Python 3.13 + FastAPI **0.136.3** fijado (endpoints `def` síncronos en threadpool) | Stack aprobado; sync evita mezclar Argon2 (CPU) con event loop. ≥ 0.137 registra rutas de forma perezosa (`_IncludedRouter`) y rompe la resolución previa del PEP |
| ORM / migraciones | SQLAlchemy 2.0 + Alembic | Consultas parametrizadas, migraciones versionadas |
| BD | PostgreSQL 16 | Roles y GRANTs para audit INSERT-only, triggers |
| Caché | Redis 7 | Rate limiting, lockout, anti-replay TOTP |
| Hash | Argon2id (`argon2-cffi`), m=64 MiB, t=3, p=2 | Requisito; resistente a GPU |
| MFA | TOTP RFC 6238 (`pyotp`), secreto cifrado AES-256-GCM (`cryptography`) | Requisito |
| Tokens | PyJWT RS256, access 15 min, refresh 7 d en cookie HttpOnly | Requisito |
| Correo reset | SMTP → Mailpit (lab) | Evita imprimir tokens en logs |

## Decisiones de arquitectura (ADR resumido)
1. **PEP = middleware ASGI puro** (`app/middleware/pep.py`). Resuelve la ruta con `route.matches(scope)`
   antes del router, consulta el registro central `app/policies/registry.py` y llama al PDP.
   Ruta sin entrada en el registro ⇒ la app **no arranca** (fail-fast) y en runtime ⇒ 403 (deny-by-default).
2. **PDP puro** (`app/policies/pdp.py`): sin I/O; recibe `Subject`, `action`, `Environment` y devuelve
   `Decision(allow, reason, rules, scope, obligations)`. 100 % testeable unitariamente.
3. **Autorización a nivel de objeto como predicados SQL**: el PDP emite `scope` (`own`/`department`/`any`) y
   obligaciones (`exclude_own`, `exclude_self`). Los servicios los traducen a `WHERE id=:id AND owner_id=:uid`.
   Sin TOCTOU. Fuera de alcance ⇒ 404 (anti-enumeración) + evento `authz.idor_attempt`.
4. **Rol y estado se leen de la BD en cada request**, no del JWT. El token solo autentica.
   Revocación inmediata vía `users.tokens_valid_after` (iat < valor ⇒ rechazado).
5. **Refresh rotation con familias**: reuso de un refresh ya usado ⇒ se revoca toda la familia.
6. **Audit log**: rol de BD `secureid_app` solo tiene `INSERT, SELECT` en `audit_log`; trigger bloquea
   UPDATE/DELETE/TRUNCATE incluso al owner; hash-chain SHA-256 con `pg_advisory_xact_lock`.
   Se escribe en transacción propia (los denegados se registran aunque el negocio haga rollback).
7. **Secretos**: el contenedor `init` genera llaves y passwords en dos volúmenes en el primer arranque:
   `secrets` (runtime: JWT, MFA, pw app, Redis — lo monta `app`) y `secrets-admin` (superusuario, owner,
   credenciales demo — solo `db`, `migrate`, `tests`). `scripts/entrypoint.sh` los **exporta como variables de
   entorno**. Una variable explícita (`.env`) siempre gana. Nunca en código ni en git.
8. **IP del cliente**: peer TCP; `X-Forwarded-For` solo si el peer está en `TRUSTED_PROXIES`.
   uvicorn arranca con `--no-proxy-headers` para que no reescriba la IP por su cuenta.
9. **Tests destructivos aislados**: truncan tablas, por eso corren sobre `secureid_test` (creada por
   `scripts/prepare_test_db.py`). `tests/conftest.py` aborta si `DATABASE_URL` no termina en `_test`.
10. **Reloj inyectable** (`app/core/clock.py`): los tests congelan la hora para que ABAC-01 sea determinista.

## Convenciones
- Código, identificadores y nombres de archivo en inglés; documentación y mensajes al usuario en español.
- Cada endpoint declara `name="recurso:accion"` y tiene entrada en `app/policies/registry.py`.
- Nada de `if user.role == ...` en endpoints. Toda decisión pasa por el PDP.
- Errores al cliente: genéricos (`{"detail": "..."}`); detalle solo en logs estructurados sin secretos.
- Nunca loggear: contraseñas, tokens, secretos TOTP, códigos TOTP, hashes.
- Pydantic `extra="forbid"` en todos los esquemas de entrada (anti mass-assignment).

## Comandos
```bash
# Despliegue (VM Ubuntu 22.04)
docker compose up -d --build
docker compose --profile test run --rm tests                     # suite completa en contenedor

docker compose run --rm --no-deps --entrypoint cat migrate /run/secureid-admin/demo_credentials.txt

# Desarrollo local sin Docker (Postgres 16 + Redis 7 nativos)
./scripts/dev_stack.sh up        # levanta PG/Redis locales (.devstack/), genera secretos, migra
./scripts/dev_stack.sh test      # mismo flujo que el contenedor de tests (BD secureid_test)
./scripts/dev_stack.sh serve     # uvicorn 127.0.0.1:8000
python scripts/smoke_test.py --base-url http://127.0.0.1:8000
python scripts/gen_endpoint_docs.py > docs/architecture/endpoints.md
```

## Documentación
Markdown + Mermaid en `docs/`. Español. No afirmar cumplimiento sin evidencia (test o ejecución real).

## Al agregar un endpoint
1. `name="recurso:accion"` en el decorador. 2. Entrada en `ENDPOINT_POLICIES`. 3. Si es acción nueva: `Action`,
`PERMISSIONS`, `ACTION_RULES` en `model.py` + fila en `EXPECTED` de `tests/unit/test_pdp.py`.
4. Predicado de alcance en el servicio. 5. `python scripts/gen_endpoint_docs.py > docs/architecture/endpoints.md`.

## Limitaciones conocidas
- En el entorno donde se construyó (sandbox) Docker Hub está bloqueado: la validación `docker compose up`
  desde cero debe hacerse en la VM Ubuntu. Ver `PROGRESS.md`.
- Fase 3 y 4 dependen del equipo auditor contrario: solo hay metodología y plantillas, no hallazgos.
