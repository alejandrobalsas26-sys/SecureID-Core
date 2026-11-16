# PROGRESS.md — Estado de SecureID Core

**Última actualización:** 2026-11-16 · **Sesión:** 1

## Resumen
| Fase | Peso | Estado |
|---|---|---|
| 1 · Modelado de amenazas y política | 20 % | **Completa** (documentos + matriz verificada por tests) |
| 2 · Implementación AuthN/AuthZ | 40 % | **Implementada y probada**; falta validar `docker compose up` real en la VM |
| 3 · Auditoría cruzada | 25 % | Metodología, plantillas Burp e informe **preparados**; ejecución depende del equipo emparejado |
| 4 · Remediación y defensa | 15 % | Flujo de remediación y guion de demo **preparados**; fixes dependen del informe recibido |

## Checklist de requisitos
Detalle completo: `docs/requirements/traceability.md`.

- [x] F1-01 Diagrama de arquitectura
- [x] F1-02 Matriz 4 roles con permisos explícitos (72 combinaciones testeadas)
- [x] F1-03 RBAC formal + ABAC-01 (horario) + ABAC-02 (IP) + MFA-01
- [x] F1-04/05 Política: menor privilegio, SoD, ciclo de vida de cuentas
- [x] F1-06 STRIDE 6 categorías → mitigación → test
- [x] F2-03 Argon2id · [x] F2-04 TOTP cifrado · [x] F2-05 RS256 15 m / 7 d cookie HttpOnly
- [x] F2-06/09 Secretos solo por entorno · [x] F2-07 Lockout · [x] F2-08 Rate limit 5/min
- [x] F2-10/12 PEP middleware + PDP separado · [x] F2-11 Predicados de propiedad en SQL · [x] F2-13 Endpoints documentados
- [x] F2-14/15/16 Audit INSERT-only, eventos, endpoint solo auditor
- [~] F2-02 Compose de un comando — sintaxis validada, componentes probados nativamente; **falta arranque real en VM**
- [x] F3-01/02 Metodología + plantillas Burp · [ ] F3-03 Informe con hallazgos reales
- [ ] F4-01 Fixes con commit · [~] F4-02 Presentación (guion listo; faltan hallazgos/fixes)

## Hitos completados
1. M0 — `CLAUDE.md`, `PROGRESS.md`, matriz de trazabilidad.
2. M1 — Documentación Fase 1 (arquitectura, control de acceso, política, STRIDE).
3. M2–M4 — API completa: auth (registro, login, MFA, refresh rotation, logout, reset, cambio de contraseña),
   PDP/PEP, negocio (gastos con SoD), administración, auditoría con hash-chain.
4. M5 — `Dockerfile` multi-stage (runtime no-root + test), `compose.yaml` (init de secretos, redes internas,
   healthchecks, `read_only`, `cap_drop`), roles PostgreSQL de mínimo privilegio.
5. M6 — 256 tests + smoke test E2E.
6. M7 — Documentación Fase 3/4, README.

## Resultados de pruebas (ejecutadas de verdad en esta sesión)
Entorno: Python 3.13, PostgreSQL 16 y Redis 7 **nativos** (mismo motor que en compose), BD aislada `secureid_test`.

| Suite | Resultado |
|---|---|
| `tests/unit` | **137 passed** |
| `tests/integration` | **30 passed** |
| `tests/security` | **89 passed** |
| Total (`./scripts/dev_stack.sh test`, flujo idéntico al contenedor de tests) | **256 passed, 0 failed, 0 skipped** (3 ejecuciones completas, sin fallos intermitentes) |
| `scripts/smoke_test.py` contra uvicorn real + datos demo | **25/25** comprobaciones |
| Flujo MFA admin/auditor contra servidor real | 403 sin MFA → enrolamiento → 200 con MFA; `/audit/verify` `valid: true` |
| `docker compose config --quiet` | OK |

**No ejecutado aquí:** `docker compose up --build` / `docker compose --profile test run --rm tests`
(el registro de imágenes Docker Hub está bloqueado en el entorno de construcción).

## Trabajo pendiente
1. **En la VM Ubuntu 22.04**: `docker compose up -d --build` desde cero → `docker compose ps` (todo healthy) →
   `docker compose --profile test run --rm tests` → `python3 scripts/smoke_test.py --credentials …`. Marcar F2-02 `[x]` con la salida.
2. Verificar en la VM que los UID asumidos coinciden: postgres:16-alpine = 70, redis:7-alpine = 999
   (`docker compose run --rm --no-deps --entrypoint id db` / `… redis`). Si no, ajustar `PG_UID`/`REDIS_UID` en `scripts/generate_secrets.py`.
3. Confirmar que la etiqueta `axllent/mailpit:v1.21` existe al hacer `pull` (si no, fijar la versión de parche vigente).
4. Ajustar `ADMIN_ALLOWED_NETWORKS` si la LAN del laboratorio usa 172.16.0.0/12.
5. Fase 3: ejecutar la auditoría contra el equipo emparejado y llenar el informe.
6. Fase 4: aplicar fixes con el flujo de `remediation-workflow.md`; actualizar la presentación.
7. Asignar responsables (Estudiantes 1–4) en la agenda de la presentación.

## Problemas conocidos / riesgos
| ID | Descripción | Mitigación |
|---|---|---|
| K-01 | Laboratorio en HTTP (sin TLS): tokens visibles en la LAN; `COOKIE_SECURE=false` por defecto | Reverse proxy TLS + `COOKIE_SECURE=true` en producción |
| K-02 | Truncado de la cola del audit log no detectable por el hash-chain (RR-05) | Anclar el último hash externamente; test que fija el comportamiento |
| K-03 | Rate limit por IP: un equipo auditor detrás de una sola IP comparte el cupo de 5/min | Comportamiento exigido por el enunciado; documentado en la metodología |
| K-04 | FastAPI fijado en 0.136.3 (≥ 0.137 cambia el registro interno de rutas) | Actualizar solo adaptando `resolve_route`; el arranque falla de forma segura si no |
| K-05 | Registro devuelve 409 con email duplicado (enumeración en registro) | Trade-off documentado (SUP-04); rate limit 10/min por IP |

## Siguiente paso accionable
En la VM: `git clone … && cd secureid-core && docker compose up -d --build && docker compose ps`.
