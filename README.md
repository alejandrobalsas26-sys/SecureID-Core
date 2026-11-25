# SecureID Core

API REST de identidad empresarial y control de acceso: **Argon2id · MFA TOTP · JWT RS256 · RBAC + ABAC con PDP/PEP · audit log inmutable**.
Proyecto semestral de ciberseguridad (UTP) preparado para despliegue reproducible y auditoría cruzada Red/Blue Team.

```
FastAPI · SQLAlchemy 2 · Alembic · PostgreSQL 16 · Redis 7 · Docker Compose · pytest
```

## Índice de documentación

| Fase | Documento |
|---|---|
| 1 · Arquitectura | [`docs/architecture/architecture.md`](docs/architecture/architecture.md) (componentes, flujos, BD, despliegue, secretos) |
| 1 · Matriz RBAC + ABAC | [`docs/security-policy/access-control-model.md`](docs/security-policy/access-control-model.md) |
| 1 · Política de seguridad | [`docs/security-policy/security-policy.md`](docs/security-policy/security-policy.md) |
| 1 · STRIDE | [`docs/threat-model/stride.md`](docs/threat-model/stride.md) |
| 2 · Endpoints (generado) | [`docs/architecture/endpoints.md`](docs/architecture/endpoints.md) |
| 3 · Metodología de pentest | [`docs/audit/pentest-methodology.md`](docs/audit/pentest-methodology.md) · [`burp-templates.md`](docs/audit/burp-templates.md) · [`vulnerability-report-template.md`](docs/audit/vulnerability-report-template.md) |
| 4 · Remediación y defensa | [`docs/audit/remediation-workflow.md`](docs/audit/remediation-workflow.md) · [`docs/presentation/defense-outline.md`](docs/presentation/defense-outline.md) |
| Trazabilidad | [`docs/requirements/traceability.md`](docs/requirements/traceability.md) · [`PROGRESS.md`](PROGRESS.md) |
| 1.2.0 · Operación segura | [`06-anchor-backup-restore.md`](docs/security-hardening/06-anchor-backup-restore.md) · [`07-admin-bootstrap.md`](docs/security-hardening/07-admin-bootstrap.md) · [`08-audit-readiness.md`](docs/security-hardening/08-audit-readiness.md) · [`RELEASE-NOTES-1.2.0.md`](RELEASE-NOTES-1.2.0.md) |

## 1. Instalación en Ubuntu Server 22.04 LTS

```bash
# Docker Engine + plugin Compose (repositorio oficial de Docker)
sudo apt-get update && sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker $USER && newgrp docker
docker compose version          # requiere Compose v2.20+
```

## 2. Despliegue (un solo comando)

```bash
git clone <repo> secureid-core && cd secureid-core
docker compose up -d --build
```

En Windows con Docker Desktop y otros laboratorios instalados, se incluye
`compose.local.yaml` para publicar **solo en localhost** los puertos 443 y 18025,
sin pisar Mailpit en 8025 ni los servicios de Phishing Forge:

```bash
docker compose -f compose.yaml -f compose.local.yaml up -d --build
docker compose -f compose.yaml -f compose.local.yaml ps
```

Antes del primer arranque conviene fijar la IP de la VM en el certificado y como origen público
(`TLS_SANS=…,<ip-vm>` y `PUBLIC_BASE_URL=https://<ip-vm>` en `.env`, ver `docs/security-hardening/01-tls-network.md`).
Sin `.env` también funciona (certificado para `localhost`). En el primer arranque el servicio `init` genera la clave RSA-3072 del JWT, la clave AES-256 de MFA y
contraseñas aleatorias de PostgreSQL/Redis, la clave Ed25519 de los checkpoints del audit y una **CA de laboratorio + certificado TLS**
en volúmenes Docker; el entrypoint las exporta como **variables de entorno** de la app. Solo el proxy nginx publica puertos (443/80).
Para personalizar (puerto, red permitida, horario ABAC…) copie `.env.example` a `.env`.

```bash
docker compose ps                                  # init/migrate: exited (0); db, redis, app: healthy
docker compose exec proxy cat /etc/nginx/tls/ca.crt > secureid-lab-ca.crt   # CA del laboratorio (ver docs/security-hardening/01-tls-network.md)
curl -s --cacert secureid-lab-ca.crt https://localhost/health/ready   # {"status":"ready","checks":{...: true}}
# Credenciales SINTÉTICAS generadas al primer arranque (una por rol + empleados extra):
docker compose run --rm --no-deps --entrypoint cat migrate /run/secureid-admin/demo_credentials.txt
```

| URL | Uso |
|---|---|
| `https://<IP-VM>/docs` | Swagger UI (OpenAPI). HTTP (puerto 80) redirige a HTTPS |
| `http://127.0.0.1:8025` | Mailpit: buzón donde llegan los correos de restablecimiento (solo desde la VM) |

**Advertencia:** `docker compose down -v` borra datos **y** secretos; **NO lo ejecute para actualizar**
ni para probar los cambios de audit. Para parar sin borrar volúmenes:
`docker compose -f compose.yaml -f compose.local.yaml stop`.

## 3. Uso rápido

```bash
B=https://localhost; export CURL_CA_BUNDLE=$PWD/secureid-lab-ca.crt
TOKEN=$(curl -s $B/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ana.finanzas@secureid.lab","password":"<de demo_credentials.txt>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -s $B/api/v1/users/me -H "Authorization: Bearer $TOKEN"
curl -s -X POST $B/api/v1/expenses -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"description":"Taxi aeropuerto","amount":"18.50"}'
```

Cuentas `admin` y `auditor`: la regla **MFA-01** exige MFA para sus acciones. Flujo: login → `POST /api/v1/auth/mfa/enroll`
(escanear `otpauth_uri` con una app TOTP) → `POST /api/v1/auth/mfa/confirm {"code": "..."}` → login de nuevo →
`POST /api/v1/auth/mfa/verify {"mfa_token": "...", "code": "..."}`.
Además, por **ABAC-02** solo funcionan desde las redes de `ADMIN_ALLOWED_NETWORKS` (por defecto, solo la propia VM;
añada la IP de su estación de gestión, p. ej. `ADMIN_ALLOWED_NETWORKS=172.30.10.1/32,192.168.50.23/32`).

## 4. Pruebas

```bash
# Suite completa dentro de contenedores (BD aislada `secureid_test`; no toca los datos del despliegue)
docker compose --profile test run --rm tests            # argumentos extra: … run --rm tests test -k audit

# Verificación integral del despliegue en marcha (servicios, TLS, aislamiento de red, hardening, smoke E2E)
sudo python3 scripts/verify_deployment.py                     # root: añade la sonda de "host LAN" con netns
sudo python3 scripts/verify_deployment.py --privileged-checks # además MFA admin/auditor + integridad del audit (modifica estado)

# Solo smoke test E2E (librería estándar de Python)
python3 scripts/smoke_test.py --base-url https://localhost --cacert secureid-lab-ca.crt
```

Desarrollo sin Docker (PostgreSQL 16 y Redis 7 instalados localmente):
```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt
./scripts/dev_stack.sh up      # BD/Redis locales con la misma separación de roles; migra
./scripts/dev_stack.sh test    # pytest sobre secureid_test
./scripts/dev_stack.sh serve   # uvicorn en 127.0.0.1:8000
```

| Carpeta | Qué cubre |
|---|---|
| `tests/unit` | PDP (matriz completa 4 roles × 18 acciones, bordes horarios, IP, MFA), JWT, Argon2id, AES-GCM, XFF, registro de rutas |
| `tests/integration` | Registro, login, refresh, MFA, reset, gastos, auditoría |
| `tests/security` | IDOR, escalada vertical, ataques JWT, rate limit/lockout, reset, ABAC, sesiones, inmutabilidad del log |

## 5. Estructura

```
app/
  api/          routers FastAPI (sin lógica de autorización)
  auth/         Argon2id, JWT RS256, TOTP, AES-GCM, rate limiter Redis
  policies/     model.py (RBAC formal) · pdp.py (decisión pura) · registry.py (ruta → acción)
  middleware/   pep.py (PEP), ratelimit.py, cabeceras y contexto (IP confiable, request-id)
  services/     lógica de negocio + scoping.py (decisión → predicado SQL)
  audit/        log encadenado por hash, escritura en transacción propia
  models/ schemas/ db/ core/
migrations/     Alembic (incluye trigger de inmutabilidad y GRANTs mínimos)
docker/         init de roles PostgreSQL
scripts/        entrypoint, generación de secretos, seed, smoke test, dev stack, generador de docs
tests/          unit · integration · security
docs/           fases 1–4
```

## 6. Decisiones clave
- **PEP real**: middleware ASGI que resuelve la ruta *antes* del router. Rutas sin política ⇒ la app no arranca; en runtime ⇒ 403.
- **Anti-IDOR en SQL**: el PDP devuelve un alcance (`own`/`department`/`any`) que el servicio convierte en `WHERE … AND owner_id = :uid`.
- **Rol desde la BD** en cada petición; revocación inmediata por `tokens_valid_after`.
- **Refresh rotation** con detección de reuso por familia.
- **IP del cliente**: `X-Forwarded-For` ignorado salvo desde `TRUSTED_PROXIES`; uvicorn arranca con `--no-proxy-headers`.
- **FastAPI fijado en 0.136.x**: desde 0.137 las rutas incluidas se registran de forma perezosa (`_IncludedRouter`) y el PEP
  ya no podría resolverlas antes del router; el arranque fallaría de forma segura (fail-fast) si alguien actualiza sin adaptar el PEP.

## 7. Perfiles de despliegue
| Perfil | Uso | Cómo |
|---|---|---|
| `lab` (defecto) | Evaluación y demo: cuentas sintéticas, Swagger | `docker compose up -d --build` |
| `hardened` | Despliegue endurecido: sin cuentas demo (se desactivan si existían), sin Swagger, MFA obligatorio para privilegios, validaciones estrictas. **Primer admin**: `maintenance bootstrap-admin` ([07](docs/security-hardening/07-admin-bootstrap.md)) | `DEPLOYMENT_PROFILE=hardened ENABLE_DOCS=false SEED_DEMO_DATA=false PUBLIC_BASE_URL=https://<host> docker compose up -d` |
| HTTP dev | Depuración local sin TLS, solo 127.0.0.1:8000 | `docker compose -f compose.yaml -f compose.http-dev.yaml up -d` |

## 8. Seguridad: hardening y riesgos residuales
Informe completo: [`docs/security-hardening/README.md`](docs/security-hardening/README.md) (línea base, hallazgos, correcciones,
evidencias reales y riesgos residuales).

### Operación (1.2.0)
```bash
docker compose --profile maintenance run --rm maintenance status                       # estado del ancla
docker compose --profile maintenance run --rm maintenance backup-anchor --operator X --ticket Y
docker compose --profile maintenance run --rm maintenance restore-anchor <backup> --operator X --ticket Y [--confirm]
docker compose --profile maintenance run --rm maintenance bootstrap-admin --operator X --ticket Y --email E [--confirm]
```
`/health/ready` devuelve 503 con `audit_reason` si el escritor del audit no puede persistir (cualquier worker), el volumen
del ancla está lleno/no escribible o ancla y BD discrepan ([08](docs/security-hardening/08-audit-readiness.md)).
Swagger (`lab`) se sirve desde la imagen, sin CDN, con CSP `script-src 'self'`.

