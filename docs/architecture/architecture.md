# Arquitectura de SecureID Core

**Fase 1 — Entregable: diagrama de arquitectura del sistema.**
Versión 1.1 · Estado: diseño F1 + hardening del 2026-11-16 (proxy TLS, redes segmentadas, checkpoints del audit).
Detalle de red/TLS: `docs/security-hardening/01-tls-network.md`.

## 1. Vista de componentes

```mermaid
flowchart LR
    subgraph EXT["Zona no confiable (red del laboratorio)"]
        C["Cliente<br/>(navegador, Burp, curl)"]
    end

    subgraph HOST["VM Ubuntu 22.04 · Docker Compose"]
        direction LR
        subgraph FRONT["red: frontend (bridge)"]
            subgraph APP["Contenedor app (uvicorn, usuario no-root)"]
                SH["SecurityHeaders MW"]
                RL["RateLimit MW<br/>/login, /reset-password"]
                PEP["PEP MW<br/>(middleware/pep.py)"]
                PDP["PDP<br/>(policies/pdp.py)<br/>RBAC + ABAC + MFA-01"]
                REG["Registro de políticas<br/>(policies/registry.py)"]
                API["Routers FastAPI<br/>auth · users · expenses<br/>admin · audit · health"]
                SVC["Servicios de negocio<br/>(predicados de propiedad SQL)"]
                AUD["Servicio de auditoría<br/>(transacción propia)"]
            end
        end
        subgraph BACK["red: backend (internal: true, sin salida)"]
            DB[("PostgreSQL 16<br/>rol secureid_app<br/>audit_log INSERT-only")]
            R[("Redis 7<br/>contadores, lockout,<br/>anti-replay TOTP")]
            MP["Mailpit<br/>(SMTP lab)"]
        end
        INIT["init (one-shot)<br/>genera secretos"] -.-> VOL[("vol: secrets")]
        VOL -.-> APP
        VOL -.-> DB
        VOL -.-> R
    end

    C -- "HTTPS :443 (nginx TLS, XFF sobrescrito)" --> SH --> RL --> PEP
    PEP <--> PDP
    PEP <--> REG
    PEP --> API --> SVC --> DB
    RL <--> R
    PEP --> AUD --> DB
    SVC --> AUD
    API --> MP
```

Orden real de la pila de middleware (de fuera hacia dentro):
`SecurityHeaders → RequestContext (request-id, IP cliente) → RateLimit → PEP → Router → Endpoint`.

## 2. Responsabilidades

| Componente | Archivo | Responsabilidad | NO hace |
|---|---|---|---|
| PEP | `app/middleware/pep.py` | Resolver ruta, autenticar JWT, cargar sujeto desde BD, pedir decisión al PDP, auditar denegaciones, inyectar `AuthContext` en `request.state` | Decidir políticas |
| PDP | `app/policies/pdp.py` | Evaluar RBAC (rol→permiso→alcance) y reglas ABAC/MFA. Función pura | I/O, BD, HTTP |
| Registro | `app/policies/registry.py` | Mapa explícito `nombre_de_ruta → (acción, público?, reglas)` | — |
| Servicios | `app/services/*.py` | Lógica de negocio; aplican `scope` como `WHERE` | Decidir quién puede |
| Auditoría | `app/audit/service.py` | INSERT encadenado por hash en transacción independiente | UPDATE/DELETE (imposible por GRANT + trigger) |
| Redis | `app/auth/ratelimit.py` | Ventana deslizante por IP y por identidad; lockout; último paso TOTP usado | Ser fuente de verdad (la BD lo es) |

## 3. Límites de confianza (trust boundaries)

| ID | Límite | Control |
|---|---|---|
| TB0 | LAN → proxy nginx | Único servicio publicado (443/80→301). TLS 1.2/1.3, HSTS, `X-Forwarded-For` sobrescrito, cabeceras de reescritura eliminadas, `limit_req` |
| TB1 | proxy → app (red `edge`, internal) | App sin puertos publicados; solo confía en XFF del proxy (`172.30.20.10`). Rate limit, PEP deny-by-default, validación Pydantic `extra=forbid`, verificación de Origin en endpoints con cookie |
| TB2 | app → PostgreSQL | Red `backend` interna, sin puerto publicado; rol de mínimo privilegio; consultas parametrizadas |
| TB3 | app → Redis | Red interna, `requirepass`, sin puerto publicado |
| TB4 | Cabeceras de proxy | `X-Forwarded-For` ignorado salvo que el peer TCP ∈ `TRUSTED_PROXIES` (solo la IP fija del nginx); uvicorn `--no-proxy-headers` |
| TB5 | Secretos | Volúmenes separados: `secrets` (app/db/redis), `secrets-admin` (db/migrate/tests: superusuario, owner, clave de la CA), `tls` (solo proxy), `audit-anchor` (solo app). Archivos 0400/0440 por UID de servicio; nunca en imagen ni git |

## 4. Flujo de autenticación

```mermaid
sequenceDiagram
    autonumber
    participant U as Cliente
    participant RL as RateLimit MW
    participant A as /auth/login
    participant DB as PostgreSQL
    participant R as Redis
    participant AU as audit_log
    U->>RL: POST /api/v1/auth/login {email, password}
    RL->>R: ventana 60 s (IP) y (email) ≤ 5
    alt excede
        RL-->>U: 429 + Retry-After
        RL->>AU: auth.rate_limited
    end
    RL->>A: continúa
    A->>DB: SELECT user WHERE email = :email
    A->>A: Argon2id verify (tiempo constante; hash señuelo si no existe)
    alt fallo
        A->>DB: failed_login_count += 1; si ≥ 5 ⇒ locked_until = now + 15 min
        A->>AU: auth.login_failed / auth.account_locked
        A-->>U: 401 "Credenciales inválidas" (mensaje único)
    else MFA habilitado
        A-->>U: 200 {mfa_required: true, mfa_token (RS256, typ=mfa, 5 min)}
        U->>A: POST /auth/mfa/verify {mfa_token, code}
        A->>R: SETNX último time-step usado (anti-replay)
        A->>AU: auth.mfa_success / auth.mfa_failed
    end
    A->>DB: INSERT refresh_tokens (jti_hash, family_id, exp 7 d)
    A->>AU: auth.login_success
    A-->>U: 200 {access_token (15 min)} + Set-Cookie refresh (HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth)
```

## 5. Flujo de autorización (PEP → PDP)

```mermaid
sequenceDiagram
    autonumber
    participant U as Cliente
    participant P as PEP (middleware)
    participant REG as Registry
    participant PDP as PDP
    participant DB as PostgreSQL
    participant E as Endpoint
    U->>P: GET /api/v1/expenses/42 (Bearer)
    P->>REG: route.name = "expenses:get"
    alt ruta no registrada
        P-->>U: 403 (deny-by-default)
    end
    alt pública
        P->>E: pasa sin sujeto
    end
    P->>P: jwt.decode(alg=RS256 únicamente, iss, aud, exp, typ=access)
    P->>DB: SELECT user (rol, estado, depto, tokens_valid_after)
    P->>PDP: decide(subject, "expense:read", env{ip, now, amr})
    PDP-->>P: Decision(allow, scope=own|department|any, obligations)
    alt deny
        P->>DB: audit authz.denied / authz.privilege_escalation_attempt
        P-->>U: 403
    end
    P->>E: request.state.auth = AuthContext(subject, decision)
    E->>DB: SELECT … WHERE id=:id AND owner_id=:uid   (scope=own)
    alt 0 filas
        E->>DB: audit authz.idor_attempt (si el objeto existe)
        E-->>U: 404
    end
    E-->>U: 200
```

## 6. Modelo de datos

```mermaid
erDiagram
    departments ||--o{ users : "pertenece"
    users ||--o{ expenses : "owner_id"
    departments ||--o{ expenses : "department_id"
    users ||--o{ refresh_tokens : "user_id"
    users ||--o{ password_reset_tokens : "user_id"
    users ||--o{ audit_log : "actor_id (nullable, sin FK)"

    departments {
        uuid id PK
        text name UK
    }
    users {
        uuid id PK
        text email UK "normalizado a minúsculas"
        text full_name
        text password_hash
        text role "admin|manager|employee|auditor"
        uuid department_id FK
        bool is_active
        int failed_login_count
        timestamptz locked_until
        bytea mfa_secret_enc
        bool mfa_enabled
        timestamptz tokens_valid_after
        timestamptz password_changed_at
    }
    expenses {
        uuid id PK
        uuid owner_id FK
        uuid department_id FK
        text description
        numeric amount
        text status "submitted|approved|rejected"
        uuid reviewed_by
        timestamptz reviewed_at
    }
    refresh_tokens {
        uuid id PK
        uuid user_id FK
        text jti_hash UK
        uuid family_id
        timestamptz expires_at
        timestamptz used_at
        timestamptz revoked_at
    }
    password_reset_tokens {
        uuid id PK
        uuid user_id FK
        text token_hash UK
        timestamptz expires_at
        timestamptz used_at
    }
    audit_log {
        bigint id PK
        timestamptz occurred_at
        text event_type
        text outcome
        uuid actor_id
        text actor_email
        text actor_role
        inet source_ip
        text method
        text path
        text action
        text resource_id
        text reason
        jsonb details
        text request_id
        text prev_hash
        text row_hash
    }
```

`audit_log.actor_id` no tiene FK a propósito: el registro debe sobrevivir a cualquier cambio en `users`.

## 7. Topología de despliegue

```mermaid
flowchart TB
    subgraph VM["Ubuntu Server 22.04 LTS"]
        subgraph net_front["frontend (bridge)"]
            proxy["proxy nginx :8443/:8080 → host 443/80"]
        end
        subgraph net_edge["edge (internal: true)"]
            app["app :8000 (sin puertos publicados)"]
        end
        proxy --- app
        subgraph net_back["backend (internal: true)"]
            db["db (postgres:16-alpine)<br/>sin puertos publicados"]
            redis["redis (redis:7-alpine)<br/>sin puertos publicados"]
            mail["mailpit<br/>UI → host 127.0.0.1:8025"]
        end
        init["init (one-shot, restart: no)"]
        app --- db
        app --- redis
        app --- mail
    end
    lab["Equipo auditor (LAN)"] -->|"HTTPS :443"| proxy
```

- `proxy` está en `frontend` + `edge`; `app` en `edge` + `backend`; `db` y `redis` solo en `backend`. `edge` y `backend` son `internal: true` (sin salida ni exposición). Verificado con un host LAN emulado: `docs/security-hardening/evidence/deployment-verification.txt`.
- Mailpit UI se publica solo en `127.0.0.1` del host (el auditor externo no lo ve).
- Orden de arranque: `init` (completed) → `db`/`redis` (healthy) → `migrate` (completed) → `app` (healthy) → `proxy` (healthy).

## 8. Gestión de secretos (primer arranque)

```mermaid
flowchart LR
    S["docker compose up -d --build"] --> I{"¿/secrets/.initialized?"}
    I -- no --> G["init genera:<br/>RSA-3072 jwt_private.pem / jwt_public.pem<br/>mfa_encryption_key (32 B) · audit_signing_key.pem (Ed25519)<br/>db_superuser/owner/app passwords · redis.conf<br/>CA de laboratorio + tls.crt/tls.key (proxy)"]
    I -- sí --> K["reutiliza"]
    G --> E["entrypoint.sh exporta<br/>JWT_PRIVATE_KEY, JWT_PUBLIC_KEY,<br/>MFA_ENCRYPTION_KEY, DATABASE_URL, REDIS_URL"]
    K --> E
    E --> U["uvicorn app.main:create_app"]
```

Precedencia: variable de entorno explícita (`.env`) > archivo generado en el volumen. Así se cumple
literalmente "clave privada como variable de entorno" sin pedir configuración manual al evaluador.
