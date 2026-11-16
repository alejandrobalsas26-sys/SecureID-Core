# Política de seguridad de SecureID Core

**Fase 1 — Entregable: documento formal de política de seguridad.**
Versión 1.1 (hardening 2026-11-16) · Ámbito: API SecureID Core y su despliegue Docker Compose · Propietario: equipo SecureID.

## 1. Principios

### 1.1 Menor privilegio
1. Cada rol recibe solo las acciones de la matriz (`access-control-model.md` §3). Todo lo no listado se deniega.
2. El alcance por defecto de datos de negocio es `own`; `dept` y `any` solo cuando la función lo exige.
3. Base de datos: la aplicación usa `secureid_app` (DML sobre tablas de negocio; `INSERT, SELECT` sobre `audit_log`).
   El rol `secureid_owner` (DDL) solo lo usa el contenedor de migraciones.
4. Contenedores: usuario no-root, sistema de archivos de solo lectura salvo `/tmp`, `cap_drop: ALL`,
   `no-new-privileges`. PostgreSQL y Redis no publican puertos.
5. Los tokens transportan identidad, no privilegios: el rol se lee de la BD en cada petición.

### 1.2 Separación de funciones (SoD)
| Conflicto | Control |
|---|---|
| Quien solicita un gasto no lo aprueba | `expense:review` con obligación `exclude_own` (predicado SQL) |
| Quien administra identidades no revisa su propio rastro | `admin` no tiene `audit:*` |
| Quien audita no administra | `auditor` no tiene `user:*` ni mutaciones de negocio |
| Un admin no se auto-modifica | `user:update` con `exclude_self` |
| Quien opera la app no altera el log | GRANT sin UPDATE/DELETE + trigger + hash-chain |

## 2. Ciclo de vida de cuentas

```mermaid
stateDiagram-v2
    [*] --> Activa: registro (employee, sin depto)
    Activa --> Activa: admin asigna depto/rol
    Activa --> Bloqueada: 5 fallos consecutivos
    Bloqueada --> Activa: expira (15 min) / admin unlock / reset de contraseña
    Activa --> Desactivada: admin is_active=false
    Desactivada --> Activa: admin is_active=true
    Desactivada --> [*]
```

### 2.1 Registro
- Endpoint público `POST /api/v1/auth/register`. Campos permitidos: `email`, `full_name`, `password` (`extra=forbid`).
- Rol asignado: `employee`. Departamento: ninguno hasta que un admin lo asigne.
- Contraseña: 12–128 caracteres, distinta del email, fuera de la lista de contraseñas comunes.
- Respuesta **uniforme**: siempre `202` con el mismo cuerpo, exista o no el email. Argon2 se calcula en ambos
  casos y ambos envían un correo en segundo plano ("Cuenta creada" / "Intento de registro" al dueño real).
  Login, reset y registro **no** enumeran.
- Almacenamiento: Argon2id (m=65536 KiB, t=3, p=2, salt aleatoria de 16 B por hash). Rehash automático si cambian parámetros.

### 2.2 Autenticación y MFA
- Login con email + contraseña. Mensaje de error único para usuario inexistente / contraseña incorrecta /
  cuenta desactivada / bloqueada (`401 Credenciales inválidas`); se calcula un hash señuelo para igualar tiempos.
- MFA TOTP (RFC 6238, SHA-1, 6 dígitos, 30 s, ventana ±1). El secreto se cifra con AES-256-GCM,
  clave `MFA_ENCRYPTION_KEY`, AAD = `user_id` (un secreto copiado a otra fila no descifra).
- Enrolamiento en dos pasos: `enroll` (genera secreto pendiente) → `confirm` (exige un código válido). Hasta confirmar, MFA no está activo.
- Anti-replay: un time-step TOTP solo se acepta una vez por usuario (Redis `SET NX`, TTL 90 s).
- MFA obligatorio para acciones de `admin` y `auditor` (regla MFA-01).

### 2.3 Sesiones y caducidad
| Artefacto | Vida | Almacenamiento | Validación |
|---|---|---|---|
| Access token (JWT RS256) | 15 min | Memoria del cliente (`Authorization: Bearer`) | `alg` fijo RS256, firma, `iss`, `aud`, `exp`, `iat`, `typ=access`, `sub`, `jti`; `iat ≥ tokens_valid_after` |
| Refresh token (JWT RS256) | 7 días | Cookie `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth` | Igual + `typ=refresh` + fila en `refresh_tokens` no usada ni revocada |
| MFA challenge (JWT RS256) | 5 min | Respuesta del login | `typ=mfa`; no sirve como access token |

- **Rotación**: cada `/auth/refresh` marca el refresh como usado y emite uno nuevo de la misma familia.
- **Detección de reuso**: presentar un refresh ya usado revoca toda la familia y registra `auth.refresh_reuse_detected`.
- **Fijación de sesión**: no existe identificador de sesión pre-autenticación; cada login crea una familia nueva.
- `Secure` activo por defecto: todo el tráfico pasa por el proxy TLS. Solo `compose.http-dev.yaml` (127.0.0.1) lo desactiva.
- **CSRF**: `/auth/refresh` y `/auth/logout` (autenticados por cookie) exigen `Origin` ∈ {`PUBLIC_BASE_URL`, `CSRF_TRUSTED_ORIGINS`}
  y rechazan `Sec-Fetch-Site: cross-site`. Los endpoints con Bearer no tienen superficie CSRF.
- Dos refresh concurrentes con el mismo token: gana uno y la familia se revoca (detección estricta de reuso).

### 2.4 Restablecimiento de contraseña
1. `POST /auth/reset-password {email}` → siempre `202` con el mismo cuerpo (no enumera).
2. Si la cuenta existe y está activa: token aleatorio de 256 bits (`secrets.token_urlsafe(32)`), se guarda **solo su SHA-256**,
   caduca en 15 min, uso único; se invalidan los tokens de reset previos del usuario.
3. Entrega por SMTP (Mailpit en el laboratorio). El token nunca se escribe en logs ni en la respuesta HTTP.
4. `POST /auth/reset-password/confirm {token, new_password}` → valida política, guarda nuevo hash,
   `tokens_valid_after = now()`, revoca todos los refresh tokens, desbloquea la cuenta.
5. Ambos endpoints: máximo 5 peticiones/min por IP y por email.

### 2.5 Bloqueo y rate limiting
- **Lockout**: 5 fallos consecutivos ⇒ `locked_until = now + 15 min` (persistente en BD; sobrevive a reinicios de Redis).
  El contador se reinicia con un login exitoso.
- **Rate limit**: `/login`, `/reset-password`, `/reset-password/confirm`, `/mfa/verify`: 5 peticiones/60 s
  (ventana deslizante en Redis) **por IP y por identidad** por separado; respuesta `429` + `Retry-After`.
- Si Redis no responde, estos endpoints fallan cerrados (`503`).

### 2.6 Revocación de acceso
| Disparador | Efecto inmediato |
|---|---|
| Logout | Revoca la familia del refresh actual |
| Logout-all (usuario) / revoke-sessions (admin) | `tokens_valid_after = now()` + revoca todos los refresh ⇒ access tokens vigentes dejan de valer en la siguiente petición |
| Cambio o reset de contraseña | Igual que logout-all |
| Desactivación (`is_active=false`) | PEP rechaza todas las peticiones; refresh rechazado |
| Cambio de rol por admin | Efecto inmediato (rol leído de BD) + `tokens_valid_after = now()` |

## 3. Auditoría
- Eventos obligatorios: `auth.login_success`, `auth.login_failed`, `auth.account_locked`, `auth.mfa_*`,
  `auth.refresh_*`, `auth.password_reset_*`, `authz.allowed`, `authz.denied`, `authz.privilege_escalation_attempt`,
  `authz.idor_attempt`, `admin.user_updated`, `admin.sessions_revoked`, `expense.*`, `auth.rate_limited`.
- Campos: momento, tipo, resultado, actor (id, email, rol), IP, método, ruta, acción, recurso, motivo/regla, request-id.
- Prohibido registrar: contraseñas, tokens, secretos o códigos TOTP, hashes, cabecera `Authorization`, cookies.
- Inmutabilidad: GRANT `INSERT, SELECT` + trigger `BEFORE UPDATE OR DELETE OR TRUNCATE` + hash-chain + **checkpoints Ed25519**
  + **ancla externa** (`docs/security-hardening/03-audit-checkpoints.md`), todo verificable en `/audit/verify`.
- **Fiabilidad (fail-closed)**: ninguna acción permitida ni éxito de seguridad se confirma sin su evento (503 si el log no
  está disponible). Denegaciones y revocaciones nunca se bloquean; su pérdida se reporta (`docs/security-hardening/02-audit-reliability.md`).
- Retención: indefinida en el laboratorio. Solo `auditor` consulta.

## 4. Gestión de secretos
- Ningún secreto en código, imagen o repositorio (`.gitignore` cubre `.env*`, `secrets/`, `*.pem`).
- Primer arranque: contenedor `init` genera RSA-3072, clave AES-256, passwords de BD/Redis aleatorias (≥ 32 B) en el volumen `secrets`.
- Rotación de la clave JWT: reemplazar el par en el volumen y reiniciar ⇒ invalida todas las sesiones (documentado como procedimiento de emergencia).

## 5. Manejo de errores y exposición
- Respuestas de error genéricas; sin trazas, versiones ni SQL. `server` header suprimido.
- Cabeceras: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store` en `/auth/*`, `Content-Security-Policy` restrictiva fuera de `/docs`.
- Swagger UI (`/docs`) habilitado en el laboratorio (`ENABLE_DOCS=true`) para facilitar la auditoría cruzada.

## 6. Excepciones y supuestos documentados
| ID | Supuesto | Motivo |
|---|---|---|
| SUP-01 | TLS con CA propia del laboratorio (nginx). Los clientes deben confiar explícitamente en la CA | Procedimiento en `01-tls-network.md`; en producción, CA pública |
| SUP-02 | ABAC-01 aplica todos los días por defecto | El enunciado solo fija 7:00–18:00; días configurables |
| SUP-03 | Mailpit simula el canal de correo | No hay servidor SMTP en el laboratorio |
| SUP-04 | (Retirado) El registro ya no enumera emails: respuesta uniforme 202 | Hardening HV-04 |
| SUP-05 | Perfil `lab` siembra cuentas sintéticas; perfil `hardened` las desactiva y exige TLS, sin Swagger | `DEPLOYMENT_PROFILE` |
