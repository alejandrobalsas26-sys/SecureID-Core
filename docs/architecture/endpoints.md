# Endpoints de SecureID Core

> Generado por `scripts/gen_endpoint_docs.py` a partir del registro de políticas del PEP. No editar a mano.

| Método | Ruta | Nombre (registro) | Acción | Roles permitidos (alcance) | Reglas dinámicas | Notas |
|---|---|---|---|---|---|---|
| GET | `/health/live` | `health:live` | — | **PÚBLICO** | — | Liveness |
| GET | `/health/ready` | `health:ready` | — | **PÚBLICO** | — | Readiness: BD + Redis |
| POST | `/api/v1/auth/register` | `auth:register` | — | **PÚBLICO** | rate limit: register | Crea siempre rol employee |
| POST | `/api/v1/auth/login` | `auth:login` | — | **PÚBLICO** | rate limit: login | 5/min por IP y por email; lockout |
| POST | `/api/v1/auth/mfa/verify` | `auth:mfa_verify` | — | **PÚBLICO** | rate limit: mfa | Requiere mfa_token (JWT typ=mfa) |
| POST | `/api/v1/auth/refresh` | `auth:refresh` | — | **PÚBLICO** | — | Cookie refresh HttpOnly; rotación; Origin verificado |
| POST | `/api/v1/auth/logout` | `auth:logout` | — | **PÚBLICO** | — | Revoca la familia del refresh; Origin verificado |
| POST | `/api/v1/auth/logout-all` | `auth:logout_all` | `session:revoke` | admin (self), manager (self), employee (self), auditor (self) | — | Todos los roles · revoca todas las sesiones propias |
| POST | `/api/v1/auth/reset-password` | `auth:reset_request` | — | **PÚBLICO** | rate limit: reset | Siempre 202; 5/min por IP y por email |
| POST | `/api/v1/auth/reset-password/confirm` | `auth:reset_confirm` | — | **PÚBLICO** | rate limit: reset | Token de un solo uso, 15 min |
| POST | `/api/v1/auth/mfa/enroll` | `auth:mfa_enroll` | `mfa:manage` | admin (self), manager (self), employee (self), auditor (self) | — | Todos los roles · inicia enrolamiento TOTP |
| POST | `/api/v1/auth/mfa/confirm` | `auth:mfa_confirm` | `mfa:manage` | admin (self), manager (self), employee (self), auditor (self) | — | Todos los roles · confirma TOTP y activa MFA |
| GET | `/api/v1/users/me` | `users:me` | `profile:read` | admin (self), manager (self), employee (self), auditor (self) | — | Todos los roles · scope self |
| PATCH | `/api/v1/users/me` | `users:me_update` | `profile:update` | admin (self), manager (self), employee (self), auditor (self) | — | Todos los roles · solo full_name (extra=forbid) |
| POST | `/api/v1/users/me/password` | `users:password_change` | `password:change` | admin (self), manager (self), employee (self), auditor (self) | — | Todos los roles · revoca todas las sesiones |
| GET | `/api/v1/departments` | `departments:list` | `department:read` | admin (any), manager (any), employee (any), auditor (any) | — | Todos los roles |
| POST | `/api/v1/expenses` | `expenses:create` | `expense:create` | manager (own), employee (own) | ABAC-01 | manager, employee · own · ABAC-01 |
| GET | `/api/v1/expenses` | `expenses:list` | `expense:read` | manager (dept), employee (own), auditor (any) | — | employee: own · manager: dept · auditor: any |
| GET | `/api/v1/expenses/{expense_id}` | `expenses:get` | `expense:read` | manager (dept), employee (own), auditor (any) | — | employee: own · manager: dept · auditor: any |
| PATCH | `/api/v1/expenses/{expense_id}` | `expenses:update` | `expense:update` | manager (own), employee (own) | ABAC-01 | manager, employee · own · status=submitted · ABAC-01 |
| DELETE | `/api/v1/expenses/{expense_id}` | `expenses:delete` | `expense:delete` | manager (own), employee (own) | ABAC-01 | manager, employee · own · status=submitted · ABAC-01 |
| POST | `/api/v1/expenses/{expense_id}/approve` | `expenses:approve` | `expense:review` | manager (dept ¬own) | ABAC-01 | manager · dept ¬own · ABAC-01 |
| POST | `/api/v1/expenses/{expense_id}/reject` | `expenses:reject` | `expense:review` | manager (dept ¬own) | ABAC-01 | manager · dept ¬own · ABAC-01 |
| GET | `/api/v1/admin/users` | `admin:users_list` | `user:read` | admin (any) | ABAC-02, MFA-01 | admin · ABAC-02 · MFA-01 |
| PATCH | `/api/v1/admin/users/{user_id}` | `admin:users_update` | `user:update` | admin (any ¬self) | ABAC-01, ABAC-02, MFA-01 | admin · ¬self · ABAC-01 · ABAC-02 · MFA-01 |
| POST | `/api/v1/admin/users/{user_id}/revoke-sessions` | `admin:users_revoke_sessions` | `user:revoke_sessions` | admin (any) | ABAC-02, MFA-01 | admin · ABAC-02 · MFA-01 (sin ABAC-01: respuesta a incidentes 24/7) |
| POST | `/api/v1/admin/users/{user_id}/unlock` | `admin:users_unlock` | `user:unlock` | admin (any) | ABAC-02, MFA-01 | admin · ABAC-02 · MFA-01 |
| POST | `/api/v1/admin/departments` | `admin:departments_create` | `department:create` | admin (any) | ABAC-01, ABAC-02, MFA-01 | admin · ABAC-01 · ABAC-02 · MFA-01 |
| GET | `/api/v1/audit/events` | `audit:events` | `audit:read` | auditor (any) | ABAC-02, MFA-01 | auditor · ABAC-02 · MFA-01 · solo lectura |
| GET | `/api/v1/audit/verify` | `audit:verify` | `audit:verify` | auditor (any) | ABAC-02, MFA-01 | auditor · hash-chain + checkpoints Ed25519 + ancla externa |

Cualquier ruta no listada aquí es rechazada por el PEP (deny-by-default) y la aplicación no arranca si existe una ruta sin política.
