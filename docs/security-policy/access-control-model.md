# Modelo de control de acceso: matriz, RBAC formal y reglas ABAC

**Fase 1 — Entregables: matriz de control de acceso (4 roles) + especificación RBAC con ≥ 2 reglas ABAC.**
Implementación: `app/policies/model.py` (permisos), `app/policies/pdp.py` (decisión), `app/policies/registry.py` (ruta → acción).
Este documento y el código deben coincidir; `tests/unit/test_pdp.py::test_policy_matrix_cell` verifica la matriz celda por celda (72 combinaciones rol × acción).

## 1. Roles

| Rol | Propósito | Justificación de mínimo privilegio |
|---|---|---|
| `admin` | Administración de identidades (usuarios, roles, departamentos, sesiones) | **No** accede a datos de negocio (gastos) ni al audit log: un admin comprometido no puede borrar ni leer su rastro |
| `manager` | Aprueba/rechaza gastos de **su** departamento | No puede aprobar los suyos (separación de funciones) |
| `employee` | Gestiona **sus propios** gastos | Alcance `own` impuesto en SQL |
| `auditor` | Supervisión de cumplimiento: lectura del audit log y de gastos | Solo lectura; no modifica nada de negocio ni identidades |

Registro público (`/auth/register`) crea **siempre** `employee` sin departamento. El rol nunca se acepta del cliente.

## 2. Recursos y acciones

| Recurso | Acciones |
|---|---|
| `profile` (cuenta propia) | `profile:read`, `profile:update`, `password:change`, `mfa:manage`, `session:revoke` |
| `department` | `department:read`, `department:create` |
| `expense` (solicitud de gasto) | `expense:create`, `expense:read`, `expense:update`, `expense:delete`, `expense:review` (aprobar/rechazar) |
| `user` (gestión de identidades) | `user:read`, `user:update`, `user:revoke_sessions`, `user:unlock` |
| `audit` | `audit:read`, `audit:verify` |

## 3. Matriz de control de acceso

Leyenda de alcance: **self** = solo su propia cuenta · **own** = filas con `owner_id = sujeto` · **dept** = filas con
`department_id = depto del sujeto` · **any** = todas · **—** = denegado (deny-by-default).
Sufijos: `¬own` = excluye las propias (`owner_id <> sujeto`) · `¬self` = excluye su propia cuenta.

| Recurso · Acción | admin | manager | employee | auditor | Reglas dinámicas |
|---|---|---|---|---|---|
| profile:read | self | self | self | self | — |
| profile:update (solo `full_name`) | self | self | self | self | — |
| password:change | self | self | self | self | — |
| mfa:manage | self | self | self | self | — |
| session:revoke (logout-all) | self | self | self | self | — |
| department:read | any | any | any | any | — |
| department:create | any | — | — | — | ABAC-01, ABAC-02, MFA-01 |
| expense:create | — | own | own | — | ABAC-01 |
| expense:read | — | dept | own | any | — |
| expense:update (si `submitted`) | — | own | own | — | ABAC-01 |
| expense:delete (si `submitted`) | — | own | own | — | ABAC-01 |
| expense:review (aprobar/rechazar) | — | dept ¬own | — | — | ABAC-01 |
| user:read | any | — | — | — | ABAC-02, MFA-01 |
| user:update (rol, depto, activo) | any ¬self | — | — | — | ABAC-01, ABAC-02, MFA-01 |
| user:revoke_sessions | any | — | — | — | ABAC-02, MFA-01 |
| user:unlock | any | — | — | — | ABAC-02, MFA-01 |
| audit:read | — | — | — | any | ABAC-02, MFA-01 |
| audit:verify | — | — | — | any | ABAC-02, MFA-01 |

Decisiones deliberadas:
- `user:revoke_sessions` y `user:unlock` **no** llevan ABAC-01: la respuesta a incidentes debe funcionar 24/7.
- Las lecturas de gastos no llevan ABAC-01 (consultar no altera el estado).
- `admin` tiene `user:update ¬self`: no puede auto-cambiarse el rol ni desactivarse (evita auto-escalada y bloqueo total).

## 4. Especificación formal RBAC

```
U  = conjunto de usuarios          R = {admin, manager, employee, auditor}
A  = conjunto de acciones (tabla §2)
S  = {self, own, dept, any}        O = {exclude_own, exclude_self}
UA ⊆ U × R          con |{r : (u,r) ∈ UA}| = 1   (un rol por usuario)
PA : R × A → (S × 2^O) ∪ {⊥}       (tabla §3; ⊥ = sin permiso)

permit_rbac(u, a) ⇔ PA(role(u), a) ≠ ⊥
```

## 5. Reglas dinámicas (ABAC)

Sea `env = ⟨now_utc, client_ip, amr⟩` el contexto de la petición, calculado por el PEP.

### ABAC-01 — Franja horaria laboral
| Campo | Valor |
|---|---|
| Condición | `ABAC_WORK_START ≤ hora_local(now_utc, ABAC_TIMEZONE) < ABAC_WORK_END` y `día ∈ ABAC_WORK_DAYS` |
| Valores por defecto | `07:00 ≤ h < 18:00`, `America/Panama` (UTC−5, sin horario de verano), todos los días |
| Recurso afectado | `expense`, `user`, `department` |
| Acción restringida | Mutaciones: `expense:create/update/delete/review`, `user:update`, `department:create` |
| Fuente de la hora | Reloj del servidor (UTC) convertido con `zoneinfo`. **Nunca** cabeceras del cliente (`Date`, etc.) |
| Fallo | 403 `{"detail":"Acción no permitida fuera del horario laboral"}` + evento `authz.denied` con `rule=ABAC-01` |

`18:00:00` exacto ya está fuera (intervalo semiabierto). La zona se configura de forma explícita; si es inválida la app no arranca.

### ABAC-02 — Lista blanca de IP de origen
| Campo | Valor |
|---|---|
| Condición | `client_ip ∈ ADMIN_ALLOWED_NETWORKS` (lista CIDR, IPv4/IPv6) |
| Valor por defecto | App: `127.0.0.1/32,::1/128`. Compose: `172.30.10.1/32` (gateway del bridge `frontend` = la propia VM). Se rechazan al arrancar prefijos > /24 (IPv4) o > /64 (IPv6) salvo `ALLOW_BROAD_ADMIN_NETWORKS=true`. La LAN queda fuera salvo que se añada la red de gestión |
| Recurso afectado | `user`, `department` (creación), `audit` |
| Acción restringida | Todas las acciones administrativas y de auditoría (§3) |
| Determinación de `client_ip` | Dirección del peer TCP. `X-Forwarded-For` solo se considera si el peer ∈ `TRUSTED_PROXIES` (en compose: únicamente la IP fija del nginx, `172.30.20.10/32`). nginx **sobrescribe** XFF con la IP real del cliente, por lo que la cadena del cliente nunca llega a la app |
| Fallo | 403 + `authz.denied`, `rule=ABAC-02` |

### MFA-01 — MFA obligatorio para acciones privilegiadas (regla adicional)
| Campo | Valor |
|---|---|
| Condición | `"mfa" ∈ amr` del access token |
| Recurso / acción | Todas las acciones exclusivas de `admin` o `auditor` |
| Configuración | `REQUIRE_MFA_FOR_PRIVILEGED=true` (por defecto) |
| Fallo | 403 `{"detail":"Esta acción requiere autenticación multifactor"}` |

### Función de decisión
```
decide(u, a, env) =
    DENY("unknown_action")         si a ∉ A
    DENY("rbac")                   si PA(role(u), a) = ⊥
    DENY("ABAC-01")                si a ∈ BH  ∧ ¬in_hours(env.now)
    DENY("ABAC-02")                si a ∈ IPR ∧ env.ip ∉ ALLOW
    DENY("MFA-01")                 si a ∈ PRIV ∧ "mfa" ∉ env.amr
    PERMIT(scope, obligations)     en otro caso  (PA(role(u), a))
```
Orden fijo y primera denegación gana. Cualquier excepción dentro del PDP ⇒ DENY (fail-closed).

## 6. Aplicación a nivel de objeto (anti-IDOR)

El PDP no consulta la BD; emite el alcance y el servicio lo convierte en predicado SQL:

| scope / obligación | Predicado añadido |
|---|---|
| own | `AND owner_id = :subject_id` |
| dept | `AND department_id = :subject_department_id` |
| any | — |
| exclude_own | `AND owner_id <> :subject_id` |
| exclude_self | `AND id <> :subject_id` |
| (estado) | `AND status = 'submitted'` en update/delete/review |

Ejemplo real (`app/services/expense_service.py`):
```sql
UPDATE expenses SET status='approved', reviewed_by=:uid, reviewed_at=now()
 WHERE id = :id AND department_id = :dept AND owner_id <> :uid AND status = 'submitted'
```
Si afecta 0 filas ⇒ 404 genérico. Si el objeto existe pero estaba fuera de alcance ⇒ evento `authz.idor_attempt`.

## 7. Endpoints
La tabla completa endpoint → rol → reglas se genera desde el código: `docs/architecture/endpoints.md`
(`python scripts/gen_endpoint_docs.py`). Así la documentación no puede divergir del registro de políticas.
