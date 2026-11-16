# Presentación ejecutiva de defensa (15 min) + guion de demo en vivo

## 1. Agenda

| Min | Bloque | Contenido | Quién (sugerido) |
|---|---|---|---|
| 0:00–1:00 | Introducción | Problema, alcance, stack (FastAPI, PostgreSQL, Redis, Docker Compose) | Est. 4 |
| 1:00–3:00 | Arquitectura | Diagrama de componentes y límites de confianza; redes `frontend`/`backend` | Est. 3 |
| 3:00–5:00 | AuthN | Argon2id, TOTP cifrado (AES-GCM + AAD), RS256 15 m / 7 d, cookie HttpOnly, rotación con detección de reuso | Est. 1 |
| 5:00–7:30 | AuthZ | Matriz 4 roles, PDP puro vs PEP middleware, registro deny-by-default, predicados SQL, ABAC-01/02, MFA-01 | Est. 2 |
| 7:30–9:00 | Despliegue en vivo | `docker compose up -d --build` desde cero | Est. 4 |
| 9:00–12:30 | Demostraciones de seguridad | Script §3 | Todos |
| 12:30–14:00 | Hallazgos del auditor y fixes | Tabla de `remediation-workflow.md` §5 + demo del fix (si hay hallazgos) | Est. 3 |
| 14:00–15:00 | Conclusiones | Riesgos residuales (TLS, truncado de cola del log), lecciones | Est. 1 |

Mensajes clave:
1. **Las decisiones de acceso viven en un solo lugar (PDP)** y se aplican antes del endpoint (PEP). Ninguna ruta puede existir sin política: la app no arranca.
2. **IDOR se cierra en la consulta**, no con un `if`: `WHERE id = :id AND owner_id = :uid`.
3. **El token no da privilegios**: el rol se lee de la BD en cada request; un cambio de rol o desactivación es inmediato.
4. **El log es a prueba de manipulación**: GRANT + trigger + hash-chain verificable por el auditor.

## 2. Preparación (antes de entrar)
```bash
# En la VM (Ubuntu 22.04), dentro del repo:
docker compose down -v                 # estado limpio (borra volúmenes: datos y secretos)
docker compose pull db redis mailpit   # precarga imágenes (evita depender de la red en vivo)
docker compose build                   # precompila la imagen de la app
```
Tener abiertos: terminal, Swagger (`https://<ip>/docs`, CA del laboratorio importada en el navegador), Mailpit (`http://127.0.0.1:8025`), Burp con las pestañas de `burp-templates.md`, app TOTP en el teléfono.

## 3. Guion de demo (comandos y salida esperada)

Variables de shell para el guion:
```bash
B=https://localhost
docker compose up -d --build
docker compose ps               # init/migrate: Exited (0) · db/redis/app/proxy: healthy · mailpit: running
docker compose exec proxy cat /etc/nginx/tls/ca.crt > ca.crt && export CURL_CA_BUNDLE=$PWD/ca.crt
curl -s $B/health/ready         # {"status":"ready","checks":{"database":true,"redis":true,"audit_writer":true}}
curl -sI http://localhost/ | head -2   # 301 → https (no hay HTTP en claro)
sudo python3 scripts/verify_deployment.py   # opcional en vivo: 30+ comprobaciones reales, incl. aislamiento de red
docker compose run --rm --no-deps --entrypoint cat migrate /run/secureid-admin/demo_credentials.txt
```

| # | Demostración | Comando | Esperado |
|---|---|---|---|
| D1 | Login empleado | `ANA=$(curl -s $B/api/v1/auth/login -H 'Content-Type: application/json' -d '{"email":"ana.finanzas@secureid.lab","password":"<pw>"}' \| jq -r .access_token)` | Token RS256 (mostrar header en jwt.io sin pegar el token completo en público) |
| D2 | Crear gasto propio | `curl -s -X POST $B/api/v1/expenses -H "Authorization: Bearer $ANA" -H 'Content-Type: application/json' -d '{"description":"Taxi","amount":"12.50"}'` | `201` con `owner_id` = Ana |
| D3 | IDOR | Beto (otro token) → `GET /api/v1/expenses/<id_ana>` | `404` + evento `authz.idor_attempt` |
| D4 | Escalada vertical | Ana → `GET /api/v1/admin/users` | `403 Permisos insuficientes` + `authz.privilege_escalation_attempt` |
| D5 | JWT alterado | Editar `sub` en Burp (JWT Editor) | `401` |
| D6 | SoD | Gerente aprueba su propio gasto | `403 … separación de funciones` |
| D7 | Rate limit | 6 logins fallidos | 6º → `429` con `Retry-After` |
| D8 | MFA-01 | Admin sin MFA → `/admin/users` | `403 … autenticación multifactor`; enrolar (`/mfa/enroll` → app TOTP → `/mfa/confirm`), re-login con código → `200` |
| D9 | ABAC-02 | Mismo admin con MFA desde otro equipo de la LAN, con y sin `X-Forwarded-For: 172.30.10.1` | `403 Acceso no permitido desde esta dirección IP` en ambos casos |
| D10 | ABAC-01 | Recrear `app` con una franja estrecha (bloque siguiente) y crear un gasto | `403 … fuera del horario laboral` (restaurar después) |
| D11 | Auditor | Auditor con MFA → `GET /api/v1/audit/events?event_type=authz.idor_attempt` y `/audit/verify` | Lista los intentos de D3/D4; `{"valid": true}` |
| D12 | Inmutabilidad | `docker compose exec db psql -U postgres -d secureid -c "DELETE FROM audit_log"` | `ERROR: audit_log es inmutable…` |
| D13 | Truncado detectado | Como superusuario: `ALTER TABLE audit_log DISABLE TRIGGER USER; DELETE FROM audit_log WHERE id > (SELECT max(id)-12 FROM audit_log); ALTER TABLE audit_log ENABLE TRIGGER USER;` → auditor `GET /audit/verify` | `valid: false … (truncado)` gracias a checkpoints Ed25519 + ancla externa. **Destructivo: solo en un despliegue de demo** |
| D14 | Fail-closed del audit | `docker compose stop db` → `GET /api/v1/users/me` con token válido → `docker compose start db` | `503` (nada se ejecuta sin rastro); tras `start`, vuelve a `200` |

Para D10, forma reproducible:
```bash
ABAC_WORK_START=00:00 ABAC_WORK_END=00:01 docker compose up -d app   # recrea solo app con la regla estrecha
# … demostrar 403 …
docker compose up -d app                                            # vuelve a los valores por defecto
```

## 4. Recuperación ante fallos en vivo
| Síntoma | Causa probable | Acción |
|---|---|---|
| `pull access denied` / sin red | Imágenes no precargadas | Haber ejecutado `docker compose pull` antes; si no, tethering |
| `app` en `unhealthy` | `migrate` falló o BD no lista | `docker compose logs migrate app` → `docker compose up -d` de nuevo |
| `port is already allocated` | Otro servicio en 443/80 | `HTTPS_PORT=8443 HTTP_PORT=8080 docker compose up -d` |
| `429` inesperado en la demo | Ventana de rate limit consumida | Esperar 60 s o usar otra IP/cuenta; explicar que es el control funcionando |
| `401` tras un rato | Access token de 15 min expiró | `POST /api/v1/auth/refresh` o nuevo login |
| Código TOTP rechazado | Reuso del mismo código (anti-replay) o reloj desfasado | Esperar el siguiente código; `timedatectl` en la VM |
| Admin/auditor `403 IP` | Origen fuera de `ADMIN_ALLOWED_NETWORKS` | Desde la VM funciona por defecto (`172.30.10.1/32`); para una laptop añada su IP `/32` en `.env` y `docker compose up -d app` |
| `curl: (60) SSL certificate problem` | CA del laboratorio no confiada | `--cacert ca.crt` o instalar la CA (`docs/security-hardening/01-tls-network.md`) |
| Navegador: `refresh` → 403 "Origen no permitido" | `PUBLIC_BASE_URL` no coincide con la URL usada | `PUBLIC_BASE_URL=https://<ip-vm>` en `.env` y recrear `app` |
| `503 … (auditoría)` | El escritor del audit no puede persistir (fail-closed) | `docker compose logs app \| grep audit_write_failed`; revisar `db` |
| Gasto `403 horario` fuera de clase | ABAC-01 activo | Mostrarlo como demo; o `ABAC_WORK_START=00:00 ABAC_WORK_END=23:59` explícito |
| Necesito estado limpio | — | `docker compose down -v && docker compose up -d --build` (regenera secretos y credenciales) |
