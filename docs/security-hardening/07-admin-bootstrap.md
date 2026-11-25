# 07 — Primer administrador en perfil hardened (F-02)

Código: `app/services/bootstrap_service.py`, la regla `BOOTSTRAP` del PDP, migración `0003` ·
Tests: `tests/security/test_admin_bootstrap.py`.

## Problema

Hardened desactiva todas las cuentas `@secureid.lab`, incluido el admin demo. En una instalación limpia
no se crea ninguna. En ambos casos quedaban **0 administradores** sin una vía segura para crear el primero.

## Flujo

```bash
# 1) operador autorizado (simulación primero, luego --confirm)
docker compose --profile maintenance run --rm maintenance bootstrap-admin \
    --operator ana --ticket CHG-2001 --email admin@empresa.example --full-name "Ana Admin"
docker compose --profile maintenance run --rm maintenance bootstrap-admin \
    --operator ana --ticket CHG-2001 --email admin@empresa.example --full-name "Ana Admin" --confirm
# 2) leer la credencial temporal (archivo 0600 en el volumen `bootstrap`, solo montado por maintenance)
docker run --rm -v <proyecto>_bootstrap:/b:ro --entrypoint cat secureid-core:1.2.0 /b/admin-bootstrap.json
```

3. El admin inicia sesión con la contraseña temporal y obtiene un token `amr=[pwd]`. Toda acción
   privilegiada devuelve **403 `bootstrap_incomplete`**, sea cual sea `REQUIRE_MFA_FOR_PRIVILEGED`.
4. `POST /auth/mfa/enroll` y `/auth/mfa/confirm`.
5. `POST /users/me/password` reemplaza la credencial temporal.
   - **Exige MFA ya confirmado** (si no, 409).
   - Cierra todas las sesiones y registra `admin.bootstrap_completed`.
6. Nuevo inicio de sesión con contraseña + TOTP: acceso privilegiado concedido.
7. `bootstrap-cleanup --operator --ticket` sobrescribe y borra el archivo. Queda registrado.

## Garantías

- **Autorización:** solo por el servicio `maintenance`, sin superficie HTTP. `--operator` y `--ticket`
  son obligatorios; sin `--confirm` es una simulación.
- **Sin repeticiones no autorizadas:**
  - se rechaza si existe un admin activo que completó su bootstrap;
  - un bootstrap pendiente y vigente bloquea uno nuevo, salvo con `--replace-pending`, que desactiva el
    pendiente y revoca sus sesiones;
  - un advisory lock propio serializa ejecuciones concurrentes.
- **Credencial temporal:**
  - CSPRNG de unos 170 bits, que cumple la política;
  - **nunca se imprime ni va a logs**: solo aparece su huella SHA-256 de 12 hex;
  - escritura atómica en un archivo 0600, en un volumen que la app no monta;
  - caduca a las `BOOTSTRAP_TTL_HOURS` (24 h por defecto); después el login falla con `bootstrap_expired`.
- **MFA no eludible:** la regla `BOOTSTRAP` del PDP deniega lo privilegiado hasta completar MFA + cambio
  de contraseña. Además, hardened exige ahora `REQUIRE_MFA_FOR_PRIVILEGED=true` (validación al arrancar).
- **Auditoría:** `admin.bootstrap_created` (operador, ticket, email, caducidad, huella) se escribe **antes
  del commit** (fail-closed). `admin.bootstrap_completed` y `admin.bootstrap_credential_destroyed` quedan
  en la cadena firmada.
- **Funciona en ambos casos:** instalación hardened limpia y transición lab → hardened (las cuentas demo
  desactivadas no cuentan).

## Riesgo residual

Quien lea la credencial temporal antes que el admin legítimo y enrole su propio TOTP se queda con la
cuenta. Mitigaciones:
- el volumen solo lo monta maintenance y el archivo es 0600;
- caducidad corta;
- los eventos `bootstrap_created` y `bootstrap_completed` permiten detectar un enrolamiento inesperado.
