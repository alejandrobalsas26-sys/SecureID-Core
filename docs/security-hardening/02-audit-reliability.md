# SEC-02 — Política de fiabilidad del audit log

## Impacto de un evento perdido
Si un evento se pierde, una acción privilegiada (cambio de rol, aprobación de gasto, login) queda sin rastro.
Eso es **repudio** (STRIDE R) y destruye la utilidad forense del log en el peor momento: cuando la BD se degrada.
La línea base lo reproducía (`evidence/baseline_pocs.py::test_poc_sec02_audit_failure_is_silent`).

## Política

| Situación | Comportamiento | Motivo |
|---|---|---|
| Petición permitida por el PEP y `authz.allowed` no se puede escribir | **Fail-closed:** 503 + `Retry-After: 5`; el endpoint no se ejecuta | Nada se hace sin rastro |
| Operación de negocio/seguridad exitosa (login, MFA, refresh, reset, cambio de contraseña, cambios admin, gastos, perfil) | El evento se escribe **antes** del `commit`; si falla ⇒ rollback + 503 | La operación y su evento son atómicos en la práctica |
| Denegaciones, fallos de login, rate limit, IDOR, CSRF | Se responde lo mismo (401/403/404/429); el evento se intenta (*best-effort*) | Negar ya es el resultado seguro; un 503 no añadiría protección |
| `logout`, `logout-all`, `revoke-sessions` | Se ejecutan siempre; evento best-effort | Nunca bloquear la contención de un incidente |
| `/reset-password` | Estricto en **ambos** caminos (cuenta existente o no) | Una caída del audit no debe convertirse en oráculo de enumeración |

## Detección y monitoreo
- Cada fallo emite una línea JSON `CRITICAL` (`"event":"audit_write_failed"`) en stdout con el evento **saneado** completo, como sink secundario recuperable desde `docker compose logs app`.
- `/health/ready` incluye `checks.audit_writer`, que pasa a `false` durante 60 s tras un fallo de escritura o de ancla. El healthcheck del contenedor lo refleja.
- Contadores por proceso: `writer_status()` → `failures_total`, `anchor_failures_total`.

## Saneamiento
Se descartan las claves de `details` que contengan `password, token, secret, code, authorization, cookie, hash, otp, key`.
Los valores se recortan a 256 caracteres y `reason`/`path`/`email` a su longitud de columna.
Probado en `test_audit_reliability.py::test_sensitive_details_are_stripped_and_clipped` y `test_audit.py::test_no_secrets_in_audit_details`.

## Concurrencia y recuperación
`pg_advisory_xact_lock` serializa a los escritores (también entre los workers de uvicorn). Con 8 hilos × 10 eventos
la cadena queda lineal y verificable. Tras recuperarse la BD, las escrituras continúan y la cadena sigue válida.
