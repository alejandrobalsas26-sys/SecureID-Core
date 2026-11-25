# SEC-03 — Checkpoints firmados y ancla externa

## Modelo de amenazas
| Adversario | Capacidades | ¿Detectado? |
|---|---|---|
| Rol de BD `secureid_app` (app comprometida a nivel SQL) | Solo `INSERT, SELECT` en `audit_log`/`audit_checkpoints` | No puede modificar ni borrar (GRANT + trigger) |
| Dueño de las tablas / superusuario PostgreSQL | Desactivar triggers, UPDATE/DELETE/TRUNCATE, insertar checkpoints | **Sí**: modificación, borrado intermedio, reordenamiento, truncado de cola, borrado de checkpoints, checkpoints falsificados |
| Root en el host / volumen de la app | Leer la clave Ed25519, reescribir el ancla | **No** (RR-06): requiere anclaje externo (SIEM/WORM) |

## Mecanismo
1. Cada fila del log lleva `row_hash = SHA-256(prev_hash ‖ JSON canónico)`. Esto detecta modificaciones, borrados intermedios y reordenamientos.
2. Dentro de la misma transacción y del mismo lock, cada `AUDIT_CHECKPOINT_EVERY` filas se firma con **Ed25519**:
   `{v, last_audit_id, last_row_hash, prev_checkpoint_hash, created_at, key_id}`.
   - La clave privada (`audit_signing_key.pem`) solo existe en el volumen `secrets` de la app; PostgreSQL nunca la ve.
   - Los checkpoints se encadenan (`prev_checkpoint_hash = SHA-256(firma anterior)`), así que borrar uno intermedio se detecta.
   - `audit_checkpoints` es INSERT-only: migración `0002`, mismo trigger y mismos GRANT que `audit_log`.
3. **Antes** del `commit`, con el lock del escritor retenido, el checkpoint se añade (`O_APPEND` + `fsync`) a `/var/lib/secureid/anchor/audit-anchors.jsonl`, en el volumen `audit-anchor`, montado **solo** en `app`, precedido de un *intent* atómico. Si falla la escritura, los bytes parciales se truncan, se revierte la transacción y la operación responde 503. La recuperación (automática solo para escrituras abortadas o fragmentos parciales, con evidencia en cuarentena; manual para huérfanos) se describe en [`05-anchor-recovery.md`](05-anchor-recovery.md).
4. `GET /api/v1/audit/verify` (auditor) comprueba cadena → checkpoints (firma, encadenamiento, existencia y hash de la fila referida) → **correspondencia 1:1 en orden de cada checkpoint de BD con cada ancla externa**. La primera falla gana. Un archivo ausente con checkpoints existentes **nunca** se considera válido. Devuelve `checkpoints_verified`, `anchors_verified`, `unanchored_tail` y la clave pública para verificación offline.
5. Al arrancar, cada proceso verifica la cadena completa y los checkpoints y comprueba que el archivo del ancla sea accesible. Si encuentra un ancla huérfana o una firma incongruente, **no arranca**. `/health/ready` verifica además la cantidad y el último anclaje, sin recorrer todas las filas del log en cada sondeo; el escritor comprueba esto mismo antes de aceptar otro evento. `/audit/verify` toma el lock solo para fijar un snapshot REPEATABLE READ y el tamaño del ancla, y escanea sin bloquear a los escritores (§3 de `05-anchor-recovery.md`).

## Limitaciones
- **Ventana residual:** las filas posteriores al último checkpoint (< `AUDIT_CHECKPOINT_EVERY`) pueden truncarse sin detección. Se reportan como `unanchored_tail`.
- **Ventana de fallo inversa:** entre `fsync(ancla)` y `commit(BD)`, la BD puede fallar. Queda una línea firmada sin checkpoint confirmado (huérfano), que provoca un bloqueo detectable. Se reconcilia con `scripts/audit_reconcile.py`, que preserva la evidencia y deja un evento en la cadena; **nunca editar el ancla a mano**. No existe transacción atómica entre PostgreSQL y un archivo independiente.
- **Operación / recuperación:** ante un 503 de audit o `audit_writer=false`, conservar las evidencias (log del contenedor, ancla, estado de BD), corregir espacio o permisos y ejecutar `docker compose --profile maintenance run --rm maintenance status` (funciona con la API detenida). Un ENOSPC a mitad de la escritura ya no bloquea para siempre: la siguiente escritura auditada repara el fragmento con evidencia. Procedimiento completo: §4 de `05-anchor-recovery.md`.
- **Salud y concurrencia:** `/health/ready` deriva el estado del ancla de los archivos compartidos y de la BD (todos los workers coinciden), memoizado 2 s por worker; la verificación completa sigue siendo `/api/v1/audit/verify`. La ventana de 60 s de fallos generales es por worker: centralice alertas (stdout/SIEM).
- El ancla vive en el mismo host. Para una garantía fuerte, replique `audit-anchors.jsonl` fuera de la VM (syslog/SIEM). El formato es autocontenido y verificable con la clave pública.
- Rotar `audit_signing_key.pem` invalida la verificación de checkpoints antiguos salvo que se conserve la clave pública previa. No está implementado: no lo requiere el alcance del laboratorio.
