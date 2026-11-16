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
3. Tras el `commit`, el checkpoint se añade (`O_APPEND` + `fsync`) a `/var/lib/secureid/anchor/audit-anchors.jsonl`, en el volumen `audit-anchor`, montado **solo** en `app` (verificado: `db` no lo monta).
4. `GET /api/v1/audit/verify` (auditor) comprueba cadena → checkpoints (firma, encadenamiento, existencia y hash de la fila referida) → ancla (firma, presencia del checkpoint en BD, existencia de la fila). La primera falla gana. Devuelve además `checkpoints_verified`, `anchors_verified`, `unanchored_tail` y la clave pública para verificación offline.

## Limitaciones
- **Ventana residual:** las filas posteriores al último checkpoint (< `AUDIT_CHECKPOINT_EVERY`) pueden truncarse sin detección. Se reportan como `unanchored_tail`.
- El ancla vive en el mismo host. Para una garantía fuerte, replique `audit-anchors.jsonl` fuera de la VM (syslog/SIEM). El formato es autocontenido y verificable con la clave pública.
- Rotar `audit_signing_key.pem` invalida la verificación de checkpoints antiguos salvo que se conserve la clave pública previa. No está implementado: no lo requiere el alcance del laboratorio.
