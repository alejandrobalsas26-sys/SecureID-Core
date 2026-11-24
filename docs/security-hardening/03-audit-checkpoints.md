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
3. **Antes** del `commit`, y mientras se mantiene el lock transaccional de PostgreSQL, el checkpoint se añade (`O_APPEND` + `fsync`) a `/var/lib/secureid/anchor/audit-anchors.jsonl`, en el volumen `audit-anchor`, montado **solo** en `app`. Si falla la escritura, se revierte la transacción de audit y la operación protegida responde 503. El estado de fallo del ancla queda degradado durante la vida del proceso hasta intervención del operador.
4. `GET /api/v1/audit/verify` (auditor) comprueba cadena → checkpoints (firma, encadenamiento, existencia y hash de la fila referida) → **correspondencia 1:1 en orden de cada checkpoint de BD con cada ancla externa**. La primera falla gana. Un archivo ausente con checkpoints existentes **nunca** se considera válido. Devuelve `checkpoints_verified`, `anchors_verified`, `unanchored_tail` y la clave pública para verificación offline.
5. Al arrancar, cada proceso verifica la cadena completa y los checkpoints y comprueba que el archivo del ancla sea accesible. Si encuentra un ancla huérfana o una firma incongruente, **no arranca**. `/health/ready` verifica además la cantidad y el último anclaje, sin recorrer todas las filas del log en cada sondeo; el escritor comprueba esto mismo antes de aceptar otro evento. Estas lecturas adquieren el mismo advisory lock que el escritor para no observar falsos huérfanos entre `fsync` y `commit`.

## Limitaciones
- **Ventana residual:** las filas posteriores al último checkpoint (< `AUDIT_CHECKPOINT_EVERY`) pueden truncarse sin detección. Se reportan como `unanchored_tail`.
- **Ventana de fallo inversa:** entre `fsync(ancla)` y `commit(BD)`, la BD puede fallar. Quedará una ancla firmada sin su fila/checkpoint confirmado. Esto provoca un bloqueo detectable y exige investigación/reconciliación manual; **no borrar el ancla sin preservar evidencia**. No existe transacción atómica entre PostgreSQL y un archivo independiente.
- **Operación / recuperación:** ante un 503 de audit o `audit_writer=false`, conservar las evidencias (log del contenedor, ancla, estado de BD) y revisar la causa. Corregir permisos/espacio antes de reiniciar el proceso `app`. Si existe un ancla huérfana, no reiniciar indefinidamente ni editarla a ciegas: preservar copia para el auditor y seguir un procedimiento forense de reconciliación. Una caída por ENOSPC puede dejar una línea JSONL parcial y la verificación debe seguir fallando.
- **Salud y concurrencia:** `/health/ready` realiza una comprobación ligera del ancla; la verificación completa sigue siendo `/api/v1/audit/verify`. La marca de fallo de E/S es local a cada proceso; con múltiples workers hay que centralizar alertas (stdout/SIEM) para no perder señales de incidentes transitorios entre workers. Un fallo persistente de sincronización BD/ancla es detectado por todos.
- El ancla vive en el mismo host. Para una garantía fuerte, replique `audit-anchors.jsonl` fuera de la VM (syslog/SIEM). El formato es autocontenido y verificable con la clave pública.
- Rotar `audit_signing_key.pem` invalida la verificación de checkpoints antiguos salvo que se conserve la clave pública previa. No está implementado: no lo requiere el alcance del laboratorio.
