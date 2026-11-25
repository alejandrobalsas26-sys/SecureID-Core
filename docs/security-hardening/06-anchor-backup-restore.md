# 06 — Respaldo y restauración del ancla externa (F-03)

Código: `app/audit/backup.py` · CLI: `scripts/audit_reconcile.py` (servicio `maintenance`) ·
Tests: `tests/security/test_anchor_backup_restore.py` (15 casos).

## Por qué

Si se pierde el volumen `audit-anchor` mientras la BD conserva checkpoints, la API **se niega a arrancar**
(`ancla externa incompleta: 0 entradas para N checkpoints`). Ese fail-closed es correcto. Lo que faltaba
era una forma segura de volver a servir **sin reconstruir la evidencia a partir de la BD**, que es justo
el componente del que el ancla desconfía.

## Respaldo

```bash
docker compose --profile maintenance run --rm maintenance backup-anchor --operator ana --ticket CHG-1234
docker compose --profile maintenance run --rm maintenance list-backups      # verifica todos (solo lectura)
```

1. Primero se escribe en la cadena el evento `audit.anchor_backup_started` (operador y ticket). Si ese
   evento dispara un checkpoint, la copia ya lo incluye y sale **al día**.
2. Con el **lock de sesión del escritor** retenido (escritores, recuperaciones y snapshot del verificador
   esperan) se exige lo siguiente:
   - no hay intent pendiente;
   - cada línea tiene firma Ed25519 válida con la clave actual;
   - la cadena `prev_checkpoint_hash` está intacta;
   - el archivo coincide **línea a línea** con `audit_checkpoints`.

   Si algo falla, no se copia nada (exit 2).
3. Se escribe `anchor-backup-<utc>-<rand>/{audit-anchors.jsonl, manifest.json}` en un directorio `.tmp`,
   cada archivo con fsync, y luego se renombra (operación atómica).
   - El manifiesto (sha256, tamaño, líneas, cabeza, `key_id`, clave pública) va **firmado con la clave
     Ed25519 del audit**. Solo quien la posee puede fabricar un backup que `restore` acepte.
4. **Sacar la copia del host** (el volumen `anchor-backups` vive en el mismo host):
   ```bash
   docker run --rm -v <proyecto>_anchor-backups:/b:ro -v "$PWD":/out --entrypoint sh secureid-core:1.2.0 \
     -c 'cp -r /b/. /out/'
   ```

## Restauración (con la API detenida)

```bash
docker compose stop app
docker compose --profile maintenance run --rm maintenance restore-anchor <backup> --operator ana --ticket INC-77   # simulación
docker compose --profile maintenance run --rm maintenance restore-anchor <backup> --operator ana --ticket INC-77 --confirm
docker compose up -d
```

El backup se **rechaza antes de tocar el ancla activa** (exit 2, nada cambia) cuando es:

| Motivo | Comprobación |
|---|---|
| no auténtico | La firma del manifiesto no verifica |
| incompatible | `key_id` distinto (otra clave u otro despliegue); una línea difiere del checkpoint de la BD en la misma posición; o el backup tiene **más** checkpoints que la BD (BD truncada ⇒ investigar) |
| corrupto | sha256 o tamaño distintos del manifiesto; alguna firma o la cadena rota |
| incompleto | Falta `manifest.json` o `audit-anchors.jsonl`, o el número de líneas difiere del manifiesto |
| obsoleto | La BD tiene checkpoints **posteriores** al backup |

También se rechaza si hay un intent pendiente o si el ancla activa ya es válida y coherente (no hay nada que restaurar).

**Backup obsoleto.** Las copias externas de los checkpoints posteriores al backup se perdieron, así que
su **completitud** ya no se puede probar de forma independiente. Su **autenticidad** sí, porque los firma
la app. `--accept-db-tail` es una decisión de gobierno explícita:
- solo re-ancla checkpoints de la BD cuya firma Ed25519 y cuyo encadenamiento verifiquen;
- registra la ventana (`from_checkpoint_id`, `to_checkpoint_id`, `count`) en el manifiesto de evidencia y
  en el evento `audit.anchor_restored`.

Nunca ocurre en silencio.

## Aplicación a prueba de interrupciones

1. Se crea `quarantine/restore-<utc>-<rand>/` con `anchor.before.jsonl` (bytes previos, aunque estén
   vacíos), una copia del manifiesto del backup y un `manifest.json` en estado `prepared` (operador,
   ticket, sha256 del destino).
2. El ancla se reemplaza de forma atómica: tmp + fsync + rename + fsync del directorio.
3. El manifiesto pasa a `applied`.
4. Se escribe en la cadena el evento `audit.anchor_restored`.

Si el proceso se interrumpe:
- **después de `prepared`**: la siguiente ejecución reutiliza el directorio y termina;
- **después del rename**: la siguiente ejecución, o el siguiente escritor del audit (también al arrancar
  la app), detecta que el ancla ya es el destino, marca `applied` (`completed_after_interruption`) y
  escribe el evento.

## Límites

- Un backup solo restaura **sin pérdida de garantías** si cubre la cabeza de la BD. Hágalo después de
  cada ventana de cambios o con frecuencia (cron del operador).
- La replicación append-only remota de cada línea (syslog o WORM) sigue **pendiente**. Eliminaría la ventana
  entre backups.
