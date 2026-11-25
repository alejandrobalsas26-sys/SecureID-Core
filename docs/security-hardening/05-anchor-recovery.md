# Remediación final del ancla del audit · recuperación, concurrencia y coste

**Fecha:** 24 nov. 2026 · **Base:** commit `b464c28` (ZIP `secureid-core-fixed-2026-11-24`)
**Naturaleza:** remediación propia del equipo tras una revisión adversarial independiente. **No** sustituye el pentest
cruzado de la Fase 3. Todas las cifras de este documento se midieron de verdad en el entorno descrito en §8;
las que **no** se pudieron medir están marcadas como tales.

## 1. Hallazgos reproducidos antes de corregir

| ID | Severidad (interna) | Hallazgo | Reproducción en `b464c28` |
|---|---|---|---|
| AR-01 | Media | **ENOSPC a mitad de escritura bloquea el audit para siempre.** La línea parcial no se revertía; tras liberar disco, todo evento auditado seguía rechazado (login incluido ⇒ 503) hasta editar el archivo a mano. | `evidence/2026-11-24/poc-a-before-after.txt` (bloque `baseline`): 195 bytes rotos, siguiente escritura RECHAZADA, `verify` = «línea 1 ilegible». |
| AR-02 | Media | **Un crash real del proceso** (SIGKILL/OOM simulado con `os._exit`) en mitad del append o entre `fsync` y `commit` deja el sistema sin arrancar **y sin procedimiento** de recuperación. | `evidence/2026-11-24/crash-before-after.txt`: `mid_append` y `after_anchor_fsync` ⇒ arranque REHUSADO, sin herramienta. |
| AR-03 | Media/Baja | **`/audit/verify` bloquea a todos los escritores** durante el escaneo completo (lock del escritor retenido todo el tiempo) y no tenía límite de peticiones. | `evidence/2026-11-24/bench.md`: con 100k eventos y el verificador en otro proceso, escrituras bloqueadas **15,5 s**. |
| AR-04 | Baja | **Coste O(n) por escritura:** cada evento releía y parseaba todo el ancla. | Mediana por escritura: 4,6 ms (0 eventos) → **35,3 ms** (100k). |
| AR-05 | Baja | **Readiness público toma el lock del escritor** y parsea el ancla: una ráfaga de sondas `/health/ready` (pasan por nginx sin autenticación) frena las escrituras. *Hallado en la fase adversarial; existía ya en la base.* | 8 hilos sondeando desde otro proceso: mediana de escritura 57,5 ms (base: 469 ms en el mismo proceso). |
| AR-06 | Baja | **Symlinks en el volumen del ancla:** las aperturas seguían enlaces; un enlace plantado redirigía escrituras a otro archivo. *Hallado en la fase adversarial: el ancla ya lo seguía en la base; mi `.intent.tmp` nuevo también, antes del arreglo.* | `poc_symlink.py`: el archivo víctima quedó sobrescrito. Precondición: escritura en el volumen `audit-anchor` (solo la tiene el usuario de la app). |
| AR-07 | Baja | **Memoria no acotada:** un fragmento o una "línea" de varios MB/GB en el ancla se cargaba entera (verificación completa y clasificación). | Test `test_oversized_tail_garbage_is_rejected_without_buffering_it`. |

## 2. Diseño corregido (P1): intent de escritura anticipada

Para cada checkpoint, **bajo el lock del escritor** (advisory lock de *sesión* en una conexión dedicada, que sigue
retenido después del `commit`):

1. **INTENT** — `audit-anchors.jsonl.intent` se escribe en un temporal (`O_EXCL|O_NOFOLLOW`), `fsync`, `rename`
   atómico y `fsync` del directorio. Guarda el offset base, el SHA-256 de la línea que termina en la base y la entrada
   firmada completa. Si el disco está lleno, falla aquí y el ancla ni se toca.
2. **APPEND** — `O_APPEND` + `fsync`. Ante **cualquier** error (escritura parcial, ENOSPC, EIO en `fsync`) se hace
   `ftruncate(base)` + `fsync` y se verifica el tamaño. Tras un `fsync` fallido no se reintenta: el estado de la caché
   de páginas es incierto (*fsyncgate*), así que esos bytes se eliminan.
3. **COMMIT** de la transacción de BD.
4. **CLEAR** — se borra el intent **todavía con el lock**. *(La primera versión lo borraba tras liberar el lock: el test
   de concurrencia existente encontró que podía borrar el intent en vuelo de otro worker. Está cubierto por
   `test_post_commit_intent_removal_never_races_another_writer`.)*

El siguiente que obtiene el lock (cualquier worker, el arranque o la herramienta) clasifica un intent sobrante:

| Estado | Condición exacta | Acción |
|---|---|---|
| `committed` | la línea completa está tras la base **y** el checkpoint está en BD | borrar el intent |
| `aborted` | el archivo termina exactamente en la base y el checkpoint no está en BD | intent → `quarantine/aborted-…-b<base>-f0.intent.json` + evento `audit.anchor_write_aborted` |
| `torn` | tras la base hay un fragmento **sin salto de línea** que es **prefijo estricto** de la línea firmada del intent, y el checkpoint no está en BD | intent → `quarantine/torn-…-b<base>-f<len>.intent.json` (**primero** la evidencia, un `rename` no necesita bloques libres), **luego** `ftruncate(base)`, evento `audit.anchor_torn_repaired` |
| `orphan` | línea firmada **completa** sin checkpoint en BD | **nunca automático** ⇒ fail-closed, operador (§4) |
| `inconsistent` | todo lo demás: ancla más corta que la base, línea previa cambiada, bytes ajenos, firma inválida, más bytes de los que el intent explica | fail-closed, nada se modifica |

**Invariante de seguridad:** lo único que se borra automáticamente es un fragmento final sin salto de línea, es decir,
nunca una línea completa y, por tanto, nunca un checkpoint firmado. Esto vale **aunque el intent esté falsificado**:
una línea completa contiene `\n`, así que no puede ser prefijo estricto de otra.

**Crash durante la propia recuperación:** si el proceso muere tras mover el intent a cuarentena pero antes de
truncar, el siguiente intento reconoce el fragmento por los parámetros codificados en el nombre del archivo de
evidencia y reanuda la reparación. Si muere después de reparar pero antes de registrar el evento, el arranque registra
la evidencia pendiente (idempotente: comprueba `details->>'evidence'` y nunca registra dos veces). La evidencia cuyo
intent no tiene firma válida **no** se registra (un archivo plantado no puede inyectar "recuperaciones" falsas).

**Salud basada en estado:** `/health/ready` deja de usar un flag pegajoso por worker. Comprueba el estado compartido:
que no haya intent pendiente, que la cola del ancla coincida con la cabeza de la BD y que el número de líneas coincida
con el de checkpoints. Así todos los workers coinciden, y un ancla reparada solo vuelve a "ready" después de
verificarse. La ventana de 60 s por worker para fallos generales de escritura se mantiene.

## 3. Verificación sin bloquear (P2)

- **Snapshot consistente con REPEATABLE READ, evaluado:** el snapshot de RR se toma al **empezar la primera
  sentencia**. Si esa sentencia es la espera del lock (`pg_advisory_xact_lock` como primera sentencia RR), un escritor
  que hace commit durante la espera deja su línea en el archivo y su checkpoint invisible en el snapshot: es un
  **falso huérfano**. Lo demuestra `test_naive_repeatable_read_snapshot_would_report_a_false_orphan`.
- **Diseño:**
  - Se toma un lock de **sesión** en una transacción de preparación READ COMMITTED.
  - La primera sentencia de la transacción RR siguiente fija el snapshot ya con el lock.
  - Se anotan el descriptor abierto y el tamaño del ancla, y se **libera el lock**.
  - El escaneo completo corre sin lock sobre ese snapshot y ese prefijo del archivo.
  - Los escritores hacen commit antes de soltar el lock, así que lo que está en el archivo en ese instante es visible
    en el snapshot, y viceversa.
- **Liberación garantizada:** `finally` + `pg_advisory_unlock`. Si el unlock falla, `conn.invalidate()` cierra el
  backend, lo que libera cualquier lock de sesión. Los tests cubren fallos en la fase de snapshot, en el escaneo y en
  el propio unlock.
- **Espera acotada:** `lock_timeout` en escritores, verificador y readiness (`AUDIT_LOCK_TIMEOUT_MS`, 5 s; readiness
  2 s). Un titular colgado produce 503 y no un cuelgue.
- **Límite en `/audit/verify`, aplicado DESPUÉS del PEP** (auditor + MFA + ABAC-02 intactos; un no autorizado no
  consume cupo):
  - Ventana por sujeto: `AUDIT_VERIFY_RATE_MAX` / `AUDIT_VERIFY_RATE_WINDOW_SECONDS`, por defecto 6/min.
  - **Single-flight** en todo el clúster (Redis `SET NX PX` con token y liberación compare-and-delete).
  - Responde 429 con `Retry-After` y evento `audit.verify_throttled`. Sin Redis: 503 (fail-closed).
- **Readiness (AR-05):** el chequeo con lock se memoiza por worker durante `AUDIT_READY_CACHE_SECONDS` (2 s), lo
  calcula un solo hilo y se invalida ante cualquier fallo o reparación local. La aplicación de la regla no usa esa caché:
  cada escritura vuelve a comprobar la cola bajo el lock.

## 4. Huérfanos: procedimiento del operador (P3)

Un huérfano es indistinguible, mirando solo los archivos, de "hubo commit y un atacante con privilegios de BD borró
el checkpoint". Por eso **nunca se descarta automáticamente**.

La herramienta corre en el servicio **`maintenance`** de `compose.yaml`, que es independiente de la API. Un huérfano
hace precisamente que `app` se niegue a arrancar y quede en bucle de reinicio, así que `docker compose exec app` no es
fiable en ese momento. `maintenance` solo depende de `db` (Compose la arranca si hace falta) y nunca arranca con
`docker compose up`.

```bash
# 0. Detener la API (recomendado: no seguir reintentando mientras se investiga). Volúmenes intactos.
docker compose stop app
# 1. Diagnóstico (solo lectura)
docker compose --profile maintenance run --rm maintenance status
# 2. Simulación: comprueba las precondiciones, no cambia nada
docker compose --profile maintenance run --rm maintenance \
     quarantine-orphan --operator "<nombre>" --ticket "<INC-…>"
# 3. Aplicar (tras revisar el diagnóstico y conservar logs: docker compose logs app > incidente.log)
docker compose --profile maintenance run --rm maintenance \
     quarantine-orphan --operator "<nombre>" --ticket "<INC-…>" --confirm
# 4. Reanudar y comprobar
docker compose up -d app proxy
docker compose --profile maintenance run --rm maintenance status   # evidence: logged=true
```

**Privilegios del servicio `maintenance`** (comprobados en el contenedor, `evidence/2026-11-24-docker/maintenance-privileges.txt`):
- Los mismos que `app`: uid 10001, `CapEff=0`, `no-new-privileges`, raíz de solo lectura y rol de BD `secureid_app`.
- Monta `secrets` en `ro` y el volumen del ancla en `rw`, y **no** monta `secrets-admin`.
- Solo está en la red `backend` (no alcanza el proxy ni sale a Internet) y no tiene healthcheck.
- Necesita la BD disponible: si `db` no arranca, la recuperación no es posible (eso es otro incidente).

Con la API sana, `docker compose exec app /srv/scripts/entrypoint.sh python /srv/scripts/audit_reconcile.py status`
también funciona (el script está en la imagen de runtime desde esta versión).

**Precondiciones**, todas obligatorias; si falla cualquiera, sale con código 2 y no cambia nada:
- El huérfano es exactamente la última línea, tiene firma Ed25519 válida de esta clave y encadena con el último
  checkpoint de la BD.
- Todas las líneas anteriores coinciden 1:1 y en orden con los checkpoints de la BD.
- La BD **no** tiene ese checkpoint, **ni la fila que ancla, ni filas posteriores**. Si la fila existe, eso **prueba**
  que hubo commit, es decir, un borrado del checkpoint: se rechaza como incidente de seguridad.
- La cadena de hashes de la BD verifica.
- Existe un intent que lo corrobora. Sin intent hace falta `--without-intent`. El protocolo **siempre** deja un intent
  ante un commit fallido, así que un huérfano sin intent se presume manipulación: use `--without-intent` solo tras una
  investigación forense documentada.

**Evidencia y cadena de custodia:**
- En `quarantine/reconcile-<UTC>-<id>/` se guardan, con `fsync`:
  - `anchor.original.jsonl`, copia íntegra del ancla;
  - `intent.json`;
  - `manifest.json`, con estado, operador, ticket y SHA-256 del original y del prefijo nuevo.
- El ancla se sustituye por el prefijo verificado mediante `rename` atómico.
- Se registra el evento `audit.anchor_orphan_quarantined` en la propia cadena, con operador, ticket, firma del huérfano
  e `intent_corroborated`.

**Crash durante la reconciliación:**
- Antes del `rename`: el huérfano sigue ahí. Al relanzar la herramienta se **reutiliza** el mismo directorio
  `prepared`.
- Después del `rename`: el siguiente escritor o arranque detecta el manifiesto aplicado y registra el evento una sola
  vez.

**No hacer:** editar `audit-anchors.jsonl` a mano, borrar `quarantine/` ni reiniciar en bucle esperando que se
arregle. El arranque se niega a propósito.

## 5. Coste por escritura (P4)

- **Ruta de escritura (bajo lock):**
  - Sin intent pendiente.
  - Lectura **acotada** de la última línea (hacia atrás, por bloques de 8 KiB, máximo 64 KiB).
  - Un `json.loads` y una verificación Ed25519, comparando con el último checkpoint de la BD.
  - Justo antes de cada append (1 de cada `AUDIT_CHECKPOINT_EVERY` escrituras) se añade un conteo de `\n` de todo el
    archivo en C (`bytes.count`, sin parseo): nunca se anexa sobre un archivo con un número de líneas distinto.
- **Sin cachés de metadatos:** no hay atajos por `(inode, size, mtime)`. Cada comprobación lee contenido real.
- **Lo que deja de hacer la ruta de escritura:** validar el JSON de cada línea **intermedia** en cada evento. Esa
  corrupción la sigue detectando `verify_integrity` (arranque y `/audit/verify`), que no cambió de alcance y ahora
  parsea por streaming con memoria acotada. Lo comprueba
  `test_full_verification_still_detects_corruption_in_the_middle`.
- **Tests estructurales** (no dependen del reloj): una escritura normal con 2.000 anclas hace ≤ 1 `json.loads`, lee
  ≤ 16 KiB y no recorre el archivo completo.

## 6. Resultados medidos

Entorno nativo: PostgreSQL 16 + Redis 7, `AUDIT_CHECKPOINT_EVERY=10`. Detalle en `evidence/2026-11-24/bench.md`.

| Métrica | `b464c28` | Corregido |
|---|---|---|
| Mediana por escritura con 0 / 10k / 50k / 100k eventos | 4,6 / 9,9 / 25,9 / 35,3 ms | 5,0 / 4,4 / 5,1 / 3,9 ms |
| Bloqueo máximo de escritores durante `/audit/verify` (100k, verificador en **otro proceso**) | **15.540 ms** (16 escrituras en 15 s) | **31–33 ms** (≈2.850–2.880 escrituras) |
| Escrituras durante una verificación (100k, mismo proceso, 4 hilos) | 8 | 2.641 |
| Duración de la verificación completa con 100k eventos | 12,9–15,5 s | 12,9–14,6 s (sin cambio material) |
| Mediana de escritura con 8 hilos sondeando readiness desde otro proceso | — (sin caché) 57,5 ms | 5,0 ms |
| Suite completa | 322 passed | **368 passed** |
| Pruebas de mutación (12 defensas quitadas de una en una) | — | **12/12 detectadas** (3 sobrevivieron en la 1.ª ronda ⇒ se añadieron tests deterministas) |

El máximo de ~490–600 ms que aparece en el banco con escritores y verificador **en el mismo proceso** se debe a
contención del GIL de Python con el escaneo, no al lock: con el verificador en otro proceso, como en producción con
2 workers, el máximo es de 31–33 ms.

## 7. Riesgos que quedan (no declarar "invulnerable")

1. **Huérfanos tras un commit fallido requieren al operador.** Es una decisión: sin 2PC no se puede distinguir
   "abortado" de "confirmado y luego borrado". Coste: el audit queda en 503 hasta reconciliar. Es probable solo si la
   BD falla exactamente en el commit de un checkpoint.
2. **Ventana residual de < `AUDIT_CHECKPOINT_EVERY` eventos** sin firmar (RR-05, sin cambio).
3. **Root del host / volumen de la app** puede leer la clave y reescribir ancla, intents y cuarentena (RR-06, sin
   cambio). La protección real es replicar el ancla fuera de la VM (WORM/SIEM).
4. **`--without-intent`** permite, a un operador con acceso, aceptar un truncado de BD disfrazado de huérfano. Queda
   registrado en la cadena (`intent_corroborated=false`) con evidencia íntegra, pero depende del juicio humano.
5. **Durabilidad del sistema de archivos:** el diseño asume que `fsync` + `rename` + `fsync(dir)` son durables
   (ext4/xfs locales). En NFS, overlay sobre discos con caché volátil, o ante corrupción de hardware, las garantías se
   debilitan.
6. **Locks de sesión:** incompatibles con un pooler en modo *transaction* (p. ej. PgBouncer). Hoy no se usa ninguno.
7. **Readiness** puede devolver una respuesta cacheada de hasta 2 s por worker, solo informativa. La aplicación de la
   regla está en cada escritura.
8. **La verificación completa es O(n)**: 13–15 s con 100k eventos. El single-flight acota su impacto; no hay
   verificación incremental.
9. La semántica previa de audit-before-commit se mantiene: si el commit de **negocio** falla después de registrar un
   evento de éxito, el log dice "success" para algo que no se confirmó (preexistente, fuera de alcance).

## 8. Qué se verificó y qué no

- **Verificado (nativo):**
  - PostgreSQL 16 y Redis 7 aislados (BD `secureid_test` para la suite; BD `secureid` de laboratorio desechable para
    PoCs y benchmarks).
  - Crashes reales mediante procesos hijos que mueren con `os._exit(137)`.
  - Concurrencia real con 3 procesos.
- **Verificado en Docker** (24 nov., `evidence/2026-11-24-docker/`), con las **imágenes sustitutas locales** de
  `docker/verify/`:
  - La suite completa dentro del contenedor.
  - `verify_deployment.py` 39/39 en un despliegue nuevo, antes y después de las recuperaciones.
  - Huérfano reconciliado con la API **detenida** mediante el servicio `maintenance`.
  - Fragmento parcial reparado automáticamente al arrancar.
  - Actualización en sitio sobre los volúmenes existentes de otro despliegue sin pérdida de datos.
  - *Corrección:* la ronda anterior decía "no hay Docker en este entorno"; en realidad el daemon estaba detenido.
- **No verificado:**
  - Imágenes **oficiales** de Docker Hub (bloqueado aquí).
  - `ENOSPC` real de un volumen lleno: se inyectó en las llamadas al sistema.
  - Corte de energía real.
  - Las MFA del despliegue antiguo `secureid-verify3`: sus secretos TOTP no se conservaron, así que salen 2 SKIP.
