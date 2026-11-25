# 08 — Readiness que refleja la escritura real del audit (F-05)

Código: `app/audit/service.py` (`_publish_degraded`, `audit_readiness`, `anchor_storage_problem`),
`app/api/health.py` · Tests: `tests/security/test_release_readiness.py`, que incluye una prueba con
**2 workers uvicorn reales** y un ENOSPC real en tmpfs.

## Defecto (auditoría en VM)

Con el volumen del ancla lleno, las peticiones auditadas devolvían 503 mientras `/health/ready` decía
`ready` y `audit_writer:true`. El estado de fallo era local a cada worker y solo duraba una ventana tras
el último error. El balanceador o el healthcheck seguían enviando tráfico.

## Diseño

`audit_writer` es false (readiness 503 con un código `audit_reason` grueso) cuando ocurre cualquiera de
estas condiciones:

| Señal | Fuente | Cómo se recupera |
|---|---|---|
| `recent_anchor_failure` | Fallo real al escribir el ancla (ENOSPC, EACCES, E/S) en **cualquier** worker o proceso, publicado en Redis `audit:writer:degraded` con TTL `AUDIT_FAILURE_WINDOW_SECONDS` (30 s) | Un **checkpoint durable** posterior (append + fsync + commit) lo borra al instante. Si no, expira. Las escrituras sin checkpoint (9 de cada 10) **no** lo borran |
| `recent_write_failure` | Fallo real de escritura (BD, lock) | La siguiente escritura correcta, o el TTL |
| `anchor_low_space` | `statvfs` del volumen < `AUDIT_ANCHOR_MIN_FREE_BYTES` (64 KiB) | Cuando hay espacio |
| `anchor_not_writable` | Directorio sin W/X o el ancla no abre en O_APPEND | Cuando se corrigen los permisos |
| `anchor_inconsistent` | Ancla ≠ BD, o intent pendiente (comprobación previa) | Reparación o reconciliación |
| `shared_state_unavailable` / `dependency_unavailable` | Redis o BD caídos | Al volver |

Nada de esto es pegajoso: todo deriva de estado compartido (Redis, sistema de archivos y BD) con
caducidad. Las sondas se cachean por worker durante `AUDIT_READY_CACHE_SECONDS` (2 s); el flag compartido
no se cachea. El fail-closed de las escrituras no cambia: readiness **informa**, la escritura **decide**.

## Registro de fallos (F-07)

La línea CRITICAL del sumidero secundario enmascara los emails (`a***@dominio`). Además, tiene un límite
de `AUDIT_FAILURE_LOG_BURST` líneas por worker y minuto; el exceso se resume (`audit_secondary_sink_suppressed`,
recuento por `event_type`). Una escritura que no converge tras `_MAX_STEPS` también deja su línea (F-06).
