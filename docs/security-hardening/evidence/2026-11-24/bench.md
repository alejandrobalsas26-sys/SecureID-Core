# Benchmarks reales (24 nov. 2026)

Entorno: PostgreSQL 16 + Redis 7 nativos, `AUDIT_CHECKPOINT_EVERY=10`, mismos datos sembrados para ambas versiones (`tools/bench.py`).

## Mismo proceso: 200 escrituras secuenciales + verificación + 4 hilos escritores durante una verificación

| versión | eventos | mediana escritura ms | p95 ms | verify s | escrituras durante verify | máx. bloqueo escritor ms |
|---|---|---|---|---|---|---|
| b464c28 | 0 | 4.56 | 6.2 | 0.055 | 17 | 75.6 |
| b464c28 | 10000 | 9.89 | 12.82 | 1.416 | 13 | 1993.0 |
| b464c28 | 50000 | 25.94 | 34.62 | 7.445 | 10 | 7372.4 |
| b464c28 | 100000 | 35.26 | 54.92 | 12.87 | 8 | 12901.6 |
| corregido | 0 | 5.04 | 9.63 | 0.073 | 24 | 39.6 |
| corregido | 10000 | 4.42 | 9.13 | 1.492 | 283 | 214.2 |
| corregido | 50000 | 5.13 | 12.49 | 7.321 | 1302 | 594.4 |
| corregido | 100000 | 3.9 | 10.82 | 13.571 | 2641 | 488.8 |

> En el mismo proceso, el máximo de la versión corregida (~0,5 s) es contención del GIL con el escaneo, no el lock (ver tabla siguiente).

## Verificador en OTRO proceso (como 2 workers uvicorn), 100k eventos, 2 hilos escritores (`tools/bench_xproc.py`)

| versión | verificador (válido, s) | escrituras durante | p50 ms | p99 ms | máx. ms |
|---|---|---|---|---|---|
| b464c28 | True 15.456 | 16 | 125.3 | 15520.7 | 15540.2 |
| corregido | True 14.592 | 2880 | 9.1 | 21.8 | 30.9 |
| corregido | True 12.915 | 2852 | 8.0 | 19.2 | 33.3 |

## Ráfaga de sondas de readiness desde otro proceso (8 hilos), 100k eventos (`tools/poc_health_hammer2.py`)

| modo | sondas en 6 s | escrituras en 4 s | p50 ms | p99 ms |
|---|---|---|---|---|
| uncached | 804 | 66 | 57.5 | 87.0 |
| cached | 41929 | 654 | 5.0 | 16.5 |

`uncached` = comprobación con lock en cada sonda (comportamiento sin AR-05); `cached` = `anchor_ready_cached()` (versión entregada).

Datos crudos: `raw/*.jsonl`.
