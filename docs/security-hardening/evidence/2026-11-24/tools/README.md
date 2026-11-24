# Herramientas de evidencia (24 nov. 2026)

Scripts usados para reproducir los hallazgos AR-01..AR-07 y medir antes/después.
Se ejecutaron contra la pila nativa de `scripts/dev_stack.sh` (BD **`secureid`** de laboratorio,
desechable; la suite usa `secureid_test`). Tienen rutas absolutas del entorno de revisión
(`/home/claude/...`): ajústelas antes de usarlos. **Borran las tablas de audit de esa BD**
(`reset.py`, `bench.py`): no los ejecute contra datos reales ni contra volúmenes Docker.

| Script | Uso |
|---|---|
| `bench.py <árbol> <eventos>` | siembra N eventos consistentes y mide escritura, verificación y escritores concurrentes |
| `bench_xproc.py <árbol> <eventos>` | igual, con el verificador en otro proceso (como 2 workers) |
| `crash.py <árbol> <escenario>` | mata un proceso hijo (`os._exit`) en un punto de la escritura y observa el reinicio |
| `poc_a_partial_write.py <árbol>` | ENOSPC a mitad de la escritura del ancla |
| `poc_health_hammer2.py` | ráfaga de sondas de readiness desde otro proceso |
| `poc_symlink.py <árbol>` | enlace simbólico plantado en el volumen del ancla |
| `mutate.py [M1 …]` | pruebas de mutación: quita cada defensa y comprueba que un test falle (restaura los archivos) |
