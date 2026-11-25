# Validación con imágenes OFICIALES en Windows (Docker Desktop)

La validación de la release 1.2.0 se hizo en una VM QEMU con imágenes base **sustitutas**, porque el
entorno no tenía acceso a Docker Hub. Este procedimiento repite lo esencial con las imágenes **oficiales**
(`python:3.13-slim`, `postgres:16-alpine`, `redis:7-alpine`, `nginx:1.27-alpine`, `axllent/mailpit:v1.21`).

## Requisitos
- Windows 10/11 con **Docker Desktop** iniciado (motor de contenedores Linux, backend WSL2).
- **Python 3.10 o superior** en el PATH (`winget install Python.Python.3.13`). Solo se usa la biblioteca estándar.
- Unos 6 GB libres y conexión a Docker Hub.

## Qué garantiza el script
- **Proyecto Compose aislado** `secureid-offval-<UTC>`:
  - **puertos libres** (desde 18443 en adelante), detectados al vuelo;
  - **subred 172.x libre**, comprobada contra las redes Docker existentes.
  Así no choca con un laboratorio SecureID ya en marcha.
- **No modifica** `compose.yaml` ni ningún archivo del proyecto. Genera una copia renderizada en la carpeta de evidencia.
- **No toca** otros contenedores, volúmenes ni imágenes. Al final borra **solo** su propio proyecto (`down -v`); con
  `-Keep`/`--keep` lo deja en marcha.
- **Imágenes de la app con nombre aislado:** construye `secureid-offval-<UTC>/secureid-core:1.2.0` (y `-test`), nunca
  `secureid-core:1.2.0`, y al terminar borra solo esas etiquetas. Un paso propio comprueba que la imagen
  `secureid-core:1.2.0` de su laboratorio tiene el **mismo ID antes y después** (R-04).
- **La verificación usa los puertos del proyecto aislado**, también para la redirección HTTP→HTTPS. Así nunca mide
  otro despliegue que tenga el 80 (R-05).
- **Origen de las imágenes:** el digest local (`RepoDigests`) debe coincidir con el que sirve el registro en ese
  momento (`docker buildx imagetools inspect`). Los digests se guardan en `official-image-digests.json`.
- **Pasos:** arranque y health, HTTPS `/health/ready` con la CA del laboratorio, **suite completa** en el
  contenedor `tests` (JUnit), `scripts/verify_deployment.py` y arranque de db/redis oficiales con
  `cap_drop: [ALL]` y el `cap_add` mínimo (F-10).
- **Resultado:** `PASS`, `FAIL` o `SKIP` por paso, en pantalla y en `SUMMARY.tsv`. Código de salida 0 solo si no hay ningún FAIL.
  **Nunca marca PASS un paso que no se ejecutó.**

## PowerShell
```powershell
cd C:\ruta\secureid-core
powershell -ExecutionPolicy Bypass -File .\scripts\official-images-check.ps1
# opciones: -Keep (no borrar el proyecto aislado) · -SkipSuite (omitir la suite, ~20 min)
```

## Git Bash
```bash
cd /c/ruta/secureid-core
bash scripts/official-images-check.sh            # --keep · --skip-suite
```

## Evidencia (`official-validation-<UTC>\`)
| Archivo | Contenido |
|---|---|
| `SUMMARY.tsv` | Estado de cada paso |
| `official-image-digests.json` · `pull-*.txt` | Origen y digests |
| `compose.isolated.yaml` | Compose renderizado (puertos/subred aislados; valores secretos redactados al terminar) |
| `build.txt` · `compose-up.txt` · `compose-ps.txt` · `compose-logs.txt` | Despliegue |
| `junit/suite.xml` · `suite.txt` | Suite completa |
| `verify-deployment.txt` | Verificación del despliegue |

## Notas
- La emulación de un host de la LAN (ABAC-02 desde otra IP) requiere Linux con root. En Windows,
  `verify_deployment.py` la marca como **SKIP**, no como PASS.
- La franja ABAC-01 se abre (00:00–24:00) solo en el proyecto aislado, para que el smoke test no dependa de la
  hora local. ABAC-01 se valida en la suite con el reloj congelado.
- Si el registro está caído o `buildx` no existe, la comprobación de origen queda en SKIP o FAIL. Repítala.
