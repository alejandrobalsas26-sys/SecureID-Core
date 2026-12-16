#!/usr/bin/env bash
# SecureID Core 1.2.0 — validation with the OFFICIAL images (Git Bash on Windows, Linux, macOS).
# Usage (project root):  bash scripts/official-images-check.sh [--keep] [--skip-suite]
set -u
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo "[FAIL] Docker CLI no encontrado"; exit 1; }
docker info --format '{{.ServerVersion}}' >/dev/null 2>&1 || { echo "[FAIL] Docker no responde (¿Docker Desktop iniciado?)"; exit 1; }
for c in python3 python "py -3"; do
  if $c -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then PY=$c; break; fi
done
[ -n "${PY:-}" ] || { echo "[FAIL] Se necesita Python 3.10+"; exit 1; }
export MSYS_NO_PATHCONV=1   # Git Bash: no reescribir rutas tipo /junit dentro de los argumentos de docker
exec $PY scripts/official_images_check.py "$@"
