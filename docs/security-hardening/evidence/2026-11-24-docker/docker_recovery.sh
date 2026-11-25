#!/bin/bash
# Docker recovery evidence for SecureID Core (project secureid-verify4). Run from the repo root.
set -u
P=secureid-verify4
DC="docker compose -p $P"
export ABAC_WORK_END=23:59
step() { echo; echo "### $*"; }
run() { echo "\$ $*"; eval "$@"; echo "[exit=$?]"; }

crash_child() {  # real process death inside a container on the deployment's DB + anchor volume
  docker run --rm --network ${P}_backend \
    -v ${P}_secrets:/run/secureid:ro -v ${P}_audit-anchor:/var/lib/secureid/anchor \
    -e SECRETS_DIR=/run/secureid -e DB_HOST=db -e REDIS_HOST=redis \
    -e AUDIT_ANCHOR_PATH=/var/lib/secureid/anchor/audit-anchors.jsonl -e AUDIT_CHECKPOINT_EVERY=3 \
    --user 10001:10001 --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
    --entrypoint /srv/scripts/entrypoint.sh secureid-core:1.1.0-test \
    python /srv/tests/security/_audit_child.py "$1" >/dev/null 2>&1
}
crash_until_killed() {  # each non-checkpoint run writes one event; stop at the first real kill
  for i in 1 2 3 4; do crash_child "$1"; rc=$?; echo "child[$1] run $i exit=$rc"; [ $rc -eq 137 ] && return 0; done
  return 1
}
health() { curl -sk -o /dev/null -w "%{http_code}" https://localhost/health/ready; }
CREDS=$(docker run --rm -v ${P}_secrets-admin:/a:ro --entrypoint cat secureid-core:1.1.0 /a/demo_credentials.txt 2>/dev/null)
EMP_EMAIL=$(echo "$CREDS" | awk '/beto\./{print $2; exit}'); EMP_PW=$(echo "$CREDS" | awk '/beto\./{print $NF; exit}')
api_login() { curl -sk -o /dev/null -w "%{http_code}" -H 'content-type: application/json' \
  -d "{\"email\":\"$EMP_EMAIL\",\"password\":\"$EMP_PW\"}" https://localhost/api/v1/auth/login; }
maint() { $DC --profile maintenance run --rm -T maintenance "$@" 2>/dev/null; }

case "${1:-orphan}" in
orphan)
  step "A0. Estado inicial"
  run "$DC ps --format '{{.Service}}\t{{.Status}}'"
  run "maint status"
  step "A1. Un worker muere entre fsync(ancla) y commit (os._exit(137))"
  crash_until_killed after_anchor_fsync
  sleep 3
  echo "health/ready (API en marcha, estado compartido) = $(health)"
  echo "login VÁLIDO (requiere escribir el audit)       = $(api_login)"
  step "A2. Reinicio de la API: el guard de arranque se niega (huérfano)"
  run "$DC restart app >/dev/null 2>&1; sleep 12; $DC ps app --format '{{.Service}}\t{{.Status}}'"
  run "$DC logs --no-log-prefix app 2>&1 | grep -m1 '^RuntimeError: Ancla' | cut -c1-200"
  run "docker inspect -f 'RestartCount={{.RestartCount}} Running={{.State.Running}} ExitCode={{.State.ExitCode}}' ${P}-app-1"
  step "A3. API DETENIDA por completo"
  run "$DC stop app >/dev/null 2>&1; $DC ps app --format '{{.Service}}\t{{.Status}}' ; echo 'containers app en ejecución:' \$($DC ps -q app | wc -l)"
  echo "health/ready a través del proxy = $(health)"
  step "A4. Mantenimiento con la API detenida: diagnóstico"
  run "maint status"
  step "A5. Simulación (sin cambios)"
  run "maint quarantine-orphan --operator lab-operator --ticket INC-2026-1124"
  step "A6. Aplicar"
  run "maint quarantine-orphan --operator lab-operator --ticket INC-2026-1124 --confirm"
  step "A7. Arranque de la API y verificación"
  run "$DC up -d app proxy >/dev/null 2>&1; sleep 15; $DC ps --format '{{.Service}}\t{{.Status}}'"
  echo "health/ready = $(health)"
  echo "login VÁLIDO = $(api_login)"
  run "maint status"
  ;;
torn)
  step "B1. API detenida; un proceso muere a mitad del append (fragmento parcial)"
  run "$DC stop app >/dev/null 2>&1; echo 'containers app en ejecución:' \$($DC ps -q app | wc -l)"
  crash_until_killed mid_append
  run "maint status"
  step "B2. Arranque de la API: reparación automática con evidencia"
  run "$DC up -d app proxy >/dev/null 2>&1; sleep 15; $DC ps --format '{{.Service}}\t{{.Status}}'"
  echo "health/ready = $(health)"
  run "maint status"
  ;;
esac
