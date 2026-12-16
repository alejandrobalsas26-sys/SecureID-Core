#!/usr/bin/env bash
# Local development/test stack WITHOUT Docker (native PostgreSQL 16 + Redis 7).
# Mirrors the compose topology: superuser / owner / app DB roles, password-protected Redis.
#   ./scripts/dev_stack.sh up | down | test | serve | env
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEV="$ROOT/.devstack"
SEC="$DEV/secrets"
PGBIN="${PGBIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)}"
PGPORT="${PGPORT:-54329}"
RPORT="${RPORT:-63799}"
PY="${PYTHON:-python3}"

as_pg() { if [ "$(id -u)" = 0 ]; then su postgres -s /bin/bash -c "$*"; else bash -c "$*"; fi; }

write_env() {
  cat > "$DEV/env" <<EOF
export APP_ENV=development
export DATABASE_URL="postgresql+psycopg://secureid_app:$(cat "$SEC/db_app_password")@127.0.0.1:$PGPORT/secureid"
export MIGRATION_DATABASE_URL="postgresql+psycopg://secureid_owner:$(cat "$SEC/db_owner_password")@127.0.0.1:$PGPORT/secureid"
export REDIS_URL="redis://:$(cat "$SEC/redis_password")@127.0.0.1:$RPORT/0"
export JWT_PRIVATE_KEY_FILE="$SEC/jwt_private.pem"
export JWT_PUBLIC_KEY_FILE="$SEC/jwt_public.pem"
export MFA_ENCRYPTION_KEY_FILE="$SEC/mfa_encryption_key"
export AUDIT_SIGNING_KEY_FILE="$SEC/audit_signing_key.pem"
export AUDIT_ANCHOR_PATH="$DEV/anchor/audit-anchors.jsonl"
export PUBLIC_BASE_URL="http://127.0.0.1:8000"
export COOKIE_SECURE=false
export MAIL_BACKEND=memory
export SECRETS_DIR="$SEC"
EOF
}

up() {
  mkdir -p "$DEV"
  "$PY" "$ROOT/scripts/generate_secrets.py" "$SEC" >/dev/null
  chmod 644 "$SEC"/db_*_password  # postgres OS user must read them in dev
  if [ ! -d "$DEV/pg" ]; then
    mkdir -p "$DEV/pg" && chown postgres "$DEV" "$DEV/pg" 2>/dev/null || true
    as_pg "$PGBIN/initdb -D '$DEV/pg' -A scram-sha-256 -U postgres --pwfile='$SEC/db_superuser_password' >/dev/null"
  fi
  as_pg "$PGBIN/pg_ctl -D '$DEV/pg' -o '-p $PGPORT -k /tmp -c listen_addresses=127.0.0.1' -l '$DEV/pg.log' -w start" >/dev/null || true
  PGPASSWORD="$(cat "$SEC/db_superuser_password")" "$PGBIN/psql" -h 127.0.0.1 -p "$PGPORT" -U postgres -d postgres -v ON_ERROR_STOP=1 -q \
    -v owner_pw="$(cat "$SEC/db_owner_password")" -v app_pw="$(cat "$SEC/db_app_password")" \
    -f "$ROOT/docker/postgres/roles.sql"
  if ! redis-cli -p "$RPORT" -a "$(cat "$SEC/redis_password")" --no-auth-warning ping >/dev/null 2>&1; then
    sed "s#^appendonly yes#appendonly no#" "$SEC/redis.conf" > "$DEV/redis.conf"
    echo "port $RPORT" >> "$DEV/redis.conf"; echo "bind 127.0.0.1" >> "$DEV/redis.conf"; echo "daemonize yes" >> "$DEV/redis.conf"
    echo "dir $DEV" >> "$DEV/redis.conf"
    redis-server "$DEV/redis.conf"
  fi
  write_env
  # shellcheck disable=SC1091
  . "$DEV/env"
  (cd "$ROOT" && "$PY" -m alembic upgrade head)
  echo "dev stack listo · source .devstack/env"
}

down() {
  as_pg "$PGBIN/pg_ctl -D '$DEV/pg' -m fast stop" >/dev/null 2>&1 || true
  redis-cli -p "$RPORT" -a "$(cat "$SEC/redis_password")" --no-auth-warning shutdown nosave >/dev/null 2>&1 || true
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  env) write_env; cat "$DEV/env" ;;
  test) cd "$ROOT" && env SECRETS_DIR="$SEC" ADMIN_SECRETS_DIR="$SEC" DB_HOST=127.0.0.1 DB_PORT="$PGPORT" \
          REDIS_HOST=127.0.0.1 REDIS_PORT="$RPORT" MAIL_BACKEND=memory COOKIE_SECURE=false \
          AUDIT_ANCHOR_PATH="$DEV/anchor-test/audit-anchors.jsonl" \
          sh scripts/entrypoint.sh test "${@:2}" ;;
  serve) . "$DEV/env"; cd "$ROOT" && "$PY" -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-server-header --no-proxy-headers ;;
  *) echo "uso: $0 up|down|test|serve|env"; exit 1 ;;
esac
