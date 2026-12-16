#!/bin/sh
# initdb hook (first start of an empty volume only): least-privilege role layout.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v owner_pw="$(cat /run/secureid-admin/db_owner_password)" \
  -v app_pw="$(cat /run/secureid/db_app_password)" \
  -f /opt/secureid/roles.sql
