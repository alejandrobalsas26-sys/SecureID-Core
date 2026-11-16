-- Least-privilege role layout (idempotent). Executed by the postgres superuser:
--   * compose: docker/postgres/10-roles.sh (initdb hook, first start only)
--   * local dev: scripts/dev_stack.sh
-- psql variables required: owner_pw, app_pw
SELECT format('CREATE ROLE secureid_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'owner_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'secureid_owner') \gexec
SELECT format('CREATE ROLE secureid_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'app_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'secureid_app') \gexec
SELECT 'CREATE DATABASE secureid OWNER secureid_owner'
 WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'secureid') \gexec

\connect secureid
REVOKE ALL ON DATABASE secureid FROM PUBLIC;
GRANT CONNECT ON DATABASE secureid TO secureid_owner, secureid_app;
ALTER SCHEMA public OWNER TO secureid_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO secureid_app;
-- Table-level grants for secureid_app are applied by the Alembic migration.
