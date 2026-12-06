-- The roles, their passwords and the two databases. Read the grant map in
-- app/db/grants.py for what each Sentrara role may touch; this file only
-- decides who may log in where.
--
--   sentrara_owner      owns every Sentrara table; only migrations log in as it
--   sentrara_gateway    the gateway and console API
--   sentrara_worker     the record worker
--   sentrara_simulator  the traffic simulator
--   sentrara_ops        the operator command (recover-owner)
--   sentrara_backup     the nightly dump: reads everything, writes nothing
--   lender_owner  owns Demo Lender's tables; its migrations only
--   lender_app    Demo Lender's backend
--
-- None is a superuser, none may create roles or databases, none bypasses row
-- security, and none but the owners may create anything.

\getenv owner_pw SENTRARA_OWNER_DB_PASSWORD
\getenv gateway_pw SENTRARA_GATEWAY_DB_PASSWORD
\getenv worker_pw SENTRARA_WORKER_DB_PASSWORD
\getenv simulator_pw SENTRARA_SIMULATOR_DB_PASSWORD
\getenv ops_pw SENTRARA_OPS_DB_PASSWORD
\getenv backup_pw SENTRARA_BACKUP_DB_PASSWORD
\getenv lender_owner_pw LENDER_OWNER_DB_PASSWORD
\getenv lender_app_pw LENDER_APP_DB_PASSWORD
\getenv sentrara_db PGDATABASE
-- Demo Lender's database is `lender` unless named (the fresh-install test names its own).
\getenv lender_db LENDER_DATABASE
\if :{?lender_db}
\else
\set lender_db lender
\endif

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY['sentrara_owner', 'sentrara_gateway', 'sentrara_worker', 'sentrara_simulator', 'sentrara_ops',
                  'sentrara_backup', 'lender_owner', 'lender_app']) AS name
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) \gexec

ALTER ROLE sentrara_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'owner_pw';
ALTER ROLE sentrara_gateway LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'gateway_pw';
ALTER ROLE sentrara_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'worker_pw';
ALTER ROLE sentrara_simulator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'simulator_pw';
ALTER ROLE sentrara_ops LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'ops_pw';
ALTER ROLE sentrara_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'backup_pw';
ALTER ROLE lender_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'lender_owner_pw';
ALTER ROLE lender_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'lender_app_pw';
-- pg_dump needs to read every table and nothing more.
GRANT pg_read_all_data TO sentrara_backup;

-- Sentrara's database: only its own roles may connect.
REVOKE ALL ON DATABASE :"sentrara_db" FROM PUBLIC;
GRANT CONNECT, CREATE, TEMPORARY ON DATABASE :"sentrara_db" TO sentrara_owner;
GRANT CONNECT ON DATABASE :"sentrara_db" TO sentrara_gateway, sentrara_worker, sentrara_simulator, sentrara_ops, sentrara_backup;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sentrara_owner;

-- Demo Lender's database, which Sentrara's roles cannot open.
SELECT format('CREATE DATABASE %I OWNER lender_owner', :'lender_db')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'lender_db') \gexec
REVOKE ALL ON DATABASE :"lender_db" FROM PUBLIC;
GRANT CONNECT, CREATE, TEMPORARY ON DATABASE :"lender_db" TO lender_owner;
GRANT CONNECT ON DATABASE :"lender_db" TO lender_app;
\connect :lender_db
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO lender_owner;
