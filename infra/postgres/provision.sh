#!/bin/sh
# Creates the database roles and Demo Lender's database, and sets their
# passwords from the environment. Run once per `docker compose up` by the
# db-init service, as the superuser the Postgres image creates; nothing else
# holds that password. Safe to repeat.
set -eu

weak() {
    case "$1" in
        sentrara | postgres | password | changeme | dev-*) return 0 ;;
    esac
    [ "${#1}" -lt 20 ]
}

if [ "${ENV:-development}" = "production" ]; then
    for name in POSTGRES_PASSWORD SENTRARA_OWNER_DB_PASSWORD SENTRARA_GATEWAY_DB_PASSWORD \
        SENTRARA_WORKER_DB_PASSWORD SENTRARA_SIMULATOR_DB_PASSWORD SENTRARA_OPS_DB_PASSWORD \
        SENTRARA_BACKUP_DB_PASSWORD LENDER_OWNER_DB_PASSWORD LENDER_APP_DB_PASSWORD; do
        eval "value=\${$name:-}"
        if weak "$value"; then
            echo "refusing to provision: $name is a default or shorter than 20 characters" >&2
            exit 1
        fi
    done
fi

exec psql -v ON_ERROR_STOP=1 --no-psqlrc -q -d "$PGDATABASE" -f /provision/provision.sql
