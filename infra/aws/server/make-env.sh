#!/bin/bash
# Writes /opt/sentrara/.env on the server, root-only (600). Every secret is made
# here with openssl and never leaves the machine. Run again, it only adds what
# is missing: an existing value is never replaced, because CREDENTIAL_KEY and
# CHECKPOINT_KEY cannot be rotated without losing what they protect.
set -euo pipefail

ENV_FILE=${ENV_FILE:-/opt/sentrara/.env}
umask 077
touch "$ENV_FILE"
chmod 600 "$ENV_FILE"

has() { grep -q "^$1=" "$ENV_FILE"; }
put() { has "$1" || printf '%s=%s\n' "$1" "$2" >> "$ENV_FILE"; }

for name in CREDENTIAL_KEY CHECKPOINT_KEY TRAINING_KEY LENDER_DATA_KEY SIGNUP_SECRET; do
  has "$name" || put "$name" "$(openssl rand -hex 32)"
done
# Hex: these go into connection URLs.
for name in POSTGRES_PASSWORD REDIS_PASSWORD \
    SENTRARA_OWNER_DB_PASSWORD SENTRARA_GATEWAY_DB_PASSWORD SENTRARA_WORKER_DB_PASSWORD \
    SENTRARA_SIMULATOR_DB_PASSWORD SENTRARA_OPS_DB_PASSWORD SENTRARA_BACKUP_DB_PASSWORD \
    LENDER_OWNER_DB_PASSWORD LENDER_APP_DB_PASSWORD; do
  has "$name" || put "$name" "$(openssl rand -hex 24)"
done

put ENV production
put LOG_LEVEL info
put HTTP_PORT 80
put HTTPS_PORT 443
put SITE_ADDRESS sentrara.duckdns.org
put PUBLIC_URL https://sentrara.duckdns.org
put LENDER_SITE_ADDRESS sentrarademo.duckdns.org
put LENDER_PUBLIC_URL https://sentrarademo.duckdns.org
put PG_SHARED_BUFFERS 64MB
put PG_MAX_CONNECTIONS 40
put BACKUP_KEEP_DAYS 7
