#!/bin/bash
# docker compose for the live release: its files, the server's secrets and the
# release's image digests. RELEASE names another release directory.
set -euo pipefail
ROOT=${SENTRARA_ROOT:-/opt/sentrara}
cd "${RELEASE:-$ROOT/current}"
exec docker compose -p sentrara -f docker-compose.yml -f compose.prod.yml \
  --env-file "$ROOT/.env" --env-file release.env "$@"
