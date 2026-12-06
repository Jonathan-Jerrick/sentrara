#!/usr/bin/env bash
# The test suite at 23:59:30 IST on 31 December (a month's last day and a year's),
# against a throwaway Postgres whose clock follows each test's, and its own Redis.
# Touches nothing else: containers sentrara-clock-pg and sentrara-clock-redis, removed after.
#
#   infra/clock/run.sh [moment ...] [-- pytest args (default: tests)]
set -euo pipefail
cd "$(dirname "$0")/../.."
PYTHON=${PYTHON:-python}
moments=()
while [ $# -gt 0 ] && [ "$1" != "--" ]; do moments+=("$1"); shift; done
[ "${1:-}" = "--" ] && shift
[ ${#moments[@]} -gt 0 ] || moments=(2026-12-31T23:59:30+05:30)

cleanup() { docker rm -f sentrara-clock-pg sentrara-clock-redis >/dev/null 2>&1 || true; }
trap cleanup EXIT

superuser=$(openssl rand -hex 16)
docker build -q -t sentrara-clock-postgres:dev -f infra/clock/Dockerfile.postgres infra/clock >/dev/null
docker run -d --name sentrara-clock-pg -p 127.0.0.1:5441:5432 \
  -e POSTGRES_USER=sentrara -e POSTGRES_PASSWORD="$superuser" -e POSTGRES_DB=sentrara_clock \
  -e LD_PRELOAD=/usr/lib/faketime/libfaketime.so.1 -e FAKETIME_DISABLE_SHM=1 \
  -e FAKETIME_TIMESTAMP_FILE=/tmp/faketime -e FAKETIME_NO_CACHE=1 -e FAKETIME_DONT_FAKE_MONOTONIC=1 \
  sentrara-clock-postgres:dev >/dev/null
docker run -d --name sentrara-clock-redis -p 127.0.0.1:6392:6379 \
  redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe >/dev/null
until docker exec sentrara-clock-pg pg_isready -q -U sentrara -d sentrara_clock 2>/dev/null; do sleep 1; done
sleep 2

roles=()
for role in SENTRARA_OWNER SENTRARA_GATEWAY SENTRARA_WORKER SENTRARA_SIMULATOR SENTRARA_OPS SENTRARA_BACKUP LENDER_OWNER LENDER_APP; do
  roles+=(-e "${role}_DB_PASSWORD=$(openssl rand -hex 24)")
done
docker exec -i "${roles[@]}" -e PGDATABASE=sentrara_clock sentrara-clock-pg \
  psql -v ON_ERROR_STOP=1 --no-psqlrc -q -U sentrara -f - < infra/postgres/provision.sql

export DATABASE_URL="postgresql+asyncpg://sentrara:$superuser@127.0.0.1:5441/sentrara_clock"
export REDIS_URL="redis://127.0.0.1:6392"
export MODEL_ROOT=${MODEL_ROOT:-infra/models}
"$PYTHON" -m alembic upgrade head >/dev/null

[ $# -gt 0 ] || set -- tests
status=0
for moment in "${moments[@]}"; do
  echo "== clock at $moment"
  "$PYTHON" -m pytest -q -p no:randomly --clock="$moment" --clock-container=sentrara-clock-pg \
    --ignore=tests/integration/test_fresh_install.py \
    --ignore=tests/integration/test_baseline_seed_check.py "$@" || status=1
done
exit $status
