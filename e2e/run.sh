#!/usr/bin/env bash
# The end-to-end browser suite against a running stack.
#
#   e2e/run.sh [--base URL] [--gateway URL] [--lender URL] [--logins FILE] [pytest args…]
#
# Each flag can be an environment variable instead: SENTRARA_BASE_URL (console and API
# behind Caddy, default http://localhost:8080), SENTRARA_GATEWAY_URL (default
# http://127.0.0.1:8081), LENDER_URL (default http://localhost:8090) and
# SENTRARA_LOGINS_FILE (the seed's logins file; in CI $RUNNER_TEMP/logins.txt). The
# Python is E2E_PYTHON, else `python` on PATH.
# It installs nothing: it stops and says what is missing.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
service="$(dirname "$here")"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base) export SENTRARA_BASE_URL="$2"; shift 2 ;;
    --gateway) export SENTRARA_GATEWAY_URL="$2"; shift 2 ;;
    --lender) export LENDER_URL="$2"; shift 2 ;;
    --logins) export SENTRARA_LOGINS_FILE="$2"; shift 2 ;;
    *) break ;;
  esac
done

if [[ -z "${SENTRARA_LOGINS_FILE:-}" && -n "${RUNNER_TEMP:-}" ]]; then
  export SENTRARA_LOGINS_FILE="$RUNNER_TEMP/logins.txt"
fi
if [[ -z "${SENTRARA_LOGINS_FILE:-}" || ! -r "$SENTRARA_LOGINS_FILE" ]]; then
  echo "The seed's logins file is needed: --logins FILE or SENTRARA_LOGINS_FILE." >&2
  exit 2
fi

python="${E2E_PYTHON:-python}"
if [[ ! -f "$here/node_modules/axe-core/axe.min.js" ]]; then
  echo "axe-core is missing: run 'npm ci' in $here (Node 24)." >&2
  exit 2
fi
if ! "$python" -c "import playwright, pyotp, httpx, pytest" 2>/dev/null; then
  echo "$python lacks playwright, pyotp, httpx or pytest (the project's dev dependencies)." >&2
  exit 2
fi

# Each run's traces and screenshots (kept for failures only) and axe reports.
rm -rf "$here/artifacts"
cd "$service"
# File order, not random: the step-up test (test_j8) runs last, by which time the
# session it signed in at the start no longer counts as a fresh code.
exec "$python" -m pytest e2e -p no:randomly -p no:cacheprovider -rfEsw "$@"
