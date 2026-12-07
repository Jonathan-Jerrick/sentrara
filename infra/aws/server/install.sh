#!/bin/bash
# Installs an unpacked release whose images are already on this machine and
# makes it current: Sentrara alone until the demo is seeded (once, on an empty
# database), then everything; the last two release directories kept. Run by
# deploy.sh on the server, and by CI's prod-install job against images it built.
#
#   install.sh <tag> <gateway image> <web image> <lender image>
set -euo pipefail

ROOT=${SENTRARA_ROOT:-/opt/sentrara}
SEED_LOGINS=${SEED_LOGINS:-/root/sentrara-logins.txt}

fail() {
  echo "install: $*" >&2
  exit 1
}

[ $# -eq 4 ] || fail "usage: install.sh <tag> <gateway> <web> <lender>"
tag=$1 gateway=$2 web=$3 lender=$4
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || fail "not a release tag"
release="$ROOT/releases/$tag"
[ -f "$release/docker-compose.yml" ] || fail "$release is not an unpacked release"

compose() { RELEASE="$release" "$ROOT/bin/compose.sh" "$@"; }

umask 077
cat > "$release/release.env" << EOF
RELEASE_TAG=$tag
GATEWAY_IMAGE=$gateway
WEB_IMAGE=$web
LENDER_IMAGE=$lender
EOF

# The demo seed, once, on an empty database. Its logins stay on this machine.
# Demo Lender will not start in production without the key the seed makes, so
# until .env has it only Sentrara comes up (the gateway and what it needs).
if ! grep -q '^LENDER_SENTRARA_KEY=.' "$ROOT/.env"; then
  compose up -d --wait --wait-timeout 900 gateway
  organizations=$(compose exec -T postgres \
    sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT count(*) FROM identity.organizations"')
  # Never seed over data: a database with organisations but no lender key in
  # .env needs a person to look.
  [ "$organizations" = 0 ] || fail "no LENDER_SENTRARA_KEY in $ROOT/.env, but the database is not empty"
  echo "seeding the demo organisation"
  owner_password=$(sed -n 's/^SENTRARA_OWNER_DB_PASSWORD=//p' "$ROOT/.env")
  export SEED_DATABASE_URL="postgresql+asyncpg://sentrara_owner:${owner_password}@postgres:5432/sentrara"
  compose run --rm --no-deps -e SEED_DATABASE_URL \
    --entrypoint python gateway -m app.seed demo --empty-database > "$SEED_LOGINS"
  unset SEED_DATABASE_URL owner_password
  chmod 600 "$SEED_LOGINS"
  grep -E '^LENDER_SENTRARA_(SMALL_)?KEY=' "$SEED_LOGINS" >> "$ROOT/.env"
  echo "seeded: the logins are in $SEED_LOGINS"
fi

compose up -d --remove-orphans --wait --wait-timeout 900

current=$(readlink -e "$ROOT/current" || true)
if [ -n "$current" ] && [ "$current" != "$release" ]; then
  ln -sfn "$current" "$ROOT/previous"
fi
ln -sfn "$release" "$ROOT/current"

# Keep the last two release directories.
keep=("$release")
previous=$(readlink -e "$ROOT/previous" || true)
[ -n "$previous" ] && keep+=("$previous")
for dir in "$ROOT"/releases/*/; do
  dir=${dir%/}
  [[ " ${keep[*]} " == *" $dir "* ]] || rm -r -- "$dir"
done

echo "installed $tag"
