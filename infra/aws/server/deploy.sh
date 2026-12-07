#!/bin/bash
# Runs on the server as root, sent by `infra/aws/server.sh deploy` through
# Session Manager, from a release directory unpacked from the config image:
#
#   deploy.sh <tag> <gateway image> <web image> <lender image>
#   deploy.sh restore <tag>     a release still on this server
#
# Installs the host scripts and units, pulls the release's images by digest
# with the instance role, brings the stack up and waits for health, seeds an
# empty database once, and keeps the images of the last two releases only.
set -euo pipefail

ROOT=/opt/sentrara
REGION=ap-south-2
DIGEST='@sha256:[0-9a-f]{64}$'
ECR='^[0-9]{12}\.dkr\.ecr\.ap-south-2\.amazonaws\.com/sentrara/'
LENDER_REPO='^ghcr\.io/jonathan-jerrick/sentrara-demo-lender'

fail() {
  echo "deploy: $*" >&2
  exit 1
}

up() {
  RELEASE="$1" "$ROOT/bin/compose.sh" up -d --remove-orphans --wait --wait-timeout 900
}

if [ "${1:-}" = restore ]; then
  [[ ${2:-} =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || fail "usage: deploy.sh restore <tag>"
  target="$ROOT/releases/$2"
  [ -f "$target/release.env" ] || fail "release $2 is not on this server"
  current=$(readlink -e "$ROOT/current" || true)
  echo "restoring $2"
  up "$target"
  if [ -n "$current" ] && [ "$current" != "$target" ]; then
    ln -sfn "$current" "$ROOT/previous"
  fi
  ln -sfn "$target" "$ROOT/current"
  "$ROOT/bin/compose.sh" ps --format '{{.Service}} {{.Status}}'
  exit 0
fi

[ $# -eq 4 ] || fail "usage: deploy.sh <tag> <gateway> <web> <lender> | restore <tag>"
tag=$1 gateway=$2 web=$3 lender=$4
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || fail "not a release tag"
[[ $gateway =~ ${ECR}gateway${DIGEST} ]] || fail "gateway is not an ECR digest"
[[ $web =~ ${ECR}web${DIGEST} ]] || fail "web is not an ECR digest"
[[ $lender =~ ${LENDER_REPO}${DIGEST} ]] || fail "lender is not a GHCR digest"
release="$ROOT/releases/$tag"
[ -f "$release/docker-compose.yml" ] || fail "$release is not an unpacked release"

# Host scripts and units, from this release.
install -d -m 700 "$ROOT/bin" /etc/sentrara
install -m 700 "$release"/server/*.sh "$ROOT/bin/"
install -m 644 "$release"/server/sentrara-*.service "$release"/server/sentrara-*.timer \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable sentrara-duckdns.service sentrara-idle-stop.timer sentrara-backup.timer
systemctl start sentrara-idle-stop.timer sentrara-backup.timer
[ -s /etc/sentrara/duckdns-token ] || fail "/etc/sentrara/duckdns-token is missing"
systemctl start sentrara-duckdns.service
"$ROOT/bin/make-env.sh"

umask 077
cat > "$release/release.env" << EOF
RELEASE_TAG=$tag
GATEWAY_IMAGE=$gateway
WEB_IMAGE=$web
LENDER_IMAGE=$lender
EOF

registry=${gateway%%/*}
aws ecr get-login-password --region "$REGION" \
  | docker login --username AWS --password-stdin "$registry" > /dev/null
pulled=0
docker pull -q "$gateway" && docker pull -q "$web" && pulled=1
# The token is good for 12 hours; it does not stay on disk.
docker logout "$registry" > /dev/null
[ "$pulled" = 1 ] || fail "pulling from ECR failed"
docker pull -q "$lender"

# The demo seed, once, on an empty database. Its logins stay on this machine.
# Demo Lender will not start in production without the key the seed makes, so
# until .env has it only Sentrara comes up (the gateway and what it needs).
if ! grep -q '^LENDER_SENTRARA_KEY=.' "$ROOT/.env"; then
  RELEASE="$release" "$ROOT/bin/compose.sh" up -d --wait --wait-timeout 900 gateway
  organizations=$(RELEASE="$release" "$ROOT/bin/compose.sh" exec -T postgres \
    sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT count(*) FROM identity.organizations"')
  # Never seed over data: a database with organisations but no lender key in
  # .env needs a person to look.
  [ "$organizations" = 0 ] || fail "no LENDER_SENTRARA_KEY in $ROOT/.env, but the database is not empty"
  echo "seeding the demo organisation"
  owner_password=$(sed -n 's/^SENTRARA_OWNER_DB_PASSWORD=//p' "$ROOT/.env")
  export SEED_DATABASE_URL="postgresql+asyncpg://sentrara_owner:${owner_password}@postgres:5432/sentrara"
  RELEASE="$release" "$ROOT/bin/compose.sh" run --rm --no-deps -e SEED_DATABASE_URL \
    --entrypoint python gateway -m app.seed demo --empty-database > /root/sentrara-logins.txt
  unset SEED_DATABASE_URL owner_password
  chmod 600 /root/sentrara-logins.txt
  grep -E '^LENDER_SENTRARA_(SMALL_)?KEY=' /root/sentrara-logins.txt >> "$ROOT/.env"
  echo "seeded: the logins are in /root/sentrara-logins.txt"
fi

up "$release"

current=$(readlink -e "$ROOT/current" || true)
if [ -n "$current" ] && [ "$current" != "$release" ]; then
  ln -sfn "$current" "$ROOT/previous"
fi
ln -sfn "$release" "$ROOT/current"

# Keep the last two releases: their directories and their images.
keep=("$release")
previous=$(readlink -e "$ROOT/previous" || true)
[ -n "$previous" ] && keep+=("$previous")
for dir in "$ROOT"/releases/*/; do
  dir=${dir%/}
  [[ " ${keep[*]} " == *" $dir "* ]] || rm -r -- "$dir"
done
wanted=$(cat "${keep[@]/%//release.env}" | sed -n 's/^[A-Z_]*_IMAGE=//p')
docker image ls --digests --format '{{.Repository}}@{{.Digest}} {{.ID}}' \
  | grep -E "^(${ECR#^}|${LENDER_REPO#^})" \
  | while read -r reference id; do
    grep -qxF "$reference" <<< "$wanted" || docker image rm -f "$id" > /dev/null || true
  done

echo "deployed $tag"
"$ROOT/bin/compose.sh" ps --format '{{.Service}} {{.Status}}'
