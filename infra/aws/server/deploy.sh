#!/bin/bash
# Runs on the server as root, sent by `infra/aws/server.sh deploy` through
# Session Manager, from a release directory unpacked from the config image:
#
#   deploy.sh <tag> <gateway image> <web image> <lender image>
#   deploy.sh restore <tag>     a release still on this server
#
# Installs the host scripts and units, pulls the release's images by digest
# with the instance role, then install.sh brings the release up (seeding an
# empty database once); keeps the images of the last two releases only.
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

# Session Manager is the only way in; instances from before user-data did this.
systemctl disable --now sshd.service sshd.socket 2> /dev/null || true
systemctl mask sshd.service sshd.socket > /dev/null

# Host scripts and units, from this release.
install -d -m 700 "$ROOT/bin" /etc/sentrara
install -m 700 "$release"/server/*.sh "$ROOT/bin/"
install -m 644 "$release"/server/sentrara-*.service "$release"/server/sentrara-*.timer \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable sentrara-duckdns.service sentrara-idle-stop.timer sentrara-backup.timer
systemctl start sentrara-idle-stop.timer sentrara-backup.timer
[ -s /etc/sentrara/duckdns-token ] || fail "/etc/sentrara/duckdns-token is missing"
grep -q '^BACKUP_BUCKET=.' /etc/sentrara/backup.env 2> /dev/null \
  || fail "/etc/sentrara/backup.env names no BACKUP_BUCKET"
systemctl start sentrara-duckdns.service
"$ROOT/bin/make-env.sh"

registry=${gateway%%/*}
aws ecr get-login-password --region "$REGION" \
  | docker login --username AWS --password-stdin "$registry" > /dev/null
pulled=0
docker pull -q "$gateway" && docker pull -q "$web" && pulled=1
# The token is good for 12 hours; it does not stay on disk.
docker logout "$registry" > /dev/null
[ "$pulled" = 1 ] || fail "pulling from ECR failed"
docker pull -q "$lender"

"$ROOT/bin/install.sh" "$tag" "$gateway" "$web" "$lender"

# Keep the images of the last two releases only.
keep=("$ROOT/current")
[ -e "$ROOT/previous" ] && keep+=("$ROOT/previous")
wanted=$(cat "${keep[@]/%//release.env}" | sed -n 's/^[A-Z_]*_IMAGE=//p')
docker image ls --digests --format '{{.Repository}}@{{.Digest}} {{.ID}}' \
  | grep -E "^(${ECR#^}|${LENDER_REPO#^})" \
  | while read -r reference id; do
    grep -qxF "$reference" <<< "$wanted" || docker image rm -f "$id" > /dev/null || true
  done

echo "deployed $tag"
"$ROOT/bin/compose.sh" ps --format '{{.Service}} {{.Status}}'
