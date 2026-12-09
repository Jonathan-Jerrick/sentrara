#!/bin/bash
# The demo server, from this Mac, with the `sentrara` AWS profile:
#
#   infra/aws/server.sh start | stop | status | url | logs [service]
#   infra/aws/server.sh deploy <tag>   a GitHub release's images, then the checks
#   infra/aws/server.sh check          the checks against the live hostnames
#   infra/aws/server.sh backup-check   a fresh backup, restored here from S3
#
# Everything on the server happens through Session Manager: no SSH, no keys.
# The checks need SENTRARA_LOGINS, the seed's logins file copied off the server
# (default ~/.sentrara/logins.txt).
set -euo pipefail

export AWS_PROFILE=${AWS_PROFILE:-sentrara} AWS_REGION=${AWS_REGION:-ap-south-2}
REPO=Jonathan-Jerrick/sentrara
CONSOLE=https://sentrara.duckdns.org
LENDER=https://sentrarademo.duckdns.org
LOGINS=${SENTRARA_LOGINS:-$HOME/.sentrara/logins.txt}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

die() {
  echo "server.sh: $*" >&2
  exit 1
}

instance() {
  local ids
  ids=$(aws ec2 describe-instances \
    --filters Name=tag:Name,Values=sentrara Name=tag:project,Values=sentrara \
    Name=instance-state-name,Values=pending,running,stopping,stopped \
    --query 'Reservations[].Instances[].InstanceId' --output text)
  [ "$(wc -w <<< "$ids")" -eq 1 ] || die "expected one sentrara instance, found: ${ids:-none}"
  echo "$ids"
}

# Runs a script as root on the instance; its output on stdout, status as ours.
remote() {
  local id=$1 script=$2 command status
  command=$(aws ssm send-command --instance-ids "$id" --document-name AWS-RunShellScript \
    --parameters "$(jq -nc --arg c "$script" '{commands: [$c], executionTimeout: ["1800"]}')" \
    --query Command.CommandId --output text)
  while :; do
    sleep 5
    status=$(aws ssm get-command-invocation --command-id "$command" --instance-id "$id" \
      --query Status --output text 2> /dev/null || echo Pending)
    case $status in Pending | InProgress | Delayed) continue ;; esac
    break
  done
  aws ssm get-command-invocation --command-id "$command" --instance-id "$id" \
    --query StandardOutputContent --output text
  aws ssm get-command-invocation --command-id "$command" --instance-id "$id" \
    --query StandardErrorContent --output text | sed '/^None$/d' >&2
  [ "$status" = Success ]
}

healthy() {
  curl -fsS -o /dev/null --max-time 10 "$CONSOLE/ready" \
    && curl -fsS -o /dev/null --max-time 10 "$LENDER/"
}

wait_healthy() {
  for _ in $(seq 90); do
    healthy && return 0
    sleep 10
  done
  return 1
}

start() {
  local id
  id=$(instance)
  aws ec2 start-instances --instance-ids "$id" > /dev/null
  aws ec2 wait instance-running --instance-ids "$id"
  echo "running; waiting for both sites (DNS, certificates, health) …"
  wait_healthy || die "not healthy after 15 minutes: try 'server.sh logs'"
  url
}

stop() {
  local id
  id=$(instance)
  aws ec2 stop-instances --instance-ids "$id" > /dev/null
  aws ec2 wait instance-stopped --instance-ids "$id"
  echo "stopped"
}

status() {
  local id
  id=$(instance)
  aws ec2 describe-instances --instance-ids "$id" \
    --query 'Reservations[0].Instances[0].[InstanceId,State.Name,PublicIpAddress,LaunchTime]' \
    --output text
  for host in sentrara.duckdns.org sentrarademo.duckdns.org; do
    echo "$host -> $(dig +short "$host" | tail -1)"
  done
  if healthy; then echo "both sites healthy"; else echo "not healthy"; fi
}

url() {
  echo "console and API: $CONSOLE"
  echo "Demo Lender:     $LENDER"
}

logs() {
  local service=${1:-}
  [[ -z $service || $service =~ ^[a-z-]+$ ]] || die "not a service name"
  remote "$(instance)" "/opt/sentrara/bin/compose.sh logs --no-color --tail 200 $service"
}

# One-time signup codes, minted on the server; never SIGNUP_SECRET.
mint_codes() {
  remote "$1" "/opt/sentrara/bin/compose.sh run --rm --no-deps -T ops mint-signup-codes --count $2 --minutes 60 2> /dev/null"
}

check() {
  local id minted codes
  id=$(instance)
  [ -f "$LOGINS" ] || die "no logins file at $LOGINS: copy /root/sentrara-logins.txt from the server"
  minted=$(mint_codes "$id" 6) || die "minting signup codes failed"
  read -r -a codes <<< "$(tr '\n' ' ' <<< "$minted")"
  [ "${#codes[@]}" -eq 6 ] || die "expected 6 signup codes"
  cd "$ROOT"
  local failed=() python=.venv/bin/python
  export PYTHONPATH=.
  SIGNUP_CODES="${codes[*]:0:2}" $python infra/persona_check.py --base "$CONSOLE" --remote \
    || failed+=(persona)
  SIGNUP_CODES="${codes[*]:2:2}" $python infra/security_check.py --base "$CONSOLE" \
    --lender-site "$LENDER" --remote || failed+=(security)
  SIGNUP_CODES="${codes[4]}" $python infra/fuzz_check.py --base "$CONSOLE" --seconds 120 \
    || failed+=(fuzz)
  SIGNUP_CODES="${codes[5]}" $python infra/browser_check.py --base "$CONSOLE" \
    --lender "$LENDER" --logins "$LOGINS" --no-groq || failed+=(browser)
  if [ ${#failed[@]} -gt 0 ]; then
    echo "failed: ${failed[*]}" >&2
    return 1
  fi
  echo "every check passed"
}

backup_bucket() {
  local name
  name=$(aws s3api list-buckets --prefix sentrara-backups- --bucket-region "$AWS_REGION" \
    --query 'Buckets[].Name' --output text)
  [[ $name =~ ^sentrara-backups-[a-z0-9-]+$ ]] || die "expected one sentrara-backups- bucket, found: ${name:-none}"
  echo "$name"
}

# Row counts that a restore must reproduce, and the ledger's head.
COUNTS="SELECT concat_ws(' ', (SELECT count(*) FROM identity.organizations),
  (SELECT count(*) FROM identity.members), (SELECT count(*) FROM ledger.call_records),
  (SELECT count(*) FROM audit.events), (SELECT count(*) FROM governance.policies),
  (SELECT row_hash FROM ledger.call_records ORDER BY organization_id, seq DESC LIMIT 1))"
POSTGRES_IMAGE=postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71

# A fresh backup on the server, then that copy fetched from S3 to this Mac and
# restored into a throwaway Postgres with no network: the counts must match.
backup_check() {
  local id bucket key live restored work name=sentrara-restore-check
  id=$(instance)
  bucket=$(backup_bucket)
  remote "$id" "systemctl start sentrara-backup.service && journalctl -u sentrara-backup.service -n 1 -o cat" \
    || die "the backup on the server failed"
  live=$(remote "$id" "/opt/sentrara/bin/compose.sh exec -T postgres sh -c 'psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -tA' <<'SQL'
$COUNTS
SQL")
  key=$(aws s3api list-objects-v2 --bucket "$bucket" --prefix backups/ \
    --query 'sort_by(Contents, &LastModified)[-1].Key' --output text)
  [[ $key =~ ^backups/sentrara-[0-9]{8}-[0-9]{6}\.sql\.gz$ ]] || die "no backup in the bucket"
  work=$(mktemp -d)
  # The dump holds customer data: it lives only as long as this check.
  trap 'docker rm -f "$name" > /dev/null 2>&1; rm -rf "$work"' EXIT
  chmod 700 "$work"
  aws s3api get-object --bucket "$bucket" --key "$key" "$work/dump.sql.gz" > /dev/null
  docker run -d --name "$name" --network none -e POSTGRES_PASSWORD=restore-check \
    -e POSTGRES_USER=sentrara -e POSTGRES_DB=sentrara "$POSTGRES_IMAGE" > /dev/null
  for _ in $(seq 30); do
    docker exec "$name" pg_isready -q -U sentrara 2> /dev/null && break
    sleep 1
  done
  # The roles the dump grants to and that own its objects, so it restores whole.
  gunzip -c "$work/dump.sql.gz" | grep -oE '(OWNER TO|TO) [a-z_]+;' | awk '{print $NF}' \
    | tr -d ';' | sort -u | sed 's/.*/CREATE ROLE & ;/' \
    | docker exec -i "$name" psql -q -U sentrara -d sentrara > /dev/null
  gunzip -c "$work/dump.sql.gz" \
    | docker exec -i "$name" psql -q -v ON_ERROR_STOP=1 -U sentrara -d sentrara > /dev/null \
    || die "the dump from S3 did not restore"
  restored=$(docker exec -i "$name" psql -U sentrara -d sentrara -tA <<< "$COUNTS")
  echo "restored $key ($(du -h "$work/dump.sql.gz" | cut -f1))"
  if [ "$live" = "$restored" ]; then
    echo "counts and ledger head match: organisations, members, calls, audit events, policies = ${live% *}"
  else
    die "the restore differs from the live database"
  fi
}

deploy() {
  local tag=${1:-} id manifest gateway web config lender
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "usage: deploy <tag>"
  manifest=$(gh release download "$tag" -R "$REPO" -p release-manifest.json -O -)
  gateway=$(jq -er .gateway <<< "$manifest")
  web=$(jq -er .web <<< "$manifest")
  config=$(jq -er .config <<< "$manifest")
  lender=$(jq -er .lender <<< "$manifest")
  local digest='@sha256:[0-9a-f]{64}$' account registry
  # These go into a command run as root: nothing but digests gets that far.
  [[ $gateway =~ ^sentrara/gateway${digest} ]] || die "the manifest's gateway is not a digest"
  [[ $web =~ ^sentrara/web${digest} ]] || die "the manifest's web is not a digest"
  [[ $config =~ ^sentrara/config${digest} ]] || die "the manifest's config is not a digest"
  [[ $lender =~ ^ghcr\.io/jonathan-jerrick/sentrara-demo-lender${digest} ]] \
    || die "the manifest's lender is not a GHCR digest"
  # The manifest is public and names no account: the registry is this profile's.
  account=$(aws sts get-caller-identity --query Account --output text)
  [[ $account =~ ^[0-9]{12}$ ]] || die "could not read the AWS account"
  registry=$account.dkr.ecr.$AWS_REGION.amazonaws.com
  gateway=$registry/$gateway web=$registry/$web config=$registry/$config
  id=$(instance)
  [ "$(aws ec2 describe-instances --instance-ids "$id" \
    --query 'Reservations[0].Instances[0].State.Name' --output text)" = running ] \
    || die "the instance is not running: server.sh start"

  local previous
  previous=$(remote "$id" 'basename "$(readlink -e /opt/sentrara/current)" 2> /dev/null || true')
  [[ -z $previous || $previous =~ ^v[0-9A-Za-z.-]+$ ]] || die "unexpected live release: $previous"
  echo "deploying $tag (live: ${previous:-nothing})"
  if ! remote "$id" "set -euo pipefail
registry=${config%%/*}
aws ecr get-login-password --region $AWS_REGION | docker login --username AWS --password-stdin \$registry > /dev/null
docker pull -q $config > /dev/null
docker logout \$registry > /dev/null
dir=/opt/sentrara/releases/$tag
rm -rf \$dir.new && mkdir -p \$dir.new
cid=\$(docker create $config none)
docker cp \$cid:/release/. \$dir.new
docker rm \$cid > /dev/null
rm -rf \$dir && mv \$dir.new \$dir
bash \$dir/server/deploy.sh $tag $gateway $web $lender"; then
    rollback "$id" "$previous" "the deploy failed"
  fi
  if ! check; then
    rollback "$id" "$previous" "a check failed"
  fi
  echo "$tag is live and every check passed"
}

rollback() {
  local id=$1 previous=$2 why=$3
  if [ -z "$previous" ]; then
    die "$why, and there is no earlier release to go back to"
  fi
  echo "$why: redeploying $previous" >&2
  remote "$id" "bash /opt/sentrara/releases/$previous/server/deploy.sh restore $previous" \
    || die "the rollback to $previous failed too: server.sh logs"
  die "$why; $previous is live again"
}

case ${1:-} in
  start | stop | status | url | check) "$1" ;;
  backup-check) backup_check ;;
  logs) logs "${2:-}" ;;
  deploy) deploy "${2:-}" ;;
  *) die "usage: server.sh start|stop|status|url|logs [service]|deploy <tag>|check|backup-check" ;;
esac
