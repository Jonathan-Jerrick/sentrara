#!/bin/bash
# The nightly backup: one pg_dump into the backups volume (kept BACKUP_KEEP_DAYS
# days here), then a copy of that dump to the S3 bucket named in
# /etc/sentrara/backup.env. The instance role may only put objects under
# backups/: it cannot read, list, delete or overwrite them, so a compromised
# server cannot reach older copies. Run by sentrara-backup.service.
set -euo pipefail

ROOT=/opt/sentrara
REGION=ap-south-2
VOLUME=/var/lib/docker/volumes/sentrara_backups/_data

# shellcheck source=/dev/null
. /etc/sentrara/backup.env
[[ ${BACKUP_BUCKET:-} =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] \
  || { echo "backup: no valid BACKUP_BUCKET in /etc/sentrara/backup.env" >&2; exit 1; }

"$ROOT/bin/compose.sh" --profile backup run --rm --no-deps -e BACKUP_ONCE=1 backup

dump=$(find "$VOLUME" -maxdepth 1 -name 'sentrara-*.sql.gz' -printf '%T@ %p\n' \
  | sort -n | tail -1 | cut -d' ' -f2-)
[ -n "$dump" ] || { echo "backup: no dump in $VOLUME" >&2; exit 1; }
name=$(basename "$dump")
# If-None-Match: the bucket refuses a put that would replace an object.
aws s3api put-object --region "$REGION" --bucket "$BACKUP_BUCKET" --key "backups/$name" \
  --body "$dump" --server-side-encryption AES256 --if-none-match '*' \
  --checksum-algorithm SHA256 > /dev/null
echo "backup copied: s3://$BACKUP_BUCKET/backups/$name"
