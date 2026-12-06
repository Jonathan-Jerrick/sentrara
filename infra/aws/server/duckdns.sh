#!/bin/bash
# Points both DuckDNS names at this instance's current public address. Runs at
# boot before Docker, so Caddy never asks Let's Encrypt for a name that still
# points at the previous address. The token stays in a root-only file and is
# passed to curl on stdin, never on a command line.
set -euo pipefail

TOKEN_FILE=/etc/sentrara/duckdns-token
DOMAINS=sentrara,sentrarademo

[ -s "$TOKEN_FILE" ] || { echo "no DuckDNS token in $TOKEN_FILE" >&2; exit 1; }
imds=$(curl -fsS -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" http://169.254.169.254/latest/api/token)
ip=$(curl -fsS -H "X-aws-ec2-metadata-token: $imds" http://169.254.169.254/latest/meta-data/public-ipv4)

for attempt in 1 2 3 4 5 6; do
  answer=$(printf 'url = "https://www.duckdns.org/update?domains=%s&token=%s&ip=%s"\n' \
    "$DOMAINS" "$(tr -d '[:space:]' < "$TOKEN_FILE")" "$ip" | curl -fsS --max-time 10 -K - || true)
  if [ "$answer" = "OK" ]; then
    echo "DuckDNS: $DOMAINS -> $ip"
    exit 0
  fi
  echo "DuckDNS update attempt $attempt failed" >&2
  sleep $((attempt * 5))
done
exit 1
