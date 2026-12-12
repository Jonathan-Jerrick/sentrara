#!/bin/bash
# Powers the instance off (its shutdown behaviour is stop) after IDLE_MINUTES
# with no request to either site's hostname and no Session Manager session or
# command. Scanners probing the bare IP do not count as use.
# Run every 10 minutes by sentrara-idle-stop.timer; the clock starts at boot.
set -euo pipefail

IDLE_MINUTES=${IDLE_MINUTES:-180}
SITES=${SITES:-sentrara.duckdns.org sentrarademo.duckdns.org}
STAMP=${STAMP:-/var/lib/sentrara/last-activity}
mkdir -p "$(dirname "$STAMP")"

now=$(date +%s)
boot=$((now - $(cut -d. -f1 /proc/uptime)))
active=0
if pgrep -f 'ssm-session-worker|ssm-document-worker' > /dev/null; then
  active=1
elif docker inspect sentrara-web-1 > /dev/null 2>&1; then
  # Caddy logs one JSON line per request; only those naming one of the sites
  # in their Host header, from somewhere other than this machine, are use.
  # awk reads to the end, so no SIGPIPE.
  requests=$(docker logs --since 11m sentrara-web-1 2>&1 | awk -v sites="$SITES" '
    BEGIN { n = split(sites, s, " "); for (i = 1; i <= n; i++) want["\"host\":\"" s[i] "\""] = 1 }
    /"remote_ip":"(127\.0\.0\.1|::1)"/ { next }
    match($0, /"host":"[^"]*"/) && (substr($0, RSTART, RLENGTH) in want) { c++ }
    END { print c + 0 }')
  [ "$requests" -gt 0 ] && active=1
fi
[ "$active" = 1 ] && touch "$STAMP"

last=$(stat -c %Y "$STAMP" 2> /dev/null || echo 0)
[ "$last" -lt "$boot" ] && last=$boot
idle=$(((now - last) / 60))
if [ "$idle" -ge "$IDLE_MINUTES" ]; then
  logger -t sentrara-idle-stop "no use for ${idle} minutes: stopping the instance"
  systemctl poweroff
fi
