#!/bin/bash
# Powers the instance off (its shutdown behaviour is stop) after IDLE_MINUTES
# with no request through Caddy and no Session Manager session or command.
# Run every 10 minutes by sentrara-idle-stop.timer; the clock starts at boot.
set -euo pipefail

IDLE_MINUTES=${IDLE_MINUTES:-180}
STAMP=/var/lib/sentrara/last-activity
mkdir -p /var/lib/sentrara

now=$(date +%s)
boot=$((now - $(cut -d. -f1 /proc/uptime)))
active=0
if pgrep -f 'ssm-session-worker|ssm-document-worker' > /dev/null; then
  active=1
elif docker inspect sentrara-web-1 > /dev/null 2>&1; then
  # Caddy logs one JSON line per request to the two sites; anything from this
  # machine itself is not a visitor. awk reads to the end, so no SIGPIPE.
  requests=$(docker logs --since 11m sentrara-web-1 2>&1 \
    | awk '/"remote_ip":/ && !/"remote_ip":"(127\.0\.0\.1|::1)"/ {n++} END {print n + 0}')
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
