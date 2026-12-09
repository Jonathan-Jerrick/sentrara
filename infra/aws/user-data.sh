#!/bin/bash
# First boot of the Sentrara server (Amazon Linux 2023, x86_64): Docker, a
# current Compose and buildx (the distribution's are too old), Docker's own log
# rotation, and a 2 GB swap file as the host's burst margin. Everything the
# stack needs after this arrives by digest at deploy time.
set -euo pipefail

COMPOSE_VERSION=v5.8.1
COMPOSE_SHA256=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359
BUILDX_VERSION=v0.39.1
BUILDX_SHA256=903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4

dnf -y install docker

plugins=/usr/local/lib/docker/cli-plugins
install -d -m 755 "$plugins"
fetch() {
  curl -fsSL --retry 5 -o "$2" "$1"
  echo "$3  $2" | sha256sum -c -
  chmod 755 "$2"
}
fetch "https://github.com/docker/compose/releases/download/${COMPOSE_VERSION}/docker-compose-linux-x86_64" \
  "$plugins/docker-compose" "$COMPOSE_SHA256"
fetch "https://github.com/docker/buildx/releases/download/${BUILDX_VERSION}/buildx-${BUILDX_VERSION}.linux-amd64" \
  "$plugins/docker-buildx" "$BUILDX_SHA256"

install -d -m 755 /etc/docker
cat > /etc/docker/daemon.json <<'JSON'
{"log-driver": "local", "log-opts": {"max-size": "20m", "max-file": "5"}}
JSON

if [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  echo '/swapfile none swap defaults 0 0' >> /etc/fstab
fi
swapon -a

# Session Manager is the only way in: nothing listens for SSH.
systemctl disable --now sshd.service sshd.socket 2> /dev/null || true
systemctl mask sshd.service sshd.socket

install -d -m 700 /opt/sentrara
systemctl enable --now docker
