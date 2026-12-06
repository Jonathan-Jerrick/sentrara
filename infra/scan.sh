#!/bin/sh
# The repeatable scan: every tool pinned, every finding triaged in
# infra/scan/baseline/, anything new fails. Part of done, and of CI (--no-zap).
#   infra/scan.sh [--no-zap] [--only semgrep,gitleaks,...] [--record]
set -eu
exec python3 "$(dirname "$0")/scan/scan.py" "$@"
