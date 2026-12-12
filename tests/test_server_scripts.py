"""The server's host scripts, run for real with docker and systemd stubbed."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
IDLE_STOP = ROOT / "infra/aws/server/idle-stop.sh"

# /proc/uptime and GNU stat: the script is written for the server's Linux.
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux host script")


def access(host: str, remote_ip: str = "203.0.113.9") -> str:
    request = {"remote_ip": remote_ip, "host": host, "method": "GET", "uri": "/"}
    # Caddy writes compact JSON.
    line = {"level": "info", "logger": "http.log.access", "request": request}
    return json.dumps(line, separators=(",", ":"))


def touched(tmp_path: Path, log_lines: list[str]) -> bool:
    """Runs idle-stop once over these Caddy log lines; True if it saw use."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    logs = tmp_path / "caddy.log"
    logs.write_text("\n".join(log_lines) + "\n")
    stubs = {
        "docker": f'[ "$1" = logs ] && cat "{logs}"; exit 0',
        "pgrep": "exit 1",
        "systemctl": f'echo "$@" >> "{tmp_path}/systemctl"',
        "logger": "exit 0",
    }
    for name, body in stubs.items():
        stub = bin_dir / name
        stub.write_text(f"#!/bin/bash\n{body}\n")
        stub.chmod(0o755)
    stamp = tmp_path / "last-activity"
    stamp.touch()
    os.utime(stamp, (0, 0))
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "STAMP": str(stamp),
        "IDLE_MINUTES": "1000000",
    }
    subprocess.run(["bash", str(IDLE_STOP)], env=env, check=True)
    assert not (tmp_path / "systemctl").exists()
    return stamp.stat().st_mtime > 0


def test_requests_to_either_site_count_as_use(tmp_path: Path) -> None:
    assert touched(tmp_path, [access("sentrarademo.duckdns.org")])


def test_probes_of_the_bare_address_do_not_count(tmp_path: Path) -> None:
    lines = [access("18.61.3.251"), access(""), access("scanner.example")]
    assert not touched(tmp_path, lines)


def test_this_machine_calling_its_own_site_does_not_count(tmp_path: Path) -> None:
    assert not touched(tmp_path, [access("sentrara.duckdns.org", remote_ip="127.0.0.1")])
