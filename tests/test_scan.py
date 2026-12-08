"""The scan's baseline rules for image vulnerabilities (infra/scan/scan.py)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "infra" / "scan" / "scan.py"
_spec = importlib.util.spec_from_file_location("scan", _PATH)
assert _spec is not None
assert _spec.loader is not None
scan = importlib.util.module_from_spec(_spec)
sys.modules["scan"] = scan  # dataclasses look the module up by name
_spec.loader.exec_module(scan)

CVE = "sentrara-web|CVE-2026-78661"
CADDY = {CVE: "golang.org/x/net (inside Caddy 2.11.9)"}


def _finding(*packages: str, fixable: bool = True) -> object:
    return scan.Finding(CVE, "web: x/net", fixable=fixable, packages=packages)


def test_an_upstream_entry_covers_only_the_packages_it_names() -> None:
    accepted = {CVE: "inside Caddy"}
    assert scan.unaccepted([_finding("golang.org/x/net")], accepted, CADDY) == []
    # The same vulnerability in a package we could update ourselves fails.
    mixed = _finding("golang.org/x/net", "libxml2")
    assert scan.unaccepted([mixed], accepted, CADDY) == [mixed]


def test_a_fixable_finding_without_an_upstream_entry_fails_even_when_baselined() -> None:
    fixable = _finding("zlib")
    assert scan.unaccepted([fixable], {CVE: "reason"}, {}) == [fixable]
    assert scan.unaccepted([_finding("zlib", fixable=False)], {CVE: "reason"}, {}) == []


def test_recording_keeps_existing_entries_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = {
        "id": CVE,
        "packages": CADDY[CVE],
        "upstream": "caddy:2-alpine",
        "reason": "Caddy has not shipped the fix.",
    }
    (tmp_path / "trivy-images.json").write_text(json.dumps({"accepted": [entry]}))
    monkeypatch.setattr(scan, "BASELINES", tmp_path)
    scan.record("trivy-images", [scan.Finding("sentrara-web|CVE-2026-1", "new one")])
    written = json.loads((tmp_path / "trivy-images.json").read_text())["accepted"]
    assert entry in written
    assert scan.upstream_fixes("trivy-images") == CADDY


def test_a_zap_target_is_keyed_by_its_port_locally_and_its_hostname_live() -> None:
    assert scan.site_key("http://host.docker.internal:8080") == "8080"
    assert scan.site_key("https://sentrara.duckdns.org") == "sentrara.duckdns.org"
    assert scan.site_key("https://sentrarademo.duckdns.org/") == "sentrarademo.duckdns.org"
