"""The fuzz check's allow-list: what an entry excuses, and what it cannot."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from infra import fuzz_check

FAILURE = {
    "check": "positive_data_acceptance",
    "operation": "GET /api/v1/policies/{policy_id}/revisions",
    "status": "422",
    "uri": "http://sentrara/api/v1/policies/None/revisions",
    "nul": "no",
}


def test_every_entry_has_a_reason_and_every_wildcard_names_its_request() -> None:
    entries = fuzz_check.allowed()
    assert entries
    assert all(e["reason"].strip() for e in entries)
    assert all(e.get("path_segment") or e.get("nul") for e in entries if e["operation"] == "*")


def test_a_wildcard_matches_only_the_request_it_names() -> None:
    entries = fuzz_check.allowed()
    assert fuzz_check.is_allowed(FAILURE, "admin", entries)
    # The same status on a real path is not excused.
    assert not fuzz_check.is_allowed(
        {**FAILURE, "uri": "http://sentrara/api/v1/policies"}, "admin", entries
    )
    assert not fuzz_check.is_allowed(
        {**FAILURE, "uri": "http://sentrara/api/v1/Nonesuch"}, "admin", entries
    )


def test_a_wildcard_without_a_request_marker_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loose = {"check": "positive_data_acceptance", "operation": "*", "status": "422", "reason": "x"}
    listed = tmp_path / "allowed.json"
    listed.write_text(json.dumps({"allowed": [loose]}))
    monkeypatch.setattr(fuzz_check, "ALLOWED", listed)
    with pytest.raises(SystemExit):
        fuzz_check.allowed()
