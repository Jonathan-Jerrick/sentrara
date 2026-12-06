"""CSV cells a spreadsheet cannot run, and the offline verifier undoing exactly that."""

from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

import pytest

from app.core import csvsafe
from app.modules.reports import evidence

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "infra"))
import verify_export

CASES = [
    '=HYPERLINK("http://x","y")',
    "+1-800-555",
    "-5",
    "@SUM(A1)",
    "\tTAB",
    "\rCR",
    "'=already",
    "''+twice",
    "plain",
    "'apostrophe only",
    "",
    "a=b",
]


@pytest.mark.parametrize("value", CASES)
def test_the_verifier_gets_back_exactly_what_was_written(value: str) -> None:
    written = csvsafe.neutralise(value)
    assert str(written)[:1] not in {"=", "+", "-", "@", "\t", "\r"}
    assert verify_export.restore(written) == value


def test_numbers_are_left_alone() -> None:
    assert csvsafe.row([-1, 2.5, None, "=x"]) == [-1, 2.5, None, "'=x"]


def test_the_evidence_packs_tables_are_neutralised_too() -> None:
    written = evidence._csv(["policy", "approved by"], [["=cmd|' /C calc'!A0", "owner"]])
    (header, row) = list(csv.reader(io.StringIO(written.decode())))
    assert header == ["policy", "approved by"]
    assert row[0] == "'=cmd|' /C calc'!A0"


def test_the_console_never_renders_raw_html() -> None:
    """Model output and anything a customer typed is shown as text, never HTML."""
    folder = Path(__file__).resolve().parents[1] / "console" / "src"
    if not folder.is_dir():
        pytest.skip("the console is not in this copy of the tree (mutation testing)")
    found = []
    for path in folder.rglob("*.ts*"):
        # Tests build a DOM to render into; they render no content.
        if ".test." in path.name or "test" in path.relative_to(folder).parts:
            continue
        text = path.read_text()
        if "dangerouslySetInnerHTML" in text or ".innerHTML" in text:
            found.append(path.name)
    assert not found
