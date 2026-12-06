"""CSV export cells: none is read as a formula, and the offline verifier gets
back exactly the value that was hashed."""

from __future__ import annotations

import csv
import io
import sys
from pathlib import Path
from typing import Any

from hypothesis import given
from hypothesis import strategies as st

from app.core import csvsafe

# The verifier ships as a standalone script, not part of the app package.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "infra"))
import verify_export

# What the module documents as a formula trigger in the first character.
TRIGGERS = "=+-@\t\r"

# Strings that open with runs of apostrophes and triggers, the shapes the
# neutralisation has to stay reversible on, mixed with anything at all.
cells = st.one_of(
    st.text(),
    st.builds(
        lambda quotes, trigger, rest: "'" * quotes + trigger + rest,
        st.integers(min_value=0, max_value=4),
        st.sampled_from(TRIGGERS),
        st.text(),
    ),
    st.text(alphabet=st.sampled_from(["'", *TRIGGERS, " ", "a", "1", "\n"])),
)


@given(cells)
def test_no_neutralised_cell_starts_with_a_trigger(value: str) -> None:
    out = csvsafe.neutralise(value)
    assert isinstance(out, str)
    assert not out or out[0] not in TRIGGERS
    # Untouched unless it is risky or would be mistaken for an escaped one.
    if not value.lstrip("'")[:1] or value.lstrip("'")[0] not in TRIGGERS:
        assert out == value


@given(cells)
def test_the_verifier_restores_every_cell_exactly(value: str) -> None:
    out = csvsafe.neutralise(value)
    assert verify_export.restore(out) == value


@given(st.one_of(st.integers(), st.floats(allow_nan=False), st.none(), st.booleans()))
def test_values_that_are_not_strings_pass_through(value: Any) -> None:
    assert csvsafe.neutralise(value) is value


@given(st.lists(st.lists(cells, min_size=3, max_size=3), min_size=1, max_size=5))
def test_a_written_export_reads_back_to_the_hashed_values(rows: list[list[str]]) -> None:
    # Written as `exports.build._csv` writes, read as `verify_export.load` reads.
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["a", "b", "c"])
    for row in rows:
        writer.writerow(csvsafe.row(row))
    read = [
        [verify_export.restore(line[k]) for k in ("a", "b", "c")]
        for line in csv.DictReader(io.StringIO(out.getvalue()))
    ]
    assert read == rows
