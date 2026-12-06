"""CSV cells a spreadsheet cannot run.

A cell that starts with =, +, -, @, a tab or a carriage return is read as a
formula by Excel, LibreOffice and Sheets, so a customer id like
`=HYPERLINK("http://…")` would run when an auditor opens an export. Such a
cell gets an apostrophe in front, which spreadsheets treat as "this is text".

A cell that already starts with apostrophes followed by one of those
characters gets one more, so the change can be undone exactly: the offline
verifier removes one apostrophe from every cell matching `'+[=+\\-@\\t\\r]` and
gets back the value that was hashed.
"""

from __future__ import annotations

import re
from typing import Any

_RISKY = re.compile(r"^'*[=+\-@\t\r]")


def neutralise(value: Any) -> Any:
    """Strings only: a number a spreadsheet reads as negative is not a formula."""
    if isinstance(value, str) and _RISKY.match(value):
        return "'" + value
    return value


def row(values: list[Any]) -> list[Any]:
    return [neutralise(v) for v in values]
