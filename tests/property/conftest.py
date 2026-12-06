"""Hypothesis profiles for the property tests.

`ci` is the default: derandomised so a failure in CI is the same failure on a
laptop, and no example database, so nothing is written into the tree.
`thorough` (HYPOTHESIS_PROFILE=thorough) runs ten times the examples, for a
deliberate hunt rather than every run.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

# Hypothesis writes a patch for every failing example, xfailed ones included;
# outside the tree, so a run never leaves files to be committed by mistake.
os.environ.setdefault(
    "HYPOTHESIS_STORAGE_DIRECTORY", str(Path(tempfile.gettempdir()) / "sentrara-hypothesis")
)

from hypothesis import settings

settings.register_profile(
    "ci", max_examples=200, deadline=None, derandomize=True, database=None, print_blob=True
)
settings.register_profile(
    "thorough",
    max_examples=2000,
    deadline=None,
    derandomize=True,
    database=None,
    print_blob=True,
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))
