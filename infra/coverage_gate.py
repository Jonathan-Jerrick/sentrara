"""The coverage floors coverage.py cannot express itself: a stricter one for each
part of the security core. Reads the JSON report `pytest --cov` wrote.

    coverage json -o coverage.json && python infra/coverage_gate.py coverage.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

FLOORS = {
    "app/modules/identity/": 95.0,
    "app/core/": 95.0,
    "app/modules/gateway/": 95.0,
    "app/modules/ledger/": 95.0,
    "app/modules/audit/": 95.0,
}


def percent(files: dict[str, dict[str, dict[str, int]]], prefix: str) -> float:
    """Lines and branches together, as coverage.py counts its own total."""
    hit = total = 0
    for name, data in files.items():
        if name.startswith(prefix):
            summary = data["summary"]
            hit += summary["covered_lines"] + summary.get("covered_branches", 0)
            total += summary["num_statements"] + summary.get("num_branches", 0)
    return 100.0 * hit / total if total else 100.0


def main(argv: list[str]) -> int:
    report = json.loads(Path(argv[1]).read_text())
    failed = False
    for prefix, floor in FLOORS.items():
        got = percent(report["files"], prefix)
        ok = got >= floor
        failed |= not ok
        print(f"{'ok  ' if ok else 'FAIL'} {prefix:<24} {got:6.2f}%  (floor {floor:.0f}%)")
    print(f"     {'app/ (total)':<24} {report['totals']['percent_covered']:6.2f}%  (floor 90%)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
