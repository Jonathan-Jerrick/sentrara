"""Check a Sentrara export offline, without trusting the website.

    python verify_export.py call-records-....zip --public-key <hex from the website>
    python verify_export.py audit-events-....json --public-key <hex>

Needs Python 3.10+ and the `cryptography` package, nothing else. It recomputes
every row's hash from the covered fields exactly as exported, checks each row
links to the one before it (the first to the proof's start hash), that the last
is the proof's head, that every checkpoint names a row that is present and
matches, and that each Ed25519 signature is valid for the public key: the
checkpoints inside the range, and the signature over the export's own last row
made when it was exported.

Take the public key from the website (Audit log page), not from the export:
anyone can build a chain that agrees with itself, and a forger who could
rewrite the file could replace a key it carried. With no --public-key the
result is UNVERIFIED, unless --trust-embedded-key is given, and then the result
line says the key came from the file.

What a pass proves: Sentrara signed these rows, unaltered, as they stood
when the export was made (and, for rows up to a checkpoint, when that
checkpoint was signed). What it does not: that rows outside the range exist or
are intact, or anything about the columns outside the hash, which the result
lists for each hash version (under version 3, only the customer id and session
id, kept out so that erasure works). Under version 3 the findings are covered
through their SHA-256, which is checked against the findings the file carries.

A CSV cell that a spreadsheet would run as a formula (one starting with =, +,
-, @, a tab or a carriage return) was written with an apostrophe in front; a
cell already starting with apostrophes before one of those got one more. This
removes exactly one apostrophe from every cell matching `'+[=+-@\t\r]` before
hashing, which gives back the value that was hashed, and says how many it
changed.

Exit status 0 when everything holds, 1 when anything does not, 2 when there was
no trusted key to check against.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PREFIX = {"ledger": "v", "audit": "a"}
# The export's formula neutralisation, undone: see the module docstring.
_NEUTRALISED = re.compile(r"^'+[=+\-@\t\r]")
restored = 0


def restore(value: str) -> str:
    global restored
    if _NEUTRALISED.match(value):
        restored += 1
        return value[1:]
    return value


_FRAME = ("seq", "hash_version", "prev_hash", "row_hash")


def load(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The proof and the rows. Each row has the fields its hash covers
    (`covered`) and everything else the file carries for it (`readable`)."""
    raw = path.read_bytes()
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            proof = json.loads(archive.read("proof.json"))
            (name,) = [n for n in archive.namelist() if n.endswith(".csv")]
            text = archive.read(name).decode("utf-8")
        rows = []
        for raw_line in csv.DictReader(io.StringIO(text)):
            line = {k: restore(v) for k, v in raw_line.items()}
            version = int(line["hash_version"])
            fields = set(proof["covered_fields"].get(str(version)) or ())
            rows.append(
                {
                    "seq": int(line["seq"]),
                    "hash_version": version,
                    "prev_hash": line["prev_hash"],
                    "row_hash": line["row_hash"],
                    "covered": {f: line[f] for f in fields if f in line},
                    "readable": {
                        k: v for k, v in line.items() if k not in fields and k not in _FRAME
                    },
                }
            )
        return proof, rows
    document = json.loads(raw)
    rows = [{**row, "readable": row.get("extra") or {}} for row in document["rows"]]
    return document["proof"], rows


def row_hash(chain: str, version: int, prev: str, covered: dict[str, str]) -> str:
    body = json.dumps(covered, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{PREFIX[chain]}{version}|{prev}|{body}".encode()).hexdigest()


def _valid(public_key: str, signature: str | None, material: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
            bytes.fromhex(signature or ""), material
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def checkpoint_valid(public_key: str, chain: str, organization: str, mark: dict[str, Any]) -> bool:
    material = f"sentrara-checkpoint|{chain}|{organization}|{mark['seq']}|{mark['head_hash']}"
    return _valid(public_key, mark.get("signature"), material.encode())


def head_valid(public_key: str, chain: str, organization: str, head: dict[str, Any]) -> bool:
    material = (
        f"sentrara-export|{chain}|{organization}|{head['last_seq']}|{head['head_hash']}"
        f"|{head['exported_at']}"
    )
    return _valid(public_key, head.get("signature"), material.encode())


def _row_problem(
    proof: dict[str, Any], chain: str, row: dict[str, Any], prev: Any, expected_seq: Any
) -> tuple[str | None, str]:
    """What is wrong with one row in its place, or None and its recomputed hash."""
    seq = row["seq"]
    if seq != expected_seq:
        return f"row {seq}: expected sequence {expected_seq}; a row is missing or extra", ""
    if row["prev_hash"] != prev:
        return f"row {seq}: does not link to the row before it", ""
    version = str(row["hash_version"])
    fields = proof["covered_fields"].get(version)
    if fields is None:
        return f"row {seq}: unknown hash version {version}", ""
    covered = {f: str(row["covered"].get(f, "")) for f in fields}
    recomputed = row_hash(chain, int(version), prev, covered)
    if recomputed != row["row_hash"]:
        return f"row {seq}: its contents do not match its hash (altered)", ""
    findings = row["readable"].get("findings")
    if "findings_sha256" in fields and findings is not None:
        digest = hashlib.sha256(str(findings).encode()).hexdigest()
        if digest != covered["findings_sha256"]:
            return f"row {seq}: its findings do not match their hashed digest", ""
    return None, recomputed


def _signatures(
    proof: dict[str, Any], chain: str, public_key: str, by_seq: dict[int, str], head_hash: str
) -> tuple[list[str], list[str]]:
    """The checkpoints and the export's own signature, over a chain that holds."""
    problems: list[str] = []
    covers: list[str] = []
    first = proof["first_seq"]
    organization = proof["organization_id"]
    for mark in proof.get("checkpoints") or []:
        seq = mark["seq"]
        if by_seq.get(seq) != mark["head_hash"]:
            problems.append(f"checkpoint {seq}: its row is missing or differs")
        elif mark.get("algorithm") != "ed25519":
            problems.append(f"checkpoint {seq}: signed with {mark.get('algorithm')!r}, not ed25519")
        elif checkpoint_valid(public_key, chain, organization, mark):
            covers.append(f"checkpoint {seq} signs rows {first} to {seq} ({seq - first + 1} rows)")
        else:
            problems.append(f"checkpoint {seq}: the signature is not valid for this key")

    head = proof.get("export_signature")
    if not head:
        problems.append("the export carries no signature over its last row")
    elif head.get("last_seq") != proof.get("last_seq") or head.get("head_hash") != head_hash:
        problems.append("the export signature is over a different last row (altered)")
    elif head_valid(public_key, chain, organization, head):
        n = head["last_seq"] - first + 1
        covers.append(
            f"the export signature signs rows {first} to {head['last_seq']} ({n} rows), "
            f"made {head['exported_at']}"
        )
    else:
        problems.append("the export signature is not valid for this key")
    return problems, covers


def verify(
    proof: dict[str, Any], rows: list[dict[str, Any]], public_key: str
) -> tuple[list[str], list[str]]:
    """Every problem found (none means the export holds), and what each valid
    signature covers."""
    problems: list[str] = []
    chain = proof.get("chain")
    if chain not in PREFIX:
        return [f"unknown chain {chain!r}"], []
    if len(rows) != proof.get("rows"):
        problems.append(f"the proof says {proof.get('rows')} rows, the file has {len(rows)}")
    if not rows:
        return problems, []
    prev = proof.get("start_hash")
    expected_seq: Any = proof.get("first_seq")
    by_seq: dict[int, str] = {}
    for row in rows:
        problem, recomputed = _row_problem(proof, chain, row, prev, expected_seq)
        if problem is not None:
            problems.append(problem)
            break
        by_seq[row["seq"]] = recomputed
        prev = recomputed
        expected_seq += 1
    if problems:
        return problems, []
    if prev != proof.get("head_hash"):
        problems.append("the last row is not the proof's head")
    signed_problems, covers = _signatures(proof, chain, public_key, by_seq, str(prev))
    return problems + signed_problems, covers


def uncovered(proof: dict[str, Any], rows: list[dict[str, Any]]) -> dict[int, list[str]]:
    """Per hash version, the fields the file carries that no hash or signature
    covers. Findings count as covered where their digest is in the hash."""
    out: dict[int, set[str]] = {}
    for row in rows:
        version = row["hash_version"]
        fields = set(proof["covered_fields"].get(str(version)) or ())
        loose = set(row["readable"]) - fields
        if "findings_sha256" in fields:
            loose.discard("findings")
        out.setdefault(version, set()).update(loose)
    return {version: sorted(fields) for version, fields in sorted(out.items())}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Sentrara export offline.")
    parser.add_argument("export", type=Path)
    parser.add_argument("--public-key", help="hex, from the website's Audit log page")
    parser.add_argument(
        "--trust-embedded-key",
        action="store_true",
        help="check against the key inside the export; proves less, and the result says so",
    )
    args = parser.parse_args(argv)
    proof, rows = load(args.export)
    key = args.public_key or (proof.get("public_key") if args.trust_embedded_key else None)
    if not key:
        print("UNVERIFIED: no trusted key. Pass --public-key, copied from the website.")
        return 2
    problems, covers = verify(proof, rows, key)
    if problems:
        print(f"FAILED: {proof.get('chain')} export of {len(rows)} rows")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    trusted = (
        "" if args.public_key else " (key taken from the export itself, NOT independently trusted)"
    )
    print(
        f"OK{trusted}: {proof['chain']} export, {len(rows)} rows (sequence {proof.get('first_seq')} "
        f"to {proof.get('last_seq')}), head {proof.get('head_hash')}"
    )
    for line in covers:
        print(f"  {line}")
    if restored:
        print(
            f"  note: {restored} cells started with a character a spreadsheet runs as a "
            "formula and were written with an apostrophe in front; that apostrophe was "
            "removed before hashing."
        )
    for version, fields in uncovered(proof, rows).items():
        if not fields:
            continue
        count = sum(1 for row in rows if row["hash_version"] == version)
        why = (
            " They are kept outside the hash on purpose, so that an erasure can replace them."
            if set(fields) <= {"customer_id", "session_id", "member", "subjects"}
            else ""
        )
        print(
            f"  Hash version {version} ({count} rows): not covered by any hash or signature, "
            f"so a change to them goes undetected: {', '.join(fields)}.{why}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
