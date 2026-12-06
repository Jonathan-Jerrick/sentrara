"""Sentrara's own training loop, run by the vendor, not by a company:

    python -m app.training export --since 2026-11-01 --out bundle.cpb
    python -m app.training record-run --result run.json

`export` writes a sealed bundle, records which customers (internal ids) it holds,
and prints its hash and counts, never text. `record-run` stores what the Colab
notebook reported for that bundle, and refuses a bundle this server did not
export or one holding a customer erased since."""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import orjson
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.db.models import (
    Organization,
    TrainingExport,
    TrainingExportCustomer,
    TrainingRun,
    TrainingRunOrganization,
)
from app.db.session import dispose, session_scope
from app.modules.privacy import keys
from app.training import bundle


class RunResult(BaseModel):
    bundle_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    samples: int = Field(ge=0)
    counts: dict[str, Any] = Field(default_factory=dict)
    by_organization: dict[str, int] = Field(default_factory=dict)
    metrics: dict[str, Any] = Field(default_factory=dict)
    model_versions: dict[str, Any] = Field(default_factory=dict)


class Refused(Exception):
    """record-run will not store this bundle's run."""


async def export(since: datetime, *, include_demo: bool = False) -> tuple[bytes, dict[str, Any]]:
    async with session_scope() as session:
        contents = await bundle.gather(session, since, include_demo=include_demo)
        raw = bundle.seal(contents, keys.training_key())
        record = TrainingExport(
            bundle_sha256=bundle.digest(raw), since=since, samples=len(contents["samples"])
        )
        session.add(record)
        await session.flush()
        held = {(s["end_user_id"], s["organization_id"]) for s in contents["samples"]}
        session.add_all(
            TrainingExportCustomer(
                export_id=record.id, end_user_id=end_user, organization_id=organization
            )
            for end_user, organization in held
        )
    return raw, contents["manifest"]


def write(out: Path, raw: bytes) -> None:
    out.touch(mode=0o600, exist_ok=True)
    out.chmod(0o600)
    out.write_bytes(raw)


async def record_run(result: RunResult) -> str:
    async with session_scope() as session:
        exported = (
            await session.execute(
                select(TrainingExport).where(TrainingExport.bundle_sha256 == result.bundle_sha256)
            )
        ).scalar_one_or_none()
        if exported is None:
            raise Refused("this bundle was not exported from this server")
        erased = (
            await session.execute(
                select(TrainingExportCustomer.end_user_id).where(
                    TrainingExportCustomer.export_id == exported.id,
                    TrainingExportCustomer.erased_at.is_not(None),
                )
            )
        ).first()
        if erased is not None:
            raise Refused(
                "this bundle holds a customer erased since it was exported; "
                "delete it and export again"
            )
        known = set(
            (
                await session.execute(
                    select(Organization.id).where(Organization.id.in_(list(result.by_organization)))
                )
            ).scalars()
        )
        run = TrainingRun(
            bundle_sha256=result.bundle_sha256,
            samples=result.samples,
            counts=result.counts,
            metrics=result.metrics,
            model_versions=result.model_versions,
        )
        session.add(run)
        await session.flush()
        for organization_id, samples in result.by_organization.items():
            if any(str(k) == organization_id for k in known):
                session.add(
                    TrainingRunOrganization(
                        run_id=run.id, organization_id=organization_id, samples=samples
                    )
                )
        return str(run.id)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.training")
    commands = parser.add_subparsers(dest="command", required=True)
    exporting = commands.add_parser("export", help="write a sealed training bundle")
    exporting.add_argument("--since", required=True, help="YYYY-MM-DD")
    exporting.add_argument("--out", required=True, type=Path)
    exporting.add_argument(
        "--include-demo",
        action="store_true",
        help="keep samples on demo-model calls, for a demo run of the loop",
    )
    recording = commands.add_parser("record-run", help="record a notebook run's result")
    recording.add_argument("--result", required=True, type=Path)
    args = parser.parse_args(argv)

    async def run() -> dict[str, Any]:
        try:
            if args.command == "export":
                since = datetime.fromisoformat(args.since).replace(tzinfo=UTC)
                raw, manifest = await export(since, include_demo=args.include_demo)
                write(args.out, raw)
                return {"bundle": str(args.out), "sha256": bundle.digest(raw), **manifest}
            result = RunResult.model_validate(orjson.loads(args.result.read_bytes()))
            return {"run_id": await record_run(result)}
        finally:
            await dispose()

    try:
        report = asyncio.run(run())
    except Refused as refused:
        sys.stderr.write(f"refused: {refused}\n")
        return 1
    # Counts and hashes only.
    sys.stdout.write(orjson.dumps(report, option=orjson.OPT_INDENT_2).decode() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
