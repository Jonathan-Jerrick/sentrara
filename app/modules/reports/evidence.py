"""The evidence pack: a zip of a printable HTML report, CSV and JSON attachments,
the ledger export with its proof (and the audit log's, for a requester who may
read it), the verification results, the controls map and the offline verifier.
Metadata only: no message text, no customer ids outside the call records."""

from __future__ import annotations

import csv
import html
import io
import math
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import orjson
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import csvsafe, signing
from app.core.config import get_settings
from app.core.hashing import covered_fields
from app.db.models import (
    DataRequest,
    Dispute,
    Erasure,
    Export,
    Incident,
    Member,
    Policy,
    PolicyRevision,
)
from app.modules.audit import chain as audit_chain
from app.modules.exports import build as exports
from app.modules.ledger import router as ledger
from app.modules.reports import controls, monthly
from app.modules.reports.accuracy import MEASURED

DISCLAIMER = (
    "This pack is evidence for the company's own assessment of its obligations. It is not "
    "legal advice, and the mapping to laws and directions is Sentrara's reading of them."
)
VERIFIER = Path(__file__).resolve().parents[3] / "infra" / "verify_export.py"
# Columns the export carries outside each version's hash. Detector scores, the
# usage split, timings, the retry key and the API key id are kept on the row
# but not exported, and no hash covers them either.
_OUTSIDE = {3: "customer_id and session_id, so that an erasure can replace them"}


def _csv(header: list[str], rows: list[list[Any]]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(csvsafe.row(header))
    writer.writerows(csvsafe.row(["" if v is None else v for v in row]) for row in rows)
    return out.getvalue().encode()


def _iso(value: datetime | None) -> str:
    return value.isoformat() if value else ""


def usd(value: float) -> str:
    """The console's rule: a cent or more in cents, under a cent two significant figures."""
    if not value:
        return "$0"
    rounded = float(f"{value:.2g}")
    if abs(rounded) >= 0.01:
        return f"${value:,.2f}"
    return f"${value:.{1 - math.floor(math.log10(abs(rounded)))}f}"


def _table(header: list[str], rows: list[list[Any]]) -> str:
    head = "".join(f"<th>{html.escape(h)}</th>" for h in header)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render(
    report: dict[str, Any],
    verification: dict[str, Any],
    files: list[str],
    with_audit: bool,
    mapped: list[controls.Mapping],
    processing: list[str],
    approvals: list[list[Any]] | None = None,
) -> str:
    e = html.escape
    approvals = approvals or []
    singles = sum(1 for row in approvals if row[-1] == "yes")
    calls = report["calls"]
    outcome_rows = [[o, n, f"{calls['rates'][o]:.1%}"] for o, n in calls["outcomes"].items()]
    category_rows = [
        [outcome, kind, n]
        for outcome in ("blocked", "redacted")
        for kind, n in report["by_category"][outcome].items()
    ]
    accuracy_rows = [
        [d["name"], d["measure"], d["value"], d["set"]] for d in report["accuracy"]["detectors"]
    ]
    overturn_rows = [
        [o["detector"], o["decided"], o["overturned"], f"{o['overturn_rate']:.1%}"]
        for o in report["overturns"]
    ]
    control_rows = [[m.control, m.framework, m.reference, m.status, m.evidence] for m in mapped]
    incident_rows = [
        [i["opened_at"][:16], i["kind"], i["severity"], i["status"], i["title"]]
        for i in report["incidents"]
    ]
    ledger = verification["ledger"]
    audit = verification.get("audit")
    checks = [
        [
            "Ledger chain",
            "valid" if ledger.get("valid") else "BROKEN",
            ledger.get("records"),
            len(ledger.get("checkpoints") or []),
        ]
    ]
    if audit is not None:
        checks.append(
            [
                "Audit log chain",
                "valid" if audit.get("valid") else "BROKEN",
                audit.get("checked"),
                len(audit.get("checkpoints") or []),
            ]
        )
    hash_rows = [
        [f"{version}", ", ".join(covered_fields(version)), outside]
        for version, outside in _OUTSIDE.items()
    ]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Evidence pack: {e(report["organization"])}</title>
<style>
body{{font:14px/1.5 system-ui,sans-serif;color:#111;max-width:960px;margin:2rem auto;padding:0 1rem}}
h1{{font-size:22px}}h2{{font-size:17px;margin-top:2rem;border-bottom:1px solid #ccc}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0;font-variant-numeric:tabular-nums}}
th,td{{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}}
th{{background:#f3f3f3}}.note{{background:#fff7e6;border:1px solid #e0c080;padding:.6rem}}
@media print{{h2{{break-after:avoid}}table{{break-inside:auto}}}}
</style></head><body>
<h1>Sentrara evidence pack</h1>
<p>{e(report["organization"])} · {e(report["since"][:10])} to {e(report["until"][:10])}
· generated {e(report["generated_at"][:16])} UTC</p>
<p class="note">{e(DISCLAIMER)}</p>

<h2>Calls and outcomes</h2>
<p>{calls["total"]} calls (test traffic excluded). Sentrara stores no message text:
every figure here is counted from metadata.</p>
{_table(["Outcome", "Calls", "Share"], outcome_rows)}

<h2>Blocks and redactions by category</h2>
{_table(["Outcome", "Finding", "Calls"], category_rows) if category_rows else "<p>None.</p>"}

<h2>Disputes and outcomes</h2>
<p>{report["disputes"]["total"]} disputes ({report["disputes"]["per_1000_calls"]} per 1,000 calls):
{e(", ".join(f"{k} {v}" for k, v in report["disputes"]["by_status"].items()) or "none")}.</p>
{_table(["Detector", "Decided", "Overturned", "Overturn rate"], overturn_rows) if overturn_rows else "<p>No review decisions in the period.</p>"}

<h2>Detector coverage and measured accuracy</h2>
<p>Mean coverage {report["coverage"]["mean"] if report["coverage"]["mean"] is not None else "n/a"};
{report["coverage"]["partially_checked"]} calls only partly checked.
{e(report["accuracy"]["note"])}</p>
{_table(["Detector", "Measure", "Value", "Set"], accuracy_rows)}

<h2>Spend and allowances</h2>
<p>Spend {usd(report["spend"]["usd"])}. Customers near their allowance:
{report["allowance"]["near_cap"]}; at it: {report["allowance"]["at_cap"]}.</p>

<h2>Incidents</h2>
{_table(["Opened", "Kind", "Severity", "Status", "Title"], incident_rows) if incident_rows else "<p>None in the period.</p>"}

<h2>Integrity of the records</h2>
{_table(["Chain", "Result", "Rows checked", "Signed checkpoints"], checks)}
<p>Public key for checkpoint signatures (Ed25519): <code>{e(verification["public_key"] or "not configured")}</code>.
Check the exports yourself with <code>python verify_export.py call-records.zip --public-key &lt;key&gt;</code>,
taking the key from the website rather than this file.
{"" if with_audit else " The audit log is not included: the member who built this pack cannot read it."}</p>
<p>What each call record's hash covers depends on the version it was written under; rows
written before version 3 keep verifying under version 2 and are never re-hashed. Under
version 3, <code>findings_sha256</code> is the SHA-256 of the finding categories by side
(the <code>findings</code> column of the export), and <code>demo</code> is whether the demo
model answered.</p>
{_table(["Hash version", "Fields covered", "Outside the hash"], hash_rows)}

<h2>Policy approvals</h2>
<p>Every revision approved to enforce in the period. A policy enforces only once someone
other than its author approves it, unless the organisation had a single Owner or Admin: then
its author approved it, marked "single approver".
{f" {singles} of these were approved by their author as the single approver." if singles else ""}</p>
{_table(APPROVAL_HEADER, approvals) if approvals else "<p>None in the period.</p>"}

<h2>Controls mapped to DPDP, the RBI directions and OWASP</h2>
{_table(["Control", "Framework", "Clause or item", "Status", "Evidence"], control_rows)}

<h2>Sub-processors</h2>
<p>Amazon Web Services (hosting, India: Hyderabad ap-south-2); Groq (model provider, United
States; receives customer messages after your redaction rules); DuckDNS (hostname; no
customer data).</p>

<h2>Provider processing outside India</h2>
{"".join(f"<p>{e(line)}</p>" for line in processing) or "<p>No application sends prompts to a provider outside India.</p>"}

<h2>Files in this pack</h2>
<ul>{"".join(f"<li>{e(f)}</li>" for f in files)}</ul>
</body></html>
"""


APPROVAL_HEADER = [
    "policy",
    "revision",
    "approved_at",
    "author_role",
    "approver_role",
    "single_approver",
]


async def _approvals(
    session: AsyncSession, org: Any, since: datetime, until: datetime
) -> list[list[Any]]:
    """Revisions approved in the period, with roles rather than names: the pack
    reaches the Viewer, who does not read the audit log."""
    author = Member.__table__.alias("author")
    approver = Member.__table__.alias("approver")
    rows = await session.execute(
        select(
            Policy.display_name,
            PolicyRevision.version,
            PolicyRevision.approved_at,
            author.c.role,
            approver.c.role,
            PolicyRevision.single_approver,
        )
        .join(Policy, Policy.id == PolicyRevision.policy_id)
        .outerjoin(author, author.c.id == PolicyRevision.author_id)
        .outerjoin(approver, approver.c.id == PolicyRevision.approved_by)
        .where(
            PolicyRevision.organization_id == org,
            PolicyRevision.approved_at >= since,
            PolicyRevision.approved_at < until,
        )
        .order_by(PolicyRevision.approved_at)
    )
    return [
        [name, version, _iso(at), author_role or "", approver_role or "", "yes" if single else "no"]
        for name, version, at, author_role, approver_role, single in rows.tuples()
    ]


async def build(session: AsyncSession, export: Export) -> exports.Built:
    org, since, until = export.organization_id, export.from_at, export.to_at
    report = await monthly.build(session, org, since, until)
    settings = get_settings()
    files: dict[str, bytes] = {}

    rows, proof = await exports.ledger_rows(session, org, since, until)
    # The pack reaches the Viewer, who may not look customers up.
    exports.pseudonymise(rows)
    # As the Audit log page exports them, so verify_export.py takes them as they are.
    files["call-records.zip"] = exports.package("calls", "csv", rows, proof).content
    verification: dict[str, Any] = {
        "checked_at": datetime.now(UTC).isoformat(),
        "public_key": signing.public_key_hex(settings.checkpoint_key),
        "ledger": await ledger.verify(session, org, settings.checkpoint_key, limit=20_000),
    }
    if export.with_audit:
        rows, proof = await exports.audit_rows(session, org, since, until)
        files["audit-events.zip"] = exports.package("audit", "csv", rows, proof).content
        verification["audit"] = await audit_chain.verify(session, org, limit=20_000)
    for result in (verification["ledger"], verification.get("audit")):
        if result is not None:
            result.pop("checkpoints", None)

    in_range = (since, until)
    disputes = (
        await session.execute(
            select(Dispute)
            .where(
                Dispute.organization_id == org,
                Dispute.is_test.is_(False),
                Dispute.created_at >= in_range[0],
                Dispute.created_at < in_range[1],
            )
            .order_by(Dispute.created_at)
        )
    ).scalars()
    files["disputes.csv"] = _csv(
        ["dispute_id", "call_id", "created_at", "reason", "filed_by", "status", "resolved_at"],
        [
            [str(d.id), str(d.call_id), _iso(d.created_at), d.reason, d.filed_by, d.status,
             _iso(d.resolved_at)]
            for d in disputes
        ],
    )  # fmt: skip
    requests = (
        await session.execute(
            select(DataRequest)
            .where(
                DataRequest.organization_id == org,
                DataRequest.created_at >= in_range[0],
                DataRequest.created_at < in_range[1],
            )
            .order_by(DataRequest.created_at)
        )
    ).scalars()
    files["data-requests.csv"] = _csv(
        ["request_id", "type", "status", "opened_by", "created_at", "decided_at", "completed_at"],
        [
            [str(r.id), r.type, r.status, r.opened_by, _iso(r.created_at), _iso(r.decided_at),
             _iso(r.completed_at)]
            for r in requests
        ],
    )  # fmt: skip
    erasures = (
        await session.execute(
            select(Erasure)
            .where(
                Erasure.organization_id == org,
                Erasure.erased_at >= in_range[0],
                Erasure.erased_at < in_range[1],
            )
            .order_by(Erasure.erased_at)
        )
    ).scalars()
    files["erasures.csv"] = _csv(
        ["erased_at", "kinds", "rows_touched"],
        [[_iso(x.erased_at), " ".join(x.kinds), orjson.dumps(x.counts).decode()] for x in erasures],
    )
    incidents = (
        await session.execute(
            select(Incident)
            .where(
                Incident.organization_id == org,
                Incident.opened_at >= in_range[0],
                Incident.opened_at < in_range[1],
            )
            .order_by(Incident.opened_at)
        )
    ).scalars()
    files["incidents.csv"] = _csv(
        ["opened_at", "kind", "severity", "status", "title", "acknowledged_at", "resolved_at",
         "affected"],
        [
            [_iso(i.opened_at), i.kind, i.severity, i.status, i.title, _iso(i.acknowledged_at),
             _iso(i.resolved_at), orjson.dumps((i.detail or {}).get("affected") or {}).decode()]
            for i in incidents
        ],
    )  # fmt: skip
    approvals = await _approvals(session, org, since, until)
    files["approvals.csv"] = _csv(APPROVAL_HEADER, approvals)
    mapped = await controls.mappings(session, org)
    processing = await controls.provider_processing(session, org)
    files["detector-accuracy.json"] = orjson.dumps(
        {**MEASURED, "overturns": report["overturns"]}, option=orjson.OPT_INDENT_2
    )
    files["controls.csv"] = _csv(
        ["control", "what", "framework", "reference", "status", "evidence"],
        [[m.control, m.what, m.framework, m.reference, m.status, m.evidence] for m in mapped],
    )
    files["verification.json"] = orjson.dumps(verification, option=orjson.OPT_INDENT_2)
    if VERIFIER.exists():
        files["verify_export.py"] = VERIFIER.read_bytes()
    files["report.html"] = render(
        report,
        verification,
        ["report.html", *sorted(files)],
        export.with_audit,
        mapped,
        processing,
        approvals,
    ).encode()

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ["report.html", *sorted(n for n in files if n != "report.html")]:
            archive.writestr(name, files[name])
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return exports.Built(
        buffer.getvalue(),
        f"evidence-pack-{stamp}.zip",
        sum(1 for _ in files),
        {"chain": "evidence", "rows": len(files)},
    )
