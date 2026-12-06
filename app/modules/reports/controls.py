"""Sentrara's controls mapped to the frameworks a lender's auditor asks about.

The references are the sections and paragraphs confirmed for this project in
November 2026. The RBI Directions have no paragraph for a ledger of AI calls, so
the ledger is mapped to DPDP only rather than stretched to fit one. This is evidence for the
company's own assessment, not legal advice.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, replace

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Application, ProviderConnection
from app.providers.registry import PROVIDERS

DPDP = "Digital Personal Data Protection Act, 2023 (India)"
RBI = "Reserve Bank of India (Digital Lending) Directions, 2025 (8 May 2025)"
OWASP = "OWASP Top 10 for LLM Applications, 2025"

CITED = "cited"
DATA_LOCATION = "Data stored in India"


@dataclass(frozen=True, slots=True)
class Mapping:
    control: str
    what: str
    evidence: str
    framework: str
    reference: str
    status: str = CITED


MAPPINGS: tuple[Mapping, ...] = (
    # personal data reaching the provider
    Mapping(
        "Redaction before the provider",
        "Identity numbers, cards, contact details and credentials found in a request are "
        "replaced before it is forwarded; names and addresses where a rule says so.",
        "report.html (blocks and redactions by category); call-records.zip (redactions, findings)",
        OWASP,
        "LLM02:2025 Sensitive Information Disclosure",
    ),
    Mapping(
        "Redaction before the provider",
        "As above: reasonable security safeguards over personal data processed on the "
        "company's behalf.",
        "report.html; call-records.zip",
        DPDP,
        "Section 8(5), reasonable security safeguards to prevent a personal data breach",
    ),
    Mapping(
        "Answers scanned before the customer",
        "Every answer, streamed or not, is scanned and can be blocked before it reaches the "
        "customer.",
        "call-records.zip (outcome blocked on responses)",
        OWASP,
        "LLM05:2025 Improper Output Handling",
    ),
    # attacks
    Mapping(
        "Prompt injection blocking",
        "A measured classifier scores the newest turn and documents; enforcing policies "
        "block, and repeat attackers are suspended.",
        "report.html (injection blocks, measured accuracy); call-records.zip",
        OWASP,
        "LLM01:2025 Prompt Injection",
    ),
    Mapping(
        "Prompt injection blocking",
        "Attempts to extract the assistant's instructions are among the attacks the "
        "classifier is measured on.",
        "detector-accuracy.json",
        OWASP,
        "LLM07:2025 System Prompt Leakage",
    ),
    Mapping(
        "Answers checked against the company's documents",
        "Answers given with documents are scored for groundedness after they go out; "
        "unsupported ones are flagged for review.",
        "report.html (answer quality, overturns)",
        OWASP,
        "LLM09:2025 Misinformation",
    ),
    Mapping(
        "Allowances, budgets and rate limits",
        "Per-customer monthly allowances, per-application budgets and request rates are "
        "enforced before the provider is paid.",
        "report.html (spend, allowance); call-records.zip (refusals)",
        OWASP,
        "LLM10:2025 Unbounded Consumption",
    ),
    Mapping(
        "Pinned, checksummed detector models",
        "Each model is fetched at a pinned revision and checked against a recorded SHA-256 "
        "at build; the licences are listed in NOTICE.",
        "detector-accuracy.json (model versions)",
        OWASP,
        "LLM03:2025 Supply Chain",
    ),
    # proof
    Mapping(
        "Tamper-evident ledger",
        "Every call is a hash-chained record with an Ed25519 checkpoint every 50 records, and "
        "every export signs its own last row; the export verifies offline.",
        "call-records.zip (rows and proof); verification.json; verify_export.py",
        DPDP,
        "Section 8(1), the Data Fiduciary stays responsible for processing by its processors",
    ),
    Mapping(
        "Audit log of staff actions",
        "Every change a member makes, with before and after values, hash-chained and "
        "signed like the ledger.",
        "audit-events.zip (rows and proof, when the requester may read the audit log)",
        DPDP,
        "Section 8(4), appropriate technical and organisational measures",
    ),
    # access control
    Mapping(
        "Least privilege and four-eyes approval",
        "Seven roles; two-factor for Owner, Admin and Privacy officer; a policy enforces "
        "only after someone other than its author approves it.",
        "audit-events.zip (policy approvals, member changes)",
        DPDP,
        "Section 8(5), reasonable security safeguards",
    ),
    Mapping(
        "Least privilege and four-eyes approval",
        "As above, with sessions that can be ended and every change audited.",
        "audit-events.zip",
        RBI,
        "Paragraph 15, technology and cybersecurity standards",
    ),
    # data principals' rights
    Mapping(
        "Customer access reports",
        "A customer's report of what Sentrara holds about them, sealed and fetched once "
        "by the company's app; staff see only counts.",
        "report.html (data requests); data-requests.csv",
        DPDP,
        "Section 11, right to access information about personal data",
    ),
    Mapping(
        "Erasure",
        "A customer's id becomes a random token everywhere, their training text and key are "
        "deleted, and the ledger still verifies.",
        "erasures.csv; verification.json",
        DPDP,
        "Section 12, right to correction and erasure",
    ),
    Mapping(
        "Erasure and retention",
        "Erasure on request; metadata dropped after the organisation's retention; training "
        "text after 180 days by default.",
        "erasures.csv; report.html",
        DPDP,
        "Section 8(7), erasure on withdrawal of consent or when the purpose is served, "
        "including by processors",
    ),
    Mapping(
        "Consent for training use",
        "Off by default; only customers whose consent the company's app sends are sampled, "
        "and a withdrawal deletes their text and key at once.",
        "report.html (privacy); data-requests.csv (withdrawn consent)",
        DPDP,
        "Section 6(4), withdrawal of consent",
    ),
    Mapping(
        "Consent for training use",
        "As above: collected only with the borrower's prior consent, and recorded.",
        "data-requests.csv; call-records.zip",
        RBI,
        "Paragraph 12(i), need-based collection with prior explicit consent and an audit trail",
    ),
    Mapping(
        "Customer disputes",
        "Every refusal in the company's app carries a 'this was a mistake' button; disputes "
        "reach an analyst and their outcomes are recorded.",
        "disputes.csv; report.html (disputes and overturns)",
        DPDP,
        "Section 13, right of grievance redressal",
    ),
    Mapping(
        "Customer disputes",
        "As above, as one input to the company's own grievance mechanism.",
        "disputes.csv",
        DPDP,
        "Section 8(10), the Data Fiduciary's grievance redressal mechanism",
    ),
    Mapping(
        "Customer disputes",
        "As above, for borrowers' complaints about automated answers.",
        "disputes.csv",
        RBI,
        "Paragraph 11, grievance redressal",
    ),
    # breach
    Mapping(
        "Incidents and breach notice",
        "Alerts open incidents with a timeline; an Owner or Admin records a security "
        "incident with what was affected as counts and categories, and it is sent to the "
        "company by webhook.",
        "incidents.csv; report.html (incidents)",
        DPDP,
        "Section 8(6), intimation of a personal data breach to the Board and each affected "
        "Data Principal",
    ),
    # location
    Mapping(
        DATA_LOCATION,
        "Sentrara and its database are hosted in AWS Hyderabad (ap-south-2).",
        "report.html (sub-processors, provider processing)",
        RBI,
        "Paragraph 13(iv), storage on servers in India; data processed abroad deleted there "
        "within 24 hours",
    ),
    Mapping(
        "Need-based collection",
        "Sentrara stores no message text; staff work from metadata, and training text "
        "is kept only with consent and without personal data.",
        "report.html (privacy)",
        RBI,
        "Paragraph 12(i), need-based collection with prior explicit consent and an audit trail",
    ),
)


async def provider_processing(session: AsyncSession, organization_id: uuid.UUID) -> list[str]:
    """One plain line per real provider connection: where it processes, and
    whether an Admin has recorded Zero Data Retention as on."""
    rows = (
        await session.execute(
            select(Application.name, ProviderConnection)
            .join(ProviderConnection, ProviderConnection.application_id == Application.id)
            .where(Application.organization_id == organization_id)
            .order_by(Application.name)
        )
    ).all()
    lines = []
    for name, connection in rows:
        spec = PROVIDERS.get(connection.provider)
        if spec is None or spec.simulated:
            continue
        zdr = (
            f"Zero Data Retention recorded as on ({connection.zdr_confirmed_at:%d %b %Y})"
            if connection.zero_data_retention and connection.zdr_confirmed_at
            else "Zero Data Retention not recorded as on, so the provider may keep prompts "
            "abroad for up to 30 days"
        )
        lines.append(f"{name}: {spec.label} processes prompts outside India. {zdr}.")
    return lines


async def mappings(session: AsyncSession, organization_id: uuid.UUID) -> list[Mapping]:
    """The map with the data-location row stating the provider exception as it stands."""
    lines = await provider_processing(session, organization_id)
    exception = (
        " The model provider is an exception to this paragraph: " + " ".join(lines)
        if lines
        else " No application sends prompts to a provider outside India."
    )
    return [
        replace(m, what=m.what + exception) if m.control == DATA_LOCATION else m for m in MAPPINGS
    ]
