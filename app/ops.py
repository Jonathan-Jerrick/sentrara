"""Operator commands, run on the server and nowhere else: there is no web route to
any of this.

    docker compose run --rm ops recover-owner --organization <slug> --username <name> \\
        --reason <text> --reference <ticket>
    docker compose run --rm ops mint-signup-codes --count <n> --minutes <m>

Sentrara sends no email, so an organisation whose only Owner has lost both
password and second factor would be locked out for good. The operator checks the
person's identity outside the product (see Help, "Locked out of the Owner
account"), then runs this: it ends the Owner's sessions, resets their two-factor,
prints a one-time reset link valid 30 minutes, writes `operator.owner_recovered`
to that organisation's audit log with the reason and reference, and opens a
security incident there so every other Owner or Admin sees it happened.

`mint-signup-codes` prints one-time signup codes, each good for one organisation
until it expires (an hour at most), for a check run against this server: the
run never holds SIGNUP_SECRET. Spent and expired codes are deleted.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, or_, select, update

from app.core.config import get_settings
from app.core.crypto import hash_token, mint_token
from app.db.models import Member, Organization, PasswordReset, Role, SignupCode
from app.db.session import session_scope
from app.modules.alerts.incidents import open_incident
from app.modules.audit.events import record
from app.modules.identity.auth import revoke_sessions

# Shorter than a reset an Owner issues (an hour): this link skips every check
# the product itself would make.
RESET_TTL = timedelta(minutes=30)
INCIDENT_TITLE = "An Owner's account was recovered by the operator"
SIGNUP_CODE_MAX_MINUTES = 60
SIGNUP_CODE_MAX_COUNT = 20


class RecoveryRefused(Exception):
    """The organisation or the Owner named does not exist as given."""


@dataclass(slots=True)
class Recovery:
    link: str
    expires_at: datetime


async def recover_owner(organization: str, username: str, reason: str, reference: str) -> Recovery:
    reason, reference = reason.strip(), reference.strip()
    if not 3 <= len(reason) <= 300 or not 1 <= len(reference) <= 100:
        raise RecoveryRefused("Give a reason (3-300 characters) and a reference (1-100).")
    now = datetime.now(UTC)
    async with session_scope() as session:
        org = (
            await session.execute(select(Organization).where(Organization.slug == organization))
        ).scalar_one_or_none()
        if org is None:
            raise RecoveryRefused(f"No organisation with the slug {organization!r}.")
        owner = (
            await session.execute(
                select(Member).where(
                    Member.organization_id == org.id,
                    Member.username == username,
                    Member.status == "active",
                )
            )
        ).scalar_one_or_none()
        if owner is None or owner.role != Role.OWNER.value:
            raise RecoveryRefused(f"{username!r} is not an active Owner of {organization!r}.")

        owner.totp_enabled = False
        owner.totp_enforced = True
        owner.totp_secret_ciphertext = None
        owner.totp_secret_nonce = None
        owner.totp_last_step = None
        ended = await revoke_sessions(session, owner)
        # Only the newest link is ever live.
        await session.execute(
            update(PasswordReset)
            .where(
                PasswordReset.organization_id == org.id,
                PasswordReset.member_id == owner.id,
                PasswordReset.used_at.is_(None),
                PasswordReset.expires_at > now,
            )
            .values(expires_at=now)
        )
        token = mint_token()
        reset = PasswordReset(
            organization_id=org.id,
            member_id=owner.id,
            token_hash=hash_token(token),
            expires_at=now + RESET_TTL,
            created_by=None,
        )
        session.add(reset)
        await session.flush()
        record(
            session,
            organization_id=org.id,
            member_id=None,
            action="operator.owner_recovered",
            target_type="member",
            target_id=owner.id,
            before={"totp_enabled": True},
            after={
                "reason": reason,
                "reference": reference,
                "sessions_ended": ended,
                "totp_enabled": False,
                "reset_expires_at": reset.expires_at.isoformat(),
            },
        )
        await open_incident(
            session,
            organization_id=org.id,
            kind="security",
            title=INCIDENT_TITLE,
            severity="critical",
            detail={
                "affected": {
                    "categories": ["member_accounts"],
                    "customers": 0,
                    "calls": 0,
                    "started_at": None,
                    "detected_at": now.isoformat(),
                },
                "reference": reference,
            },
        )
    base = get_settings().public_url.rstrip("/")
    return Recovery(link=f"{base}/reset#{token}", expires_at=now + RESET_TTL)


async def mint_signup_codes(count: int, minutes: int) -> tuple[list[str], datetime]:
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=minutes)
    codes = [f"sgn_{mint_token()}" for _ in range(count)]
    async with session_scope() as session:
        await session.execute(
            delete(SignupCode).where(
                or_(SignupCode.expires_at <= now, SignupCode.used_at.is_not(None))
            )
        )
        session.add_all(SignupCode(code_hash=hash_token(c), expires_at=expires) for c in codes)
    return codes, expires


def _bounded(low: int, high: int) -> Callable[[str], int]:
    def parse(value: str) -> int:
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"between {low} and {high}")
        return number

    return parse


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.ops")
    commands = parser.add_subparsers(dest="command", required=True)
    recover = commands.add_parser(
        "recover-owner", help="Recover an Owner who lost both password and second factor."
    )
    recover.add_argument("--organization", required=True, help="The organisation's slug.")
    recover.add_argument("--username", required=True)
    recover.add_argument("--reason", required=True, help="Why, as the identity check found it.")
    recover.add_argument("--reference", required=True, help="Your ticket for the request.")
    mint = commands.add_parser(
        "mint-signup-codes", help="Print one-time signup codes for a check run."
    )
    mint.add_argument("--count", type=_bounded(1, SIGNUP_CODE_MAX_COUNT), default=1)
    mint.add_argument(
        "--minutes", type=_bounded(1, SIGNUP_CODE_MAX_MINUTES), default=SIGNUP_CODE_MAX_MINUTES
    )
    args = parser.parse_args(argv)
    if args.command == "mint-signup-codes":
        codes, expires = asyncio.run(mint_signup_codes(args.count, args.minutes))
        # The codes alone on stdout, so a caller can read them without parsing.
        print(
            f"{len(codes)} one-time signup codes, valid until {expires:%H:%M} UTC", file=sys.stderr
        )
        print("\n".join(codes))
        return 0
    try:
        done = asyncio.run(
            recover_owner(args.organization, args.username, args.reason, args.reference)
        )
    except RecoveryRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(f"Sessions ended and two-factor reset for {args.username}.")
    print(f"One-time reset link, valid until {done.expires_at:%H:%M} UTC; send it to them only:")
    print(done.link)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
