"""``/v1/customers/{customer_id}/usage``: what the company's app shows its customer.

Called with the application's API key, so the customer is looked up inside that
application and nowhere else. The answer carries the allowance and where the
tokens went, with the tips from the PRD. It never carries savings, risk,
policies or detector output: those are the company's, and this response is
meant to be shown to the customer as it is.

The split by reason is an estimate (see `optimise`), and says so.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Path
from pydantic import BaseModel
from sqlalchemy import select

from app.db.models import EndUser
from app.deps import SessionDep
from app.modules.customers import service as customers
from app.modules.gateway.deps import CallerDep, enforce_rate_limit

router = APIRouter(tags=["gateway"])

# (reason, what the customer is shown, the tip shown with it). The four the
# PRD names keep its wording and tips; the system prompt and the latest
# message are named so the shares add up, and carry no tip.
REASONS: tuple[tuple[str, str, str | None], ...] = (
    (
        "history",
        "Long conversations: history re-sent with every message",
        "Start a new chat when you change topic",
    ),
    ("output", "Long answers", "Ask for a short answer"),
    ("documents", "Looking up policy documents", None),
    ("reasoning", "The model's own reasoning", None),
    ("latest", "Your latest message", None),
    ("system", "The assistant's standing instructions", None),
)


class Reason(BaseModel):
    reason: str
    label: str
    tokens: int
    share: float
    tip: str | None


class CustomerUsage(BaseModel):
    customer_id: str
    month: str
    used: int
    # Null when the customer has no allowance.
    limit: int | None
    top_up: int
    left: int | None
    resets_on: str
    warning: bool
    # The split below is apportioned from the provider's counts, not measured.
    by_reason_estimated: bool = True
    by_reason: list[Reason]


@router.get(
    "/v1/customers/{customer_id}/usage",
    response_model=CustomerUsage,
    summary="One customer's usage this month, for the company's app to show them",
)
async def customer_usage(
    caller: CallerDep,
    session: SessionDep,
    customer_id: Annotated[str, Path(min_length=1, max_length=200)],
) -> CustomerUsage:
    await enforce_rate_limit(caller)
    application = caller.application
    external = customer_id.strip()
    month = customers.month_of(datetime.now(UTC))

    customer = (
        await session.execute(
            select(EndUser).where(
                EndUser.organization_id == application.organization_id,
                EndUser.application_id == application.id,
                EndUser.external_id == external,
            )
        )
    ).scalar_one_or_none()

    # A customer who has not called yet has used nothing; no row is created
    # for them here, since only a call makes a customer.
    if customer is None:
        limit = application.default_monthly_allowance_tokens or None
        position = customers.Allowance(
            limit=limit, top_up=0, used=0, resets_on=customers.next_month(month)
        )
        tokens = dict.fromkeys((r for r, _, _ in REASONS), 0)
    else:
        position = await customers.allowance(session, application, customer, is_test=caller.is_test)
        row = await customers.usage(session, customer, month, is_test=caller.is_test)
        tokens = {
            "history": row.tokens_history if row else 0,
            "output": (row.tokens_out - row.tokens_reasoning) if row else 0,
            "documents": row.tokens_documents if row else 0,
            "reasoning": row.tokens_reasoning if row else 0,
            "latest": row.tokens_latest if row else 0,
            "system": row.tokens_system if row else 0,
        }

    total = sum(max(0, t) for t in tokens.values())
    return CustomerUsage(
        customer_id=external,
        month=month.strftime("%Y-%m"),
        used=position.used,
        limit=position.limit,
        top_up=position.top_up,
        left=position.left,
        resets_on=position.resets_on.isoformat(),
        warning=position.warning,
        by_reason=[
            Reason(
                reason=reason,
                label=label,
                tokens=max(0, tokens[reason]),
                share=round(max(0, tokens[reason]) / total, 4) if total else 0.0,
                tip=tip,
            )
            for reason, label, tip in REASONS
        ],
    )
