"""Dependencies every module shares.

The database session and the settings object are wanted by identity, governance,
the ledger and the gateway alike, so they belong to none of them.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.db.session import get_session

# "function": commit before the response is sent. The default ("request") commits
# after it, so a client could be told a write succeeded that then failed to commit,
# or race its own next request past it.
SessionDep = Annotated[AsyncSession, Depends(get_session, scope="function")]
SettingsDep = Annotated[Settings, Depends(get_settings)]


def client_ip(request: Request) -> str:
    """The caller's address.

    Behind Caddy this is only right because uvicorn is told to trust the
    forwarded header (FORWARDED_ALLOW_IPS in compose); otherwise every request
    would appear to come from Caddy's container.
    """
    return request.client.host if request.client else ""
