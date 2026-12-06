"""Where the stack is and who the suite may sign in as, from the environment.

The logins file is the seed's, kept outside git. Only the lines the suite needs
are read, and nothing from it is ever printed: a value that reaches a failure
message or a trace would end up in CI logs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4


@dataclass(frozen=True)
class Login:
    username: str
    password: str
    secret: str = field(repr=False)

    def __repr__(self) -> str:
        return f"Login({self.username!r})"


@dataclass(frozen=True)
class Settings:
    base: str
    gateway: str
    lender: str
    logins: Path
    # How long a sign-in counts as the fresh code a sensitive action asks for
    # (the stack's STEP_UP_S).
    step_up_s: int
    stamp: str

    @classmethod
    def from_env(cls) -> Settings:
        logins = os.environ.get("SENTRARA_LOGINS_FILE", "")
        if not logins:
            raise RuntimeError(
                "SENTRARA_LOGINS_FILE is not set: the path of the seed's logins file"
            )
        return cls(
            base=os.environ.get("SENTRARA_BASE_URL", "http://localhost:8080").rstrip("/"),
            gateway=os.environ.get("SENTRARA_GATEWAY_URL", "http://127.0.0.1:8081").rstrip("/"),
            lender=os.environ.get("LENDER_URL", "http://localhost:8090").rstrip("/"),
            logins=Path(logins),
            step_up_s=int(os.environ.get("SENTRARA_STEP_UP_S", "600")),
            stamp=datetime.now(UTC).strftime("%m%d%H%M") + "-" + uuid4().hex[:4],
        )

    def _line(self, name: str) -> str:
        for raw in self.logins.read_text().splitlines():
            if raw.startswith(f"{name}="):
                return raw.split("=", 1)[1].strip()
        raise RuntimeError(f"the logins file has no {name} line")

    def login(self, name: str) -> Login:
        """`NAME=<username>:<password>:<two-factor secret>`."""
        username, password, secret = self._line(name).split(":", 2)
        return Login(username, password, secret)

    def secret(self, name: str) -> str:
        return self._line(name)
