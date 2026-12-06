"""Structured JSON logs with the request id on every line.

Prompt and response text never reach the logs. The call record is the audit
trail for content, and it honours the project's retention setting. Logs honour
nothing: they are shipped elsewhere and read by people who were never granted
that data.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from itertools import pairwise
from typing import Any

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")
account_var: ContextVar[str] = ContextVar("account", default="-")

# A field is redacted, at any depth, when a word of its name is one of these:
# `access_token`, `x-api-key` and `Set-Cookie` are caught, `prompt_tokens` is not.
_SECRET_WORDS = frozenset(
    {
        "authorization",
        "bearer",
        "apikey",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "credential",
        "credentials",
        "cookie",
        "signature",
    }
)
_SECRET_PAIRS = frozenset({("api", "key"), ("private", "key")})
_WORD = re.compile(r"[a-z0-9]+")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
# Content fields. Not secrets, but not ours to log.
_CONTENT_KEYS = frozenset({"prompt", "messages", "response", "response_text", "text", "content"})


def secret_key(name: object) -> bool:
    words = _WORD.findall(_CAMEL.sub(r"\1_\2", str(name)).lower())
    return bool(_SECRET_WORDS.intersection(words)) or any(
        pair in _SECRET_PAIRS for pair in pairwise(words)
    )


def _field(key: object, value: Any, depth: int) -> Any:
    if secret_key(key):
        return "[redacted]"
    if str(key).lower() in _CONTENT_KEYS:
        return "[content]"
    return _scrub(value, depth)


_RESERVED = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
    }
)


def _scrub(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {k: _field(k, v, depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_scrub(v, depth + 1) for v in value[:20]]
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            # UTC with real milliseconds; strftime has no millisecond directive.
            "ts": datetime.fromtimestamp(record.created, UTC).strftime("%Y-%m-%dT%H:%M:%S.")
            + f"{int(record.msecs):03d}Z",
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": request_id_var.get(),
            "account": account_var.get(),
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_") and key not in payload:
                payload[key] = _field(key, value, 0)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure(level: str = "info") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())
    # uvicorn's own access log duplicates our request line with less context.
    logging.getLogger("uvicorn.access").disabled = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
