"""Authenticator-app codes (RFC 6238): enrolment and verification.

A code is accepted for its own 30-second step and one step either side, to
absorb clock drift between the phone and the server. The step that matched is
returned so the caller can store it and refuse that step again: without that, a
code read over someone's shoulder stays usable for up to a minute and a half.
"""

from __future__ import annotations

import hmac
import io
import time

import pyotp
import segno

ISSUER = "Sentrara"
_STEP_S = 30
_DRIFT_STEPS = 1


def new_secret() -> str:
    """160 random bits, base32, which is what authenticator apps expect."""
    return pyotp.random_base32(length=32)


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def qr_svg(uri: str) -> str:
    """The enrolment QR as a standalone SVG document, drawn on the server.

    Standalone rather than `svg_inline`: the console shows it through an <img>
    data URI, and a browser draws nothing for an SVG image without the xmlns.
    """
    out = io.BytesIO()
    segno.make(uri, error="m").save(
        out, kind="svg", scale=5, border=2, dark="#000", light="#fff", xmldecl=False
    )
    return out.getvalue().decode()


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // _STEP_S)


def verify(
    secret: str, code: str, *, last_step: int | None, now: float | None = None
) -> int | None:
    """The step this code belongs to, if it is valid and not already used; else None."""
    code = code.strip().replace(" ", "")
    # isascii: "١٢٣٤٥٦" passes isdigit(), and compare_digest raises on non-ASCII text.
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None

    totp = pyotp.TOTP(secret)
    step = current_step(now)
    for candidate in range(step - _DRIFT_STEPS, step + _DRIFT_STEPS + 1):
        if last_step is not None and candidate <= last_step:
            continue
        if hmac.compare_digest(totp.at(candidate * _STEP_S), code):
            return candidate
    return None
