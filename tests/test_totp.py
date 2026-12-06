"""Authenticator-app codes."""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pyotp

from app.core import totp

NOW = 1_793_500_000
SECRET = totp.new_secret()


def code_at(offset_steps: int) -> str:
    return pyotp.TOTP(SECRET).at(NOW + offset_steps * 30)


def test_the_current_code_is_accepted_and_its_step_returned() -> None:
    assert totp.verify(SECRET, code_at(0), last_step=None, now=NOW) == totp.current_step(NOW)


def test_one_step_of_clock_drift_is_tolerated_either_way() -> None:
    assert totp.verify(SECRET, code_at(-1), last_step=None, now=NOW) is not None
    assert totp.verify(SECRET, code_at(1), last_step=None, now=NOW) is not None


def test_a_code_from_two_steps_away_is_refused() -> None:
    assert totp.verify(SECRET, code_at(-2), last_step=None, now=NOW) is None
    assert totp.verify(SECRET, code_at(2), last_step=None, now=NOW) is None


def test_a_used_code_cannot_be_replayed() -> None:
    """A code read over someone's shoulder must not work a second time."""
    step = totp.verify(SECRET, code_at(0), last_step=None, now=NOW)
    assert totp.verify(SECRET, code_at(0), last_step=step, now=NOW) is None
    # Nor can an older one, once a newer step has been accepted.
    assert totp.verify(SECRET, code_at(-1), last_step=step, now=NOW) is None


def test_spaces_are_ignored_and_anything_else_is_refused() -> None:
    code = code_at(0)
    assert totp.verify(SECRET, f"{code[:3]} {code[3:]}", last_step=None, now=NOW) is not None
    assert totp.verify(SECRET, "12345", last_step=None, now=NOW) is None
    assert totp.verify(SECRET, "abcdef", last_step=None, now=NOW) is None


def test_another_secret_does_not_verify() -> None:
    other = totp.new_secret()
    assert totp.verify(other, code_at(0), last_step=None, now=NOW) is None


def test_the_enrolment_uri_names_the_issuer_and_the_member() -> None:
    uri = totp.provisioning_uri(SECRET, "demo-owner")
    parsed = urlparse(uri)
    assert parsed.scheme == "otpauth"
    assert parsed.netloc == "totp"
    assert "demo-owner" in parsed.path
    assert parse_qs(parsed.query)["issuer"] == ["Sentrara"]
    assert parse_qs(parsed.query)["secret"] == [SECRET]


def test_the_qr_is_svg_markup_with_no_script() -> None:
    svg = totp.qr_svg(totp.provisioning_uri(SECRET, "demo-owner"))
    assert svg.startswith("<svg")
    assert "<script" not in svg.lower()


def test_the_qr_declares_the_svg_namespace() -> None:
    """Shown through <img src="data:...">, where an SVG without it is not drawn."""
    svg = totp.qr_svg(totp.provisioning_uri(SECRET, "demo-owner"))
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg.split(">", 1)[0]
