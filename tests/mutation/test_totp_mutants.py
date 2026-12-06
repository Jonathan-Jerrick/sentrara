"""A code from the step after the last one used, and the enrolment QR as drawn."""

from __future__ import annotations

import re

import pyotp
import segno

from app.core import totp

NOW = 1_793_500_000
# Random per run, so no authenticator secret sits in the repository.
KEY = totp.new_secret()


def test_the_current_code_is_accepted_right_after_the_previous_step_was_used() -> None:
    step = totp.current_step(NOW)
    code = pyotp.TOTP(KEY).at(NOW)
    # The step before is spent; checking it must not stop the search for this one.
    assert totp.verify(KEY, code, last_step=step - 1, now=NOW) == step


def test_the_qr_is_black_on_white_at_scale_five_with_a_two_module_border() -> None:
    uri = totp.provisioning_uri(KEY, "owner-a")
    svg = totp.qr_svg(uri)
    assert svg.startswith("<svg ")  # no XML declaration: it is shown through a data URI
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg
    # Medium error correction, which is what the symbol size below assumes.
    width, height = segno.make(uri, error="m").symbol_size(scale=5, border=2)
    assert f'width="{width}"' in svg
    assert f'height="{height}"' in svg
    assert re.search(r'<path fill="#fff" d="M0 0h(\d+)v\1h-\1z"/>', svg)  # a white background
    assert 'stroke="#000"' in svg
