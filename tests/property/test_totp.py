"""TOTP: a code is accepted for its own step and one either side, only once per
step and never for an older one, and nothing that is not six ASCII digits ever
is. Time is passed explicitly, as `verify` allows; the wall-clock default is
checked once with time_machine."""

from __future__ import annotations

import base64

import pyotp
import time_machine
from hypothesis import given
from hypothesis import strategies as st

from app.core import totp

STEP = 30
DRIFT = 1  # steps either side, as the module documents

# Whole base32 blocks, unpadded, as `new_secret` makes them; 80 to 320 bits.
secrets_ = (
    st.integers(min_value=2, max_value=8)
    .flatmap(lambda blocks: st.binary(min_size=5 * blocks, max_size=5 * blocks))
    .map(lambda raw: base64.b32encode(raw).decode())
)
# Late enough that no step tried here is before the epoch, which pyotp refuses; to 2100.
moments = st.floats(min_value=5 * STEP, max_value=4_102_444_800, allow_nan=False)
last_steps = st.none() | st.integers(min_value=-5, max_value=140_000_000)


def window(now: float) -> range:
    step = int(now // STEP)
    return range(step - DRIFT, step + DRIFT + 1)


def oracle(secret: str, code: str, now: float, last_step: int | None) -> int | None:
    """The earliest step in the window, after `last_step`, whose code this is.
    Earliest because two steps can share a code (one in a million)."""
    generator = pyotp.TOTP(secret)
    for step in window(now):
        if (last_step is None or step > last_step) and generator.at(step * STEP) == code:
            return step
    return None


@given(secrets_, moments, st.integers(min_value=-4, max_value=4), last_steps)
def test_a_code_is_accepted_only_inside_the_window_and_after_the_last_step(
    secret: str, now: float, offset: int, last_step: int | None
) -> None:
    step = int(now // STEP) + offset
    code = pyotp.TOTP(secret).at(step * STEP)
    accepted = totp.verify(secret, code, last_step=last_step, now=now)

    assert accepted == oracle(secret, code, now, last_step)
    inside = abs(offset) <= DRIFT and (last_step is None or step > last_step)
    if inside:
        assert accepted is not None
        assert accepted <= step
    elif accepted is not None:
        # Only a different step that happens to share this code.
        assert accepted != step


@given(secrets_, moments, last_steps)
def test_the_returned_step_cannot_be_used_again(
    secret: str, now: float, last_step: int | None
) -> None:
    code = pyotp.TOTP(secret).at(int(now))
    first = totp.verify(secret, code, last_step=last_step, now=now)
    if first is not None:
        assert totp.verify(secret, code, last_step=first, now=now) is None


not_six_ascii_digits = st.text().filter(
    lambda s: not (len(t := s.strip().replace(" ", "")) == 6 and t.isascii() and t.isdigit())
)
# Six characters that `isdigit` accepts, at least one not ASCII: Arabic-Indic,
# Devanagari, full-width, superscript.
FOREIGN = "\u0660\u0661\u0663\u0966\u096f\uff10\uff19\u00b2\u00b3"


@st.composite
def foreign_digits(draw: st.DrawFn) -> str:
    foreign = draw(st.text(FOREIGN, min_size=1, max_size=6))
    ascii_ = draw(st.text("0123456789", min_size=6 - len(foreign), max_size=6 - len(foreign)))
    return "".join(draw(st.permutations(list(foreign + ascii_))))


@given(secrets_, st.one_of(not_six_ascii_digits, foreign_digits()), moments, last_steps)
def test_anything_but_six_ascii_digits_is_refused_without_raising(
    secret: str, code: str, now: float, last_step: int | None
) -> None:
    assert totp.verify(secret, code, last_step=last_step, now=now) is None


@given(secrets_, st.integers(min_value=-DRIFT, max_value=DRIFT))
def test_the_wall_clock_is_the_default_time(secret: str, offset: int) -> None:
    moment = 1_800_000_015.0
    with time_machine.travel(moment, tick=False):
        code = pyotp.TOTP(secret).at(int(moment) + offset * STEP)
        expected = oracle(secret, code, moment, None)
        assert expected is not None
        assert totp.verify(secret, code, last_step=None) == expected
