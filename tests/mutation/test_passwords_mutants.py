"""The password policy's edges, and the reason each refusal gives the member."""

from __future__ import annotations

import pytest

from app.core import passwords


@pytest.mark.parametrize(
    "password",
    [
        "abcdefghijkl",  # exactly the minimum
        "abcd" * 32,  # exactly the maximum
        "abcdabcdabcd",  # four distinct characters is varied enough
    ],
)
def test_a_password_on_each_limit_is_accepted(password: str) -> None:
    assert passwords.problem(password, "jonathan") is None


@pytest.mark.parametrize(
    ("password", "reason"),
    [
        ("abcdefghijk", "Use at least 12 characters."),
        ("abcd" * 32 + "e", "Use at most 128 characters."),
        ("xx-jonathan-xx", "The password cannot contain the username."),
        ("abcabcabcabc", "That password is too repetitive."),
    ],
)
def test_each_refusal_tells_the_member_exactly_why(password: str, reason: str) -> None:
    # The console shows this sentence as it is, so its wording is the behaviour.
    assert passwords.problem(password, "jonathan") == reason
