"""Member passwords."""

from __future__ import annotations

import pytest

from app.core import passwords


def test_the_hash_is_argon2id_and_salted() -> None:
    first = passwords.hash_password("correct horse battery")
    second = passwords.hash_password("correct horse battery")
    assert first.startswith("$argon2id$")
    assert first != second


def test_the_right_password_verifies_and_a_wrong_one_does_not() -> None:
    stored = passwords.hash_password("correct horse battery")
    assert passwords.verify_password(stored, "correct horse battery") is True
    assert passwords.verify_password(stored, "correct horse batterY") is False


def test_an_unknown_user_never_verifies() -> None:
    """None stands for "no such user"; it is checked against a dummy hash so it
    costs the same time, and it must never come back true."""
    assert passwords.verify_password(None, "sentrara-timing-equaliser") is False
    assert passwords.verify_password(None, "anything") is False


def test_an_empty_stored_hash_never_verifies(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even with the timing dummy's own password, which a reader of the source
    would otherwise know."""
    assert passwords.verify_password("", "sentrara-timing-equaliser") is False
    known = "a-password-everyone-knows"
    monkeypatch.setattr(passwords, "_DUMMY", passwords.hash_password(known))
    assert passwords.verify_password("", known) is False
    assert passwords.verify_password(None, known) is False


def test_a_corrupt_stored_hash_is_a_failure_not_a_crash() -> None:
    assert passwords.verify_password("not-a-hash", "anything") is False


def test_a_fresh_hash_does_not_need_rehashing() -> None:
    assert passwords.needs_rehash(passwords.hash_password("correct horse battery")) is False


@pytest.mark.parametrize(
    ("password", "reason"),
    [
        ("short", "at least"),
        ("x" * 129, "at most"),
        ("my-name-is-jonathan", "username"),
        ("aaaaaaaaaaaaaaaa", "repetitive"),
    ],
)
def test_weak_passwords_are_refused_with_a_reason(password: str, reason: str) -> None:
    problem = passwords.problem(password, "jonathan")
    assert problem is not None
    assert reason in problem


def test_a_long_passphrase_is_accepted_without_symbol_rules() -> None:
    assert passwords.problem("plain words make a long passphrase", "jonathan") is None
