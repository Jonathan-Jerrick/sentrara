"""Member passwords: Argon2id, and a policy for what is accepted.

Argon2id because a password is chosen by a person and therefore guessable, so
the hash has to be expensive to compute at scale. API keys and session tokens
are random and use plain SHA-256 instead; see `core.crypto`.
"""

from __future__ import annotations

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# argon2-cffi's defaults are RFC 9106's low-memory profile (t=3, m=64 MiB, p=4).
_hasher = PasswordHasher()

MIN_LENGTH = 12
MAX_LENGTH = 128

# Verified against when there is no usable hash, so an unknown user costs the
# same time as a wrong password. Its password is random per process: a known
# one would be a password for every account whose hash is missing.
_DUMMY = _hasher.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    """Only a real stored hash can match; a missing or empty one never does."""
    try:
        matched = _hasher.verify(stored or _DUMMY, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    return matched and bool(stored)


def needs_rehash(stored: str) -> bool:
    """True when the stored hash used weaker parameters than the current ones."""
    return _hasher.check_needs_rehash(stored)


def problem(password: str, username: str) -> str | None:
    """Why this password is refused, or None.

    Length over composition rules, following NIST SP 800-63B: rules about
    symbols produce `Password1!` and nothing stronger.
    """
    if len(password) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters."
    if len(password) > MAX_LENGTH:
        return f"Use at most {MAX_LENGTH} characters."
    if username and username.lower() in password.lower():
        return "The password cannot contain the username."
    if len(set(password)) < 4:
        return "That password is too repetitive."
    return None
