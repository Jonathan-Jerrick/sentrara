"""Identity's pure rules, with no database: a role the matrix does not know is
limited in nothing and allowed nothing."""

from __future__ import annotations

import pytest

from app.db.models import Role
from app.modules.identity.permissions import Capability, Permission, allows, limited


@pytest.mark.parametrize("role", ["", "superuser", "OWNER"])
def test_an_unknown_role_is_never_treated_as_limited(role: str) -> None:
    """A "within the limit" answer would let a caller apply a limit and then
    grant; an unknown role must be refused outright instead."""
    assert limited(role, Capability.TOP_UP) is False
    assert not allows(role, Permission.CUSTOMERS_TOP_UP)


def test_only_support_tops_up_within_a_limit() -> None:
    assert [r for r in Role if limited(r.value, Capability.TOP_UP)] == [Role.SUPPORT_AGENT]
