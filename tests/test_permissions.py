"""The permission matrix, checked against the PRD table row by row.

`PRD_TABLE` is the table from "Sentrara — Product Requirements", section
"Users and roles", pasted as it appears there. If either side changes without
the other, the row that disagrees fails by name.
"""

from __future__ import annotations

import pytest

from app.db.models import Role
from app.modules.identity.permissions import (
    COLUMNS,
    MATRIX,
    Capability,
    Cell,
    Permission,
    allows,
    assigned_only,
    needs_totp,
    short_idle,
)

PRD_TABLE = """
| Can | Owner | Admin | Developer | Security | Privacy | Support | Viewer |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Manage members and organisation settings | Yes | Invite only | — | — | — | — | — |
| Turn training use on or off; set retention | Yes | — | — | — | Recommend | — | — |
| Applications, provider keys, budgets, allowances | Yes | Yes | Read | Read | — | — | — |
| API keys and webhooks | Yes | Yes | Yes | — | — | — | — |
| Write policies, run them in shadow, use the sandbox | Yes | Yes | — | Yes | Read | — | — |
| Approve a policy to enforce (not your own, unless you are the only Owner or Admin) | Yes | Yes | — | — | — | — | — |
| Review queue and disputes | Read | Read | — | Yes | Read | File for a customer | — |
| Look up one customer (metadata only) | Yes | Yes | — | Yes | Yes | Yes | — |
| Top up an allowance, lift a suspension | Yes | Yes | — | — | — | Within the Admin's limit | — |
| Data requests and erasure | Read | — | — | — | Yes | Open on a customer's behalf | — |
| Dashboards | Yes | Yes | Yes | Yes | Yes | Own application | Yes |
| Audit log and exports | Yes | Yes | — | Yes | Yes | — | — |
| Alerts and incidents: rules, acknowledge, resolve | Yes | Yes | — | Yes | Read | — | — |
| Monthly report and evidence pack | Yes | Yes | — | — | Yes | — | Yes |
| See token savings (never shown to customers) | Yes | Yes | — | — | — | — | Yes |
"""


def _prd_rows() -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in PRD_TABLE.strip().splitlines()[2:]:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rows[cells[0]] = cells[1:]
    return rows


PRD = _prd_rows()


def test_the_matrix_has_exactly_the_prd_rows() -> None:
    assert {c.value for c in MATRIX} == set(PRD)


@pytest.mark.parametrize("capability", list(Capability), ids=lambda c: c.name)
def test_each_row_matches_the_prd(capability: Capability) -> None:
    expected = PRD[capability.value]
    actual = [MATRIX[capability][role].value for role in COLUMNS]
    assert actual == expected


# What each permission a route asks for resolves to, written out so a change
# to the mapping cannot pass by changing the expectation along with it.
EXPECTED: dict[Permission, set[Role]] = {
    Permission.ACCOUNT: set(Role),
    Permission.MEMBERS_INVITE: {Role.OWNER, Role.ADMIN},
    Permission.MEMBERS_MANAGE: {Role.OWNER},
    # The Admin's cell is "Invite only": recovery and assignment are the Owner's.
    Permission.MEMBERS_RECOVER: {Role.OWNER},
    Permission.MEMBERS_ASSIGN: {Role.OWNER},
    Permission.SAVINGS_READ: {Role.OWNER, Role.ADMIN, Role.VIEWER},
    Permission.ORGANIZATION_MANAGE: {Role.OWNER},
    Permission.APPLICATIONS_READ: {
        Role.OWNER,
        Role.ADMIN,
        Role.DEVELOPER,
        Role.SECURITY_ANALYST,
    },
    Permission.APPLICATIONS_WRITE: {Role.OWNER, Role.ADMIN},
    Permission.KEYS_MANAGE: {Role.OWNER, Role.ADMIN, Role.DEVELOPER},
    Permission.POLICIES_READ: {
        Role.OWNER,
        Role.ADMIN,
        Role.SECURITY_ANALYST,
        Role.PRIVACY_OFFICER,
    },
    Permission.POLICIES_WRITE: {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST},
    Permission.POLICIES_APPROVE: {Role.OWNER, Role.ADMIN},
    # Support's cell is "Own application": granted, and narrowed to assigned
    # applications by the application scope.
    Permission.DASHBOARDS_READ: set(Role),
    Permission.CUSTOMERS_READ: set(Role) - {Role.DEVELOPER, Role.VIEWER},
    Permission.CUSTOMERS_TOP_UP: {Role.OWNER, Role.ADMIN, Role.SUPPORT_AGENT},
    Permission.SUSPENSIONS_DECIDE: {Role.OWNER, Role.ADMIN, Role.SUPPORT_AGENT},
    Permission.CUSTOMERS_SUSPEND: {Role.OWNER, Role.ADMIN},
    Permission.AUDIT_READ: {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    Permission.REVIEW_READ: {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.PRIVACY_OFFICER},
    Permission.REVIEW_DECIDE: {Role.SECURITY_ANALYST},
    Permission.DISPUTES_FILE: {Role.SECURITY_ANALYST, Role.SUPPORT_AGENT},
    Permission.PRIVACY_READ: {Role.OWNER, Role.PRIVACY_OFFICER},
    Permission.TRAINING_MANAGE: {Role.OWNER},
    Permission.TRAINING_RECOMMEND: {Role.PRIVACY_OFFICER},
    Permission.DATA_REQUESTS_DECIDE: {Role.PRIVACY_OFFICER},
    Permission.DATA_REQUESTS_OPEN: {Role.PRIVACY_OFFICER, Role.SUPPORT_AGENT},
    Permission.ALERTS_READ: {
        Role.OWNER,
        Role.ADMIN,
        Role.SECURITY_ANALYST,
        Role.PRIVACY_OFFICER,
    },
    Permission.ALERTS_MANAGE: {Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST},
    Permission.REPORTS_READ: {Role.OWNER, Role.ADMIN, Role.PRIVACY_OFFICER, Role.VIEWER},
}


def test_every_permission_has_an_expectation() -> None:
    assert set(EXPECTED) == set(Permission)


@pytest.mark.parametrize("permission", list(Permission), ids=lambda p: p.value)
def test_each_permission_grants_exactly_the_expected_roles(permission: Permission) -> None:
    assert {role for role in Role if allows(role.value, permission)} == EXPECTED[permission]


def test_a_qualified_cell_grants_only_once_its_limit_exists() -> None:
    """ "Within the Admin's limit" grants because the application now defines the
    limit (and, for a lift's row, a proposed suspension is Support's to decide),
    "Own application" because assignment now defines what is own, and
    "File for a customer" because disputes now exist. The rest grant nothing."""
    support = Role.SUPPORT_AGENT.value
    assert {p for p in Permission if allows(support, p)} == {
        Permission.ACCOUNT,
        Permission.CUSTOMERS_READ,
        Permission.CUSTOMERS_TOP_UP,
        Permission.SUSPENSIONS_DECIDE,
        Permission.DASHBOARDS_READ,
        Permission.DISPUTES_FILE,
        Permission.DATA_REQUESTS_OPEN,
    }
    assert assigned_only(support)
    assert not any(assigned_only(r.value) for r in Role if r is not Role.SUPPORT_AGENT)
    for cell in (Cell.RECOMMEND, Cell.FILE_FOR_CUSTOMER, Cell.OPEN_ON_BEHALF):
        holders = [c for c in MATRIX if cell in MATRIX[c].values()]
        assert holders, cell


def test_an_unknown_role_is_granted_nothing() -> None:
    assert not any(allows("superuser", p) for p in Permission)


def test_two_factor_is_required_for_every_role() -> None:
    assert {r for r in Role if needs_totp(r.value)} == set(Role)


def test_the_short_idle_limit_is_for_owner_admin_and_privacy() -> None:
    assert {r for r in Role if short_idle(r.value)} == {
        Role.OWNER,
        Role.ADMIN,
        Role.PRIVACY_OFFICER,
    }
