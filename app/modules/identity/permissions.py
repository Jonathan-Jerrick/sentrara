"""Who may do what: the PRD's permission matrix, as data.

`MATRIX` is the PRD table cell for cell. `PERMISSIONS` says which cells of
which row grant each permission a route asks for. Keeping the two apart means
the table can be checked against the PRD row by row, and a qualified cell such
as "Own application" or "Within the Admin's limit" grants nothing until the
feature that defines its limit exists — a cell that is not listed is a denial.
"""

from __future__ import annotations

from enum import StrEnum

from app.db.models import Role


class Cell(StrEnum):
    YES = "Yes"
    NO = "—"
    READ = "Read"
    INVITE_ONLY = "Invite only"
    RECOMMEND = "Recommend"
    FILE_FOR_CUSTOMER = "File for a customer"
    WITHIN_LIMIT = "Within the Admin's limit"
    OPEN_ON_BEHALF = "Open on a customer's behalf"
    OWN_APPLICATION = "Own application"


class Capability(StrEnum):
    """The PRD's rows, worded as the PRD words them."""

    MEMBERS = "Manage members and organisation settings"
    TRAINING = "Turn training use on or off; set retention"
    APPLICATIONS = "Applications, provider keys, budgets, allowances"
    KEYS = "API keys and webhooks"
    POLICIES = "Write policies, run them in shadow, use the sandbox"
    APPROVE = "Approve a policy to enforce (not your own, unless you are the only Owner or Admin)"
    REVIEW = "Review queue and disputes"
    CUSTOMER_LOOKUP = "Look up one customer (metadata only)"
    TOP_UP = "Top up an allowance, lift a suspension"
    DATA_REQUESTS = "Data requests and erasure"
    DASHBOARDS = "Dashboards"
    AUDIT = "Audit log and exports"
    ALERTS = "Alerts and incidents: rules, acknowledge, resolve"
    REPORTS = "Monthly report and evidence pack"
    SAVINGS = "See token savings (never shown to customers)"


# Column order of the PRD table.
COLUMNS: tuple[Role, ...] = (
    Role.OWNER,
    Role.ADMIN,
    Role.DEVELOPER,
    Role.SECURITY_ANALYST,
    Role.PRIVACY_OFFICER,
    Role.SUPPORT_AGENT,
    Role.VIEWER,
)

Y, N, R = Cell.YES, Cell.NO, Cell.READ


def _row(*cells: Cell) -> dict[Role, Cell]:
    return dict(zip(COLUMNS, cells, strict=True))


MATRIX: dict[Capability, dict[Role, Cell]] = {
    Capability.MEMBERS: _row(Y, Cell.INVITE_ONLY, N, N, N, N, N),
    Capability.TRAINING: _row(Y, N, N, N, Cell.RECOMMEND, N, N),
    Capability.APPLICATIONS: _row(Y, Y, R, R, N, N, N),
    Capability.KEYS: _row(Y, Y, Y, N, N, N, N),
    Capability.POLICIES: _row(Y, Y, N, Y, R, N, N),
    Capability.APPROVE: _row(Y, Y, N, N, N, N, N),
    Capability.REVIEW: _row(R, R, N, Y, R, Cell.FILE_FOR_CUSTOMER, N),
    Capability.CUSTOMER_LOOKUP: _row(Y, Y, N, Y, Y, Y, N),
    Capability.TOP_UP: _row(Y, Y, N, N, N, Cell.WITHIN_LIMIT, N),
    Capability.DATA_REQUESTS: _row(R, N, N, N, Y, Cell.OPEN_ON_BEHALF, N),
    Capability.DASHBOARDS: _row(Y, Y, Y, Y, Y, Cell.OWN_APPLICATION, Y),
    Capability.AUDIT: _row(Y, Y, N, Y, Y, N, N),
    Capability.ALERTS: _row(Y, Y, N, Y, R, N, N),
    Capability.REPORTS: _row(Y, Y, N, N, Y, N, Y),
    Capability.SAVINGS: _row(Y, Y, N, N, N, N, Y),
}


class Permission(StrEnum):
    """What a route asks for."""

    # Every member, for their own account: sessions, two-factor, who am I.
    ACCOUNT = "account"
    MEMBERS_INVITE = "members.invite"
    MEMBERS_MANAGE = "members.manage"
    # Reset another member's two-factor or issue a password-reset link.
    MEMBERS_RECOVER = "members.recover"
    # Assign members to applications, which is what scopes a Support agent.
    MEMBERS_ASSIGN = "members.assign"
    ORGANIZATION_MANAGE = "organization.manage"
    APPLICATIONS_READ = "applications.read"
    APPLICATIONS_WRITE = "applications.write"
    KEYS_MANAGE = "keys.manage"
    POLICIES_READ = "policies.read"
    POLICIES_WRITE = "policies.write"
    POLICIES_APPROVE = "policies.approve"
    DASHBOARDS_READ = "dashboards.read"
    CUSTOMERS_READ = "customers.read"
    # Top up within the limit an Admin sets, or lift a suspension.
    CUSTOMERS_TOP_UP = "customers.top_up"
    CUSTOMERS_SUSPEND = "customers.suspend"
    # Confirm or dismiss a suspension a policy proposed: the row that lifts one.
    SUSPENSIONS_DECIDE = "customers.suspensions.decide"
    AUDIT_READ = "audit.read"
    # What Sentrara saved. The company's figure, never its customers'.
    SAVINGS_READ = "savings.read"
    # The review queue: reading it, and confirming or overturning an item.
    REVIEW_READ = "review.read"
    REVIEW_DECIDE = "review.decide"
    # Filing a dispute or an answer-quality report for a customer.
    DISPUTES_FILE = "disputes.file"
    # The Privacy page: data requests, the erasure log, consent, training text held.
    PRIVACY_READ = "privacy.read"
    # Training on or off and both retention periods (Owner), or a recommendation
    # on them (Privacy officer: "Recommend").
    TRAINING_MANAGE = "training.manage"
    TRAINING_RECOMMEND = "training.recommend"
    # Approving or rejecting access and erasure requests.
    DATA_REQUESTS_DECIDE = "data_requests.decide"
    # Opening one for a customer (Support: "Open on a customer's behalf").
    DATA_REQUESTS_OPEN = "data_requests.open"
    # Alerts and incidents: reading them, and writing rules, acknowledging and
    # resolving. Opening a security incident is limited to Owner and Admin by
    # the route, on top of this.
    ALERTS_READ = "alerts.read"
    ALERTS_MANAGE = "alerts.manage"
    REPORTS_READ = "reports.read"


# Support's dashboard cell is "Own application": it grants, and
# `ASSIGNED_ONLY` limits every application route for that role to the
# applications the member is assigned to. Its top-up cell is "Within the
# Admin's limit": the limit is the application's `top_up_limit_tokens`,
# enforced by the route.
PERMISSIONS: dict[Permission, tuple[Capability, frozenset[Cell]]] = {
    Permission.MEMBERS_INVITE: (Capability.MEMBERS, frozenset({Y, Cell.INVITE_ONLY})),
    Permission.MEMBERS_MANAGE: (Capability.MEMBERS, frozenset({Y})),
    # "Invite only" grants the invite and nothing else: recovery and Support's
    # application scope are the Owner's.
    Permission.MEMBERS_RECOVER: (Capability.MEMBERS, frozenset({Y})),
    Permission.MEMBERS_ASSIGN: (Capability.MEMBERS, frozenset({Y})),
    Permission.ORGANIZATION_MANAGE: (Capability.MEMBERS, frozenset({Y})),
    Permission.APPLICATIONS_READ: (Capability.APPLICATIONS, frozenset({Y, R})),
    Permission.APPLICATIONS_WRITE: (Capability.APPLICATIONS, frozenset({Y})),
    Permission.KEYS_MANAGE: (Capability.KEYS, frozenset({Y})),
    Permission.POLICIES_READ: (Capability.POLICIES, frozenset({Y, R})),
    Permission.POLICIES_WRITE: (Capability.POLICIES, frozenset({Y})),
    Permission.POLICIES_APPROVE: (Capability.APPROVE, frozenset({Y})),
    Permission.DASHBOARDS_READ: (Capability.DASHBOARDS, frozenset({Y, Cell.OWN_APPLICATION})),
    Permission.CUSTOMERS_READ: (Capability.CUSTOMER_LOOKUP, frozenset({Y})),
    Permission.CUSTOMERS_TOP_UP: (Capability.TOP_UP, frozenset({Y, Cell.WITHIN_LIMIT})),
    Permission.CUSTOMERS_SUSPEND: (Capability.TOP_UP, frozenset({Y})),
    # Support for its assigned applications, as for a lift.
    Permission.SUSPENSIONS_DECIDE: (Capability.TOP_UP, frozenset({Y, Cell.WITHIN_LIMIT})),
    Permission.AUDIT_READ: (Capability.AUDIT, frozenset({Y})),
    Permission.SAVINGS_READ: (Capability.SAVINGS, frozenset({Y})),
    Permission.REVIEW_READ: (Capability.REVIEW, frozenset({Y, R})),
    Permission.REVIEW_DECIDE: (Capability.REVIEW, frozenset({Y})),
    # Support's cell is "File for a customer"; filing is all it grants.
    Permission.DISPUTES_FILE: (Capability.REVIEW, frozenset({Y, Cell.FILE_FOR_CUSTOMER})),
    Permission.PRIVACY_READ: (Capability.DATA_REQUESTS, frozenset({Y, R})),
    Permission.TRAINING_MANAGE: (Capability.TRAINING, frozenset({Y})),
    Permission.TRAINING_RECOMMEND: (Capability.TRAINING, frozenset({Cell.RECOMMEND})),
    Permission.DATA_REQUESTS_DECIDE: (Capability.DATA_REQUESTS, frozenset({Y})),
    Permission.DATA_REQUESTS_OPEN: (
        Capability.DATA_REQUESTS,
        frozenset({Y, Cell.OPEN_ON_BEHALF}),
    ),
    Permission.ALERTS_READ: (Capability.ALERTS, frozenset({Y, R})),
    Permission.ALERTS_MANAGE: (Capability.ALERTS, frozenset({Y})),
    Permission.REPORTS_READ: (Capability.REPORTS, frozenset({Y})),
}

# Roles that see only the applications they are assigned to (PRD: "Own
# application"; the support page says agents cannot see customers of
# applications they are not assigned to).
ASSIGNED_ONLY: frozenset[Role] = frozenset({Role.SUPPORT_AGENT})


def assigned_only(role: str) -> bool:
    return role in ASSIGNED_ONLY


# Every role sees customer ids, call records or keys, so every role must have
# two-factor on before it can do anything else.
TOTP_REQUIRED: frozenset[Role] = frozenset(COLUMNS)

# Roles whose sessions end after the short idle limit: they can change who
# holds power, where data goes, or what is kept.
SHORT_IDLE: frozenset[Role] = frozenset({Role.OWNER, Role.ADMIN, Role.PRIVACY_OFFICER})


def allows(role: str, permission: Permission) -> bool:
    if permission is Permission.ACCOUNT:
        return role in COLUMNS
    capability, cells = PERMISSIONS[permission]
    try:
        return MATRIX[capability][Role(role)] in cells
    except ValueError:
        return False


def sees_customers(role: str) -> bool:
    """Whether a role may see the company's customer ids. Dashboards reach
    roles with no customer lookup (Developer, Viewer); they get none."""
    return allows(role, Permission.CUSTOMERS_READ)


def limited(role: str, capability: Capability) -> bool:
    """True where the role's cell is "Within the Admin's limit"."""
    try:
        return MATRIX[capability][Role(role)] is Cell.WITHIN_LIMIT
    except ValueError:
        return False


def granted(role: str) -> list[str]:
    return sorted(p.value for p in Permission if allows(role, p))


def needs_totp(role: str) -> bool:
    return role in TOTP_REQUIRED


def short_idle(role: str) -> bool:
    return role in SHORT_IDLE
