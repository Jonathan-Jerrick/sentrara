"""Journey 2: the founder invites one member per role in the console; each joins
and enrols two-factor. Then, role by role, every control the PRD's permission
table denies is absent from the page (or the page from the sidebar), the same
control is present for a role it allows, and the server answers 403 when the
denied role asks it directly.

Admin's member management is "Invite only": changing a role, removing someone,
resetting two-factor, issuing a reset link and choosing a Support agent's
applications are the Owner's alone."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from playwright.sync_api import Page, expect

from e2e import console
from e2e.api import (
    Member,
    error_code,
    found,
    need,
    username,
)
from e2e.config import Settings
from e2e.conftest import OpenPage
from e2e.world import STOCK_CUSTOMER, stocked

ROLES = (
    ("owner", "Owner"),
    ("admin", "Admin"),
    ("developer", "Developer"),
    ("security_analyst", "Security analyst"),
    ("privacy_officer", "Privacy officer"),
    ("support_agent", "Support agent"),
    ("viewer", "Viewer"),
)


@dataclass
class World:
    """What the founder set up for the roles to look at."""

    app_id: str
    policy_id: str
    policy_version: int
    item_id: str
    request_id: str
    customer: str
    members: dict[str, Member]
    pages: dict[str, Page]


@dataclass(frozen=True)
class Gate:
    name: str
    allowed: frozenset[str]
    # The request a denied role makes directly: method, path, JSON body.
    request: Callable[[World], tuple[str, str, dict[str, Any] | None]]
    # Who can open the page the control is on, and how to look at it there.
    page: frozenset[str] = frozenset()
    look: Callable[[Page, World], int] | None = None
    # Or the sidebar entry that leads to it.
    sidebar: str = ""


def roles(*names: str) -> frozenset[str]:
    return frozenset(names)


EVERYONE = roles(*(r for r, _ in ROLES))


def _members_row(page: Page, world: World) -> Any:
    page.goto(f"{page.url.split('/app')[0]}/app/members")
    row = page.locator("tbody tr", has_text=world.members["viewer"].username)
    expect(row).to_have_count(1)
    return row


def role_select(page: Page, world: World) -> int:
    viewer = world.members["viewer"].username
    _members_row(page, world)
    return page.get_by_label(f"Role for {viewer}").count()


def remove_button(page: Page, world: World) -> int:
    return int(_members_row(page, world).get_by_role("button", name="Remove").count())


def reset_two_factor(page: Page, world: World) -> int:
    return int(_members_row(page, world).get_by_role("button", name="Reset two-factor").count())


def reset_link(page: Page, world: World) -> int:
    return int(_members_row(page, world).get_by_role("button", name="Reset link").count())


def assignments(page: Page, world: World) -> int:
    _members_row(page, world)
    return page.get_by_text("Support agents' applications").count()


def new_application(page: Page, world: World) -> int:
    page.goto(f"{page.url.split('/app')[0]}/app")
    expect(page.get_by_role("heading", name="Applications", exact=True)).to_be_visible()
    return page.get_by_role("link", name="New application").count()


def new_key(page: Page, world: World) -> int:
    page.goto(f"{page.url.split('/app')[0]}/app/a/{world.app_id}/settings")
    expect(page.get_by_text("Provider key")).to_be_visible()
    return page.get_by_role("button", name="New key").count()


def approve(page: Page, world: World) -> int:
    page.goto(f"{page.url.split('/app')[0]}/app/a/{world.app_id}/policies/{world.policy_id}")
    expect(page.get_by_text("Waiting for approval.")).to_be_visible()
    return page.get_by_role("button", name="Approve and enforce").count()


def decide(page: Page, world: World) -> int:
    page.goto(f"{page.url.split('/app')[0]}/app/review/{world.item_id}")
    decision = page.get_by_role("group", name="Decision")
    notice = page.get_by_text("Open. A Security analyst decides review items.")
    expect(decision.or_(notice)).to_be_visible()
    return decision.count()


def decide_request(page: Page, world: World) -> int:
    page.goto(f"{page.url.split('/app')[0]}/app/privacy")
    row = page.locator("li").filter(has_text=STOCK_CUSTOMER).filter(has_text="Access")
    expect(row).to_have_count(1)
    return row.get_by_role("button", name="Approve and build report").count()


def add_rule(page: Page, world: World) -> int:
    page.goto(f"{page.url.split('/app')[0]}/app/alerts")
    expect(page.get_by_role("heading", name="Rules", exact=True)).to_be_visible()
    return page.get_by_role("button", name="Add rule").count()


def top_up(page: Page, world: World) -> int:
    page.goto(f"{page.url.split('/app')[0]}/app/a/{world.app_id}/customers/{world.customer}")
    expect(page.get_by_role("heading", name=STOCK_CUSTOMER)).to_be_visible()
    expect(page.get_by_text("This month, counted in IST.")).to_be_visible()
    return page.get_by_role("button", name="Top up").count()


def _member(world: World, role: str) -> str:
    return world.members[role].id


GATES = (
    Gate(
        "invite a member",
        roles("owner", "admin"),
        lambda w: ("POST", "/api/v1/invites", {"role": "viewer"}),
        sidebar="Members and security",
    ),
    Gate(
        "change a member's role",
        roles("owner"),
        lambda w: ("PATCH", f"/api/v1/members/{_member(w, 'viewer')}", {"role": "viewer"}),
        roles("owner", "admin"),
        role_select,
    ),
    Gate(
        "remove a member",
        roles("owner"),
        lambda w: ("DELETE", f"/api/v1/members/{_member(w, 'viewer')}", None),
        roles("owner", "admin"),
        remove_button,
    ),
    Gate(
        "reset a member's two-factor",
        roles("owner"),
        lambda w: ("POST", f"/api/v1/members/{_member(w, 'viewer')}/two-factor/reset", None),
        roles("owner", "admin"),
        reset_two_factor,
    ),
    Gate(
        "issue a password reset link",
        roles("owner"),
        lambda w: ("POST", f"/api/v1/members/{_member(w, 'viewer')}/password-reset", None),
        roles("owner", "admin"),
        reset_link,
    ),
    Gate(
        "choose a Support agent's applications",
        roles("owner"),
        lambda w: (
            "PUT",
            f"/api/v1/members/{_member(w, 'support_agent')}/applications",
            {"application_ids": [w.app_id]},
        ),
        roles("owner", "admin"),
        assignments,
    ),
    Gate(
        "create an application",
        roles("owner", "admin"),
        lambda w: ("POST", "/api/v1/applications", {"name": "Not allowed"}),
        EVERYONE,
        new_application,
    ),
    Gate(
        "mint an API key",
        roles("owner", "admin", "developer"),
        lambda w: ("POST", f"/api/v1/applications/{w.app_id}/keys", {"name": "x", "mode": "test"}),
        roles("owner", "admin", "developer", "security_analyst"),
        new_key,
        sidebar="Settings",
    ),
    Gate(
        "approve a policy",
        roles("owner", "admin"),
        lambda w: (
            "POST",
            f"/api/v1/policies/{w.policy_id}/approve",
            {"note": "", "version": w.policy_version},
        ),
        roles("owner", "admin", "security_analyst", "privacy_officer"),
        approve,
        sidebar="Policies",
    ),
    Gate(
        "decide a review item",
        roles("security_analyst"),
        lambda w: (
            "POST",
            f"/api/v1/review/items/{w.item_id}/decision",
            {"decision": "confirm", "reason": "correct"},
        ),
        roles("owner", "admin", "security_analyst", "privacy_officer"),
        decide,
        sidebar="Review queue",
    ),
    Gate(
        "decide a data request",
        roles("privacy_officer"),
        lambda w: (
            "POST",
            f"/api/v1/privacy/requests/{w.request_id}/approve",
            {"reason": "identity_verified"},
        ),
        roles("owner", "privacy_officer"),
        decide_request,
        sidebar="Privacy",
    ),
    Gate(
        "read the audit log",
        roles("owner", "admin", "security_analyst", "privacy_officer"),
        lambda w: ("GET", "/api/v1/audit", None),
        sidebar="Audit log",
    ),
    Gate(
        "write an alert rule",
        roles("owner", "admin", "security_analyst"),
        lambda w: (
            "POST",
            "/api/v1/alerts/rules",
            {
                "name": "not allowed",
                "metric": "refusals",
                "application_id": None,
                "comparison": "above",
                "threshold": 0,
                "baseline_multiple": None,
                "window_minutes": 5,
                "min_calls": 0,
                "code": None,
                "channel_ids": [],
            },
        ),
        roles("owner", "admin", "security_analyst", "privacy_officer"),
        add_rule,
        sidebar="Alerts and incidents",
    ),
    Gate(
        "read reports",
        roles("owner", "admin", "privacy_officer", "viewer"),
        lambda w: ("GET", "/api/v1/reports/monthly", None),
        sidebar="Reports",
    ),
    Gate(
        "manage webhooks",
        roles("owner", "admin", "developer"),
        lambda w: ("GET", "/api/v1/webhooks", None),
        sidebar="Webhooks",
    ),
    Gate(
        "turn training on or set retention",
        roles("owner"),
        lambda w: ("PATCH", "/api/v1/privacy/settings", {"retention_days": 365}),
    ),
    Gate(
        "top up a customer's allowance",
        roles("owner", "admin", "support_agent"),
        lambda w: (
            "POST",
            f"/api/v1/applications/{w.app_id}/customers/{w.customer}/top-ups",
            {"tokens": 1, "reason": "goodwill"},
        ),
        roles("owner", "admin", "security_analyst", "privacy_officer", "support_agent"),
        top_up,
        sidebar="Customers",
    ),
)


def invite_link(page: Page, label: str, previous: str) -> str:
    page.get_by_role("button", name="Invite", exact=True).click()
    page.get_by_label("Role").select_option(label=label)
    with page.expect_response(lambda r: r.url.endswith("/api/v1/invites")) as created:
        page.get_by_role("button", name="Create link").click()
    token = created.value.json()["token"]
    # The panel still shows the last link until the new one renders.
    link = page.locator("code", has_text=f"/invite#{token}")
    expect(link).to_be_visible()
    assert link.inner_text().strip() != previous
    return link.inner_text().strip()


def join(page: Page, link: str, member: Member) -> None:
    console.open_invite(page, link)
    page.get_by_label("Username").fill(member.username)
    page.get_by_label("Password").fill(member.password)
    joined = console.submit(page, page.get_by_role("button", name="Join"), "/invites/accept")
    assert joined.status == 201, f"joining answered {joined.status}"
    member.id = str(joined.json()["member"]["id"])
    console.enrol(page, member)


def test_every_role_sees_and_may_do_only_its_own(settings: Settings, open_page: OpenPage) -> None:
    org = found(settings, "Roles")
    try:
        stock = stocked(settings, org, "Roles bot")
        app_id, customer = stock.app_id, stock.customer
        founder = open_page()
        console.sign_in(founder, settings, org.owner)
        console.go(founder, "Members and security")
        members: dict[str, Member] = {}
        pages: dict[str, Page] = {}
        link = ""
        for role, label in ROLES:
            link = invite_link(founder, label, link)
            member = Member(settings, role, username(settings, role.split("_")[0]))
            page = open_page()
            join(page, link, member)
            members[role], pages[role] = member, page

        # The founder scopes the Support agent to the application, on the Members page.
        founder.reload()
        founder.get_by_role("checkbox", name="Roles bot").check()
        founder.get_by_role("button", name="Save").click()
        expect(
            founder.get_by_text(f"Saved for {members['support_agent'].username}")
        ).to_be_visible()
        assigned = need(
            org.owner.get(f"/api/v1/members/{members['support_agent'].id}/applications")
        ).json()
        assert [a["id"] for a in assigned] == [app_id], assigned

        listed = {m["username"]: m for m in need(org.owner.get("/api/v1/members")).json()}
        for role, member in members.items():
            assert listed[member.username]["role"] == role
            assert listed[member.username]["totp_enabled"] is True

        world = World(
            app_id, stock.policy_id, stock.policy_version, stock.item_id, stock.request_id,
            customer, members, pages,
        )  # fmt: skip
        wrong: list[str] = []
        for role, _ in ROLES:
            page, member = pages[role], members[role]
            api = Member(settings, role, member.username).adopt(page.context.cookies())
            # The roles that can open the application see its pages and the organisation's.
            page.goto(f"{settings.base}/app/a/{app_id}")
            sidebar = set(console.sidebar_labels(page))
            for gate in GATES:
                allowed = role in gate.allowed
                if gate.sidebar and role not in gate.page and (gate.sidebar in sidebar) != allowed:
                    wrong.append(
                        f"{role}: sidebar {gate.sidebar!r} {'missing' if allowed else 'shown'}"
                    )
                if gate.look is not None and role in gate.page:
                    shown = gate.look(page, world) > 0
                    if shown != allowed:
                        wrong.append(f"{role}: {gate.name} {'missing' if allowed else 'shown'}")
                if not allowed:
                    method, path, body = gate.request(world)
                    answer = (
                        api.call(method, path, json=body)
                        if body is not None
                        else api.call(method, path)
                    )
                    # Refused for the role, not for want of a fresh code.
                    if answer.status_code != 403 or error_code(answer) == "STEP_UP_REQUIRED":
                        wrong.append(f"{role}: {gate.name} answered {answer.status_code}, not 403")
            api.close()
        assert not wrong, "\n".join(wrong)
    finally:
        org.close()
