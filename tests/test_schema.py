"""Properties of the data model that must hold for every table."""

from __future__ import annotations

from sqlalchemy import LargeBinary, Text

from app.db.models import Base

# Tables that are not customer data: the tenant itself, and Sentrara's own
# records of training runs and exported bundles (each organisation's share is in
# privacy.training_run_organizations and privacy.training_export_customers, which
# carry it).
_NOT_TENANT_DATA = {
    "identity.organizations",
    "identity.signup_codes",
    "privacy.training_runs",
    "privacy.training_exports",
}

# Column names that would hold what someone said, by any of the usual names.
_TEXT_NAMES = {"prompt", "response", "content", "message", "messages", "text", "body", "completion"}


def test_no_table_has_a_column_for_conversation_text() -> None:
    """The PRD's privacy model: no message or answer text at rest anywhere."""
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            assert column.name not in _TEXT_NAMES, f"{table.fullname}.{column.name}"


def test_the_only_unbounded_text_columns_are_known_and_not_conversation() -> None:
    """A new TEXT column is where text would quietly start being kept."""
    unbounded = {
        f"{table.fullname}.{column.name}"
        for table in Base.metadata.sorted_tables
        for column in table.columns
        if isinstance(column.type, Text)
    }
    assert unbounded == {
        "identity.members.totp_secret_ciphertext",
        "identity.provider_connections.ciphertext",
        "governance.policy_revisions.note",
        "governance.policy_revisions.approval_note",
        # Sealed: a data key wrapped under TRAINING_KEY, training text under that
        # data key, and an access report under the data key or a derived key.
        "privacy.data_keys.wrapped_key",
        "privacy.training_samples.ciphertext",
        "privacy.data_requests.report_ciphertext",
        # Sealed under CREDENTIAL_KEY: a webhook signing secret and a Slack or
        # Discord URL, both credentials.
        "operations.webhook_endpoints.secret_ciphertext",
        "operations.alert_channels.url_ciphertext",
    }


def test_the_only_binary_column_is_an_export_waiting_to_be_downloaded() -> None:
    """Bytes are where text could hide as easily as in TEXT."""
    binary = {
        f"{table.fullname}.{column.name}"
        for table in Base.metadata.sorted_tables
        for column in table.columns
        if isinstance(column.type, LargeBinary)
    }
    assert binary == {"operations.exports.archive"}


def test_every_customer_data_table_carries_the_organisation() -> None:
    for table in Base.metadata.sorted_tables:
        if table.fullname in _NOT_TENANT_DATA:
            continue
        assert "organization_id" in table.columns, table.fullname
