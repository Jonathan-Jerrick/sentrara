"""A value the database refuses becomes a 422 with a plain message, and is
logged at error level with its route: the schema should have caught it."""

from __future__ import annotations

import logging

import httpx
import pytest
from sqlalchemy.exc import DataError, DBAPIError

from app.main import create_app


class _OutOfRange(Exception):
    pass


@pytest.mark.asyncio
async def test_a_database_value_error_is_a_logged_422(caplog: pytest.LogCaptureFixture) -> None:
    app = create_app()

    @app.get("/api/v1/_out_of_range/{number}")
    async def out_of_range(number: int) -> None:
        raise DataError("SELECT :n", {"n": number}, _OutOfRange("value out of int32 range"))

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://sentrara") as http:
        with caplog.at_level(logging.ERROR):
            answered = await http.get("/api/v1/_out_of_range/3910209568244")
    assert answered.status_code == 422
    body = answered.json()["error"]
    assert body["code"] == "VALIDATION_FAILED"
    assert "3910209568244" not in answered.text
    assert answered.headers["x-content-type-options"] == "nosniff"
    (record,) = [r for r in caplog.records if r.message == "database refused a request value"]
    assert record.levelno == logging.ERROR
    assert record.__dict__["route"] == "/api/v1/_out_of_range/{number}"
    assert "3910209568244" not in record.getMessage()


class _Driver(Exception):
    def __init__(self, pgcode: str) -> None:
        super().__init__("driver error")
        self.pgcode = pgcode


@pytest.mark.asyncio
@pytest.mark.parametrize(("pgcode", "status"), [("22021", 422), ("22003", 422), ("23505", 500)])
async def test_only_data_exceptions_become_422(pgcode: str, status: int) -> None:
    """asyncpg's NUL-byte error reaches SQLAlchemy as a plain DBAPIError, so
    the SQLSTATE class decides, not the wrapper's type."""
    app = create_app()

    @app.get("/api/v1/_driver")
    async def driver() -> None:
        raise DBAPIError("SELECT 1", {}, _Driver(pgcode))

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://sentrara") as http:
        answered = await http.get("/api/v1/_driver")
    assert answered.status_code == status


def test_a_totp_code_in_other_digits_is_refused_not_crashed() -> None:
    """Arabic-Indic digits pass isdigit(), and compare_digest raises on them:
    without the ASCII check that is a 500 at sign-in."""
    from app.core import totp

    assert totp.verify("JBSWY3DPEHPK3PXP", "١٢٣٤٥٦", last_step=None) is None


def test_a_malformed_outbound_url_is_refused_not_crashed() -> None:
    from app.core import outbound

    with pytest.raises(outbound.Refused):
        outbound.check_url("https://[::1/hook")


@pytest.mark.asyncio
async def test_a_row_removed_mid_write_is_a_conflict_not_a_crash() -> None:
    """Found by the fuzz check: one request deleted an application while another
    was updating it, and the update answered 500."""
    from sqlalchemy.orm.exc import StaleDataError

    app = create_app()

    @app.get("/api/v1/_stale")
    async def stale() -> None:
        raise StaleDataError("UPDATE matched 0 rows")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://sentrara") as http:
        answered = await http.get("/api/v1/_stale")
    assert answered.status_code == 409
    assert answered.json()["error"]["code"] == "CONFLICT"
