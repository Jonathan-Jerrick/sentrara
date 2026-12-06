"""Journey 6: a call-records export and the evidence pack are downloaded from
the console; the CSV cells a spreadsheet would run arrive neutralised."""

from __future__ import annotations

import csv
import io
import re
import zipfile
from pathlib import Path

from playwright.sync_api import Locator, Page, expect

from e2e import console
from e2e.api import Member, application, chat, found, mint_key, need, written_call
from e2e.config import Settings
from e2e.conftest import OpenPage

FORMULA = "=1+1"
# What a spreadsheet runs: a cell starting with one of these, unless it is a number.
RISKY = re.compile(r"^[=+\-@\t\r]")


def download(
    page: Page, member: Member, button: Locator, path: str, folder: Path, method: str = "POST"
) -> Path:
    """Press a download button, entering a code if the console asks for one."""
    with page.expect_download(timeout=60_000) as started:
        answer = console.sensitive(page, member, button, path, method)
        assert answer.ok, f"{path} answered {answer.status}"
    target = folder / started.value.suggested_filename
    started.value.save_as(target)
    return target


def csv_cells(archive: Path) -> dict[str, list[list[str]]]:
    with zipfile.ZipFile(archive) as bundle:
        return {
            name: list(csv.reader(io.StringIO(bundle.read(name).decode())))
            for name in bundle.namelist()
            if name.endswith(".csv")
        }


def unsafe(table: list[list[str]]) -> list[str]:
    cells = [cell for row in table for cell in row]
    return [c for c in cells if RISKY.match(c) and not re.fullmatch(r"-?\d+(\.\d+)?", c)]


def test_export_and_evidence_pack(settings: Settings, open_page: OpenPage, tmp_path: Path) -> None:
    org = found(settings, "Exports")
    try:
        app_id = application(org, "Export bot")
        test_key = mint_key(org, app_id, "test")
        # A customer id a spreadsheet would run as a formula.
        answered = chat(settings, test_key, "When is my EMI due?", FORMULA)
        assert answered.status_code == 200, answered.text[:200]
        call = written_call(org.owner, app_id, answered.headers["x-sentrara-call-id"])
        assert call["customer_id"] == FORMULA, call["customer_id"]

        page = open_page()
        console.sign_in(page, settings, org.owner)
        console.go(page, "Audit log")
        page.get_by_label("What").select_option("calls")
        page.get_by_label("Format").select_option("csv")
        export = download(
            page, org.owner, page.get_by_role("button", name="Export"), "/api/v1/exports", tmp_path
        )
        tables = csv_cells(export)
        assert tables, f"no CSV in {export.name}"
        cells = [cell for table in tables.values() for row in table for cell in row]
        assert f"'{FORMULA}" in cells, "the formula-looking customer id is not neutralised"
        assert FORMULA not in cells
        for name, table in tables.items():
            assert not unsafe(table), f"{name}: {unsafe(table)[:5]}"

        console.go(page, "Reports")
        page.get_by_role("button", name="Build pack").click()
        pack = page.locator("li").filter(has=page.get_by_role("button", name="Download once"))
        expect(pack).to_have_count(1, timeout=90_000)
        button = pack.get_by_role("button", name="Download once")
        evidence = download(page, org.owner, button, "/download", tmp_path, "GET")
        for name, table in csv_cells(evidence).items():
            assert not unsafe(table), f"{name} in the evidence pack: {unsafe(table)[:5]}"

        exports = need(org.owner.get("/api/v1/exports")).json()
        packs = [e for e in exports if e["kind"] == "evidence"]
        assert [p["status"] for p in packs] == ["downloaded"], packs
        again = org.owner.get(f"/api/v1/exports/{packs[0]['id']}/download")
        assert again.status_code in (404, 410), f"a second download answered {again.status_code}"
    finally:
        org.close()
