"""axe-core in the page, limited to the rules behind the PRD's accessibility row:
"Text contrast at least 4.5:1, every action reachable by keyboard, no meaning
carried by colour alone". A serious or critical violation of one of them fails."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from playwright.sync_api import BrowserContext, Page, expect

AXE = Path(__file__).parent / "node_modules" / "axe-core" / "axe.min.js"
RULES = (
    # Contrast, and colour as the only cue for a link inside text.
    "color-contrast",
    "link-in-text-block",
    # Every control has a name a screen reader or voice control can use.
    "button-name",
    "link-name",
    "input-button-name",
    "label",
    "select-name",
    "aria-input-field-name",
    "aria-toggle-field-name",
    "aria-command-name",
    "aria-dialog-name",
    "aria-progressbar-name",
    "image-alt",
    "svg-img-alt",
    # Reachable by keyboard, and nothing focusable hidden or nested.
    "scrollable-region-focusable",
    "tabindex",
    "nested-interactive",
    "aria-hidden-focus",
    "frame-focusable-content",
    # ARIA that says what it means.
    "aria-allowed-attr",
    "aria-allowed-role",
    "aria-prohibited-attr",
    "aria-required-attr",
    "aria-required-children",
    "aria-required-parent",
    "aria-roles",
    "aria-valid-attr",
    "aria-valid-attr-value",
)
FAILING = ("serious", "critical")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def install(context: BrowserContext) -> None:
    """In every document the context opens, before the page's own scripts. An
    init script is not subject to the page's CSP, which allows no inline script."""
    if not AXE.exists():
        raise RuntimeError(f"{AXE} is missing: run `npm ci` in e2e/ first")
    context.add_init_script(path=str(AXE))


@dataclass
class Audit:
    """Every page checked, and what failed on each."""

    pages: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def check(self, page: Page, name: str) -> None:
        settle(page)
        name = UUID.sub(":id", name)
        result = page.evaluate(
            "async (rules) => await axe.run(document, "
            "{runOnly: {type: 'rule', values: rules}, resultTypes: ['violations']})",
            list(RULES),
        )
        self.pages[name] = [
            {
                "rule": v["id"],
                "impact": v["impact"],
                "help": v["help"],
                "targets": [", ".join(n["target"]) for n in v["nodes"]][:8],
                "summary": v["nodes"][0].get("failureSummary", "")[:300] if v["nodes"] else "",
            }
            for v in result["violations"]
        ]

    def failures(self) -> dict[str, list[dict[str, Any]]]:
        return {
            name: [v for v in found if v["impact"] in FAILING]
            for name, found in self.pages.items()
            if any(v["impact"] in FAILING for v in found)
        }

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.pages, indent=2))

    def table(self) -> str:
        rows = [
            f"{name}: " + (", ".join(f"{v['rule']} ({v['impact']})" for v in found) or "clean")
            for name, found in self.pages.items()
        ]
        return "\n".join(rows)


def settle(page: Page) -> None:
    """Data loaded and nothing still drawing: no skeleton, no spinner, and no
    transition under way (a button fading back in reads as low contrast)."""
    page.wait_for_load_state("networkidle")
    expect(page.locator(".shimmer")).to_have_count(0)
    expect(page.locator(".spin")).to_have_count(0)
    page.wait_for_function("() => document.getAnimations().every((a) => a.playState !== 'running')")
