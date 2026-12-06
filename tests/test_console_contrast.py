"""Text contrast of the console's theme tokens: at least 4.5:1 (WCAG 2.2 AA for
body text) for every text colour on every surface it is drawn on, in both themes.

Translucent status backgrounds are composited over the panel they sit on before
measuring. The light theme is written twice (chosen, and from the system
setting); the two must agree.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

CSS = Path(__file__).resolve().parents[1] / "console" / "src" / "styles.css"
MINIMUM = 4.5
TEXT = ("ink", "ink-2", "ink-3", "accent-text")
SURFACES = ("canvas", "panel", "panel-2", "raised")
STATUS = ("ok", "warn", "bad", "info")

RGBA = tuple[float, float, float, float]


def _block(css: str, opener: str) -> dict[str, str]:
    start = css.index(opener)
    body = css[css.index("{", start) + 1 :]
    depth = 1
    for index, char in enumerate(body):
        depth += {"{": 1, "}": -1}.get(char, 0)
        if depth == 0:
            inner = body[:index]
            break
    # The media query wraps a second rule: read the innermost declarations.
    if "{" in inner:
        inner = inner[inner.index("{") + 1 :]
    return dict(re.findall(r"--([\w-]+):\s*([^;]+);", inner))


def themes() -> dict[str, dict[str, str]]:
    css = CSS.read_text()
    return {
        "dark": _block(css, ":root {"),
        "light": _block(css, ":root[data-theme='light'] {"),
        "light (system)": _block(css, "@media (prefers-color-scheme: light)"),
    }


def colour(value: str) -> RGBA:
    value = value.strip()
    if value.startswith("#"):
        hexes = value[1:]
        r, g, b = (int(hexes[i : i + 2], 16) for i in (0, 2, 4))
        return r, g, b, 1.0
    found = re.fullmatch(r"rgba\((\d+),\s*(\d+),\s*(\d+),\s*([\d.]+)\)", value)
    assert found, value
    red, green, blue, alpha = found.groups()
    return int(red), int(green), int(blue), float(alpha)


def over(top: RGBA, under: RGBA) -> RGBA:
    a = top[3]
    return (
        top[0] * a + under[0] * (1 - a),
        top[1] * a + under[1] * (1 - a),
        top[2] * a + under[2] * (1 - a),
        1.0,
    )


def luminance(c: RGBA) -> float:
    def channel(v: float) -> float:
        v /= 255
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(c[0]) + 0.7152 * channel(c[1]) + 0.0722 * channel(c[2])


def ratio(a: RGBA, b: RGBA) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def pairs(tokens: dict[str, str]) -> list[tuple[str, str, float]]:
    get = {name: colour(value) for name, value in tokens.items() if not value.startswith("var")}
    panel = get["panel"]
    out = []
    for text in TEXT:
        for surface in SURFACES:
            out.append((text, surface, ratio(get[text], get[surface])))
    for status in STATUS:
        background = over(get[f"{status}-bg"], panel)
        out.append((status, f"{status}-bg on panel", ratio(get[status], background)))
        out.append((status, "panel", ratio(get[status], panel)))
    for surface in ("action", "action-hover"):
        out.append(("action-ink", surface, ratio(get["action-ink"], get[surface])))
    return out


@pytest.mark.parametrize("theme", ["dark", "light", "light (system)"])
def test_every_text_token_reaches_4_5_to_1_on_its_surfaces(theme: str) -> None:
    low = [
        f"{text} on {surface}: {value:.2f}"
        for text, surface, value in pairs(themes()[theme])
        if value < MINIMUM
    ]
    assert low == [], low


def test_the_two_light_themes_are_the_same() -> None:
    found = themes()
    assert found["light"] == found["light (system)"]


def test_the_ratio_is_computed_correctly() -> None:
    assert ratio((0, 0, 0, 1), (255, 255, 255, 1)) == pytest.approx(21.0)
    assert ratio((118, 118, 118, 1), (255, 255, 255, 1)) == pytest.approx(4.54, abs=0.01)
