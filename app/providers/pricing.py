"""Token prices, and an honest gap where we do not know one.

Prices are per 1,000 tokens in USD, taken from each provider's public page. They
move, and this table will drift, which is why an unknown model returns ``None``
rather than a plausible default. A cost figure a customer reconciles against
their provider invoice and finds silently wrong is worse than a blank, because
the blank prompts a question and the wrong number does not.
"""

from __future__ import annotations

from decimal import Decimal

# provider -> upstream model id -> (input, output) per 1K tokens
_PRICES: dict[str, dict[str, tuple[str, str]]] = {
    "groq": {
        "openai/gpt-oss-20b": ("0.00010", "0.00050"),
        "openai/gpt-oss-120b": ("0.00015", "0.00075"),
        "llama-3.3-70b-versatile": ("0.00059", "0.00079"),
        "llama-3.1-8b-instant": ("0.00005", "0.00008"),
    },
    "openai": {
        "gpt-4o-mini": ("0.00015", "0.00060"),
        "gpt-4o": ("0.00250", "0.01000"),
        "gpt-4.1-mini": ("0.00040", "0.00160"),
    },
    "anthropic": {
        "claude-sonnet-4-5": ("0.00300", "0.01500"),
        "claude-haiku-4-5": ("0.00080", "0.00400"),
    },
}


# One price for every model a provider serves. Only the demo model: its cost is
# made up, so it is shown as demo pricing, but it is a plausible small-model
# rate so cost charts driven by demo traffic look like real ones.
_FLAT: dict[str, tuple[str, str]] = {
    "demo": ("0.00015", "0.00060"),
}


def _price(provider: str, model: str) -> tuple[str, str] | None:
    return _PRICES.get(provider, {}).get(model) or _FLAT.get(provider)


def cost_usd(provider: str, model: str, tokens_in: int, tokens_out: int) -> Decimal | None:
    """Cost for one call, or None when the model is not in the table."""
    price = _price(provider, model)
    if price is None:
        return None
    price_in, price_out = Decimal(price[0]), Decimal(price[1])
    return (Decimal(tokens_in) / 1000 * price_in) + (Decimal(tokens_out) / 1000 * price_out)
