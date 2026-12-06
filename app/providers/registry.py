"""Which upstreams the gateway can forward to, and what each one can do.

The gateway is a pass-through, not a reseller: the customer connects their own
Groq key, and their calls hit their own quota and their own bill. That is what
makes adoption a one-line change instead of a procurement conversation.

Capabilities are declared rather than discovered. Asking optimistically and
handling the failure is worse than not asking: Groq documents a `logprobs`
parameter and rejects the whole request on every model that receives one, so a
hopeful request fails instead of degrading.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.core.errors import BadRequest


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    base_url: str
    # Where a platform-level key is read from, for local development. A real
    # account connects its own key; this is a convenience, not the path.
    env_var: str
    supports_logprobs: bool
    supports_tools: bool = True
    # Parameters this provider rejects outright rather than ignoring. Stripped
    # before forwarding, and the caller is told in the response metadata.
    unsupported_params: frozenset[str] = field(default_factory=frozenset)
    notes: str = ""
    # Answered in-process by the mock engine: no key, no network.
    simulated: bool = False


# The demo model. Live keys may use it, and its calls count everywhere real
# ones do, so a company can try the product, and the traffic simulator can fill
# its dashboards, without a provider account. `provider = "demo"` on the record
# is the marker, and it sits inside the row hash.
DEMO = Provider(
    id="demo",
    label="Demo model (no network)",
    base_url="https://demo.sentrara.invalid/v1",
    env_var="",
    supports_logprobs=False,
    simulated=True,
    notes=(
        "Answers from Sentrara's built-in simulated model. Nothing leaves Sentrara "
        "and no key is needed. Calls count like real ones, at demo pricing."
    ),
)

PROVIDERS: dict[str, Provider] = {
    "groq": Provider(
        id="groq",
        label="Groq",
        base_url="https://api.groq.com/openai/v1",
        env_var="GROQ_API_KEY",
        supports_logprobs=False,
        unsupported_params=frozenset({"logprobs", "top_logprobs"}),
        notes=(
            "Returns no token probabilities on any model. Uncertainty-based signals are "
            "unavailable here and their weight is redistributed rather than counted as zero."
        ),
    ),
    "openai": Provider(
        id="openai",
        label="OpenAI",
        base_url="https://api.openai.com/v1",
        env_var="OPENAI_API_KEY",
        supports_logprobs=True,
        notes="Returns top-k logprobs, so every signal is available.",
    ),
    "anthropic": Provider(
        id="anthropic",
        label="Anthropic",
        base_url="https://api.anthropic.com/v1",
        env_var="ANTHROPIC_API_KEY",
        supports_logprobs=False,
        unsupported_params=frozenset({"logprobs", "top_logprobs"}),
        notes="Exposes no token probabilities.",
    ),
    "together": Provider(
        id="together",
        label="Together AI",
        base_url="https://api.together.xyz/v1",
        env_var="TOGETHER_API_KEY",
        supports_logprobs=True,
    ),
    DEMO.id: DEMO,
}

DEFAULT_PROVIDER = "groq"


def parse_model(model: str, default: str | None = None) -> tuple[Provider, str]:
    """Split ``provider/model`` into a provider and the upstream model id.

    Split on the *first* slash only: Groq's own model identifiers contain
    slashes (``openai/gpt-oss-20b``), so splitting on all of them would route
    ``groq/openai/gpt-oss-20b`` to a provider called "openai" with a model
    called "gpt-oss-20b". That request fails for a reason nobody could work out
    from the error.
    """
    raw = (model or "").strip()
    if not raw:
        raise BadRequest("`model` is required.", param="model")

    head, _, tail = raw.partition("/")
    if head in PROVIDERS and tail:
        return PROVIDERS[head], tail

    # Unprefixed: the provider the application connected, else the default,
    # with the id passed through untouched, so `gpt-oss-20b` works for an
    # application that has only one upstream — which is every application.
    return PROVIDERS.get(default or "", PROVIDERS[DEFAULT_PROVIDER]), raw


def strip_unsupported(payload: dict[str, object], provider: Provider) -> list[str]:
    """Remove parameters this provider rejects. Returns what was removed."""
    removed = [p for p in provider.unsupported_params if p in payload]
    for param in removed:
        payload.pop(param, None)
    return removed
