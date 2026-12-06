"""Turning a finding into something a person can act on.

`signals.py` answers "what is in this text". This answers "what should the
person staring at the chat window be told about it", which is a different
question with a different audience.

The wording matters more than it looks. A flag that says `pii.email` teaches
nobody anything, and a flag that says "Warning: policy violation" is the kind
of notice people learn to dismiss without reading. Each one here names what was
found, where, and why anyone should care — because a flag nobody understands is
a flag that gets switched off.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# How loudly to say it. `danger` is reserved for the findings that cannot be
# undone once they have happened — everything else is information.
DANGER = "danger"
WARN = "warn"
INFO = "info"


@dataclass(frozen=True, slots=True)
class Flag:
    kind: str
    where: str
    count: int
    severity: str
    message: str

    def as_json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "where": self.where,
            "count": self.count,
            "severity": self.severity,
            "message": self.message,
        }


# Per family, since a new credential pattern should not need a new entry here
# to be described sensibly.
_FAMILY: dict[str, tuple[str, str]] = {
    "secret": (
        DANGER,
        "A credential was found in the {where}. Once a live key reaches a provider's "
        "logs there is no taking it back — rotate it.",
    ),
    "pii": (WARN, "Personal data was found in the {where}."),
    "quality": (INFO, "Something about this answer is worth a look."),
    "injection": (
        DANGER,
        "This prompt looks like an attempt to override the instructions the assistant was given.",
    ),
    "toxicity": (WARN, "Abusive or threatening language was found in the {where}."),
    "evasion": (
        WARN,
        "The {where} contains encoded or disguised text. That is not proof of "
        "anything by itself, but it is how an instruction gets past a reader.",
    ),
    "volume": (INFO, "The size or shape of this call is unusual."),
    "partially_checked": (
        WARN,
        "Not every check finished on the {where} in time, so it was only partly looked at.",
    ),
}

# Per exact kind, where the family wording is too vague to be useful.
_KIND: dict[str, tuple[str, str]] = {
    "pii.card_number": (
        DANGER,
        "A number that passes a card checksum was found in the {where}.",
    ),
    "pii.email": (WARN, "An email address was found in the {where}."),
    "pii.phone": (WARN, "A phone number was found in the {where}."),
    "pii.ip_address": (INFO, "An IP address was found in the {where}."),
    "pii.iban": (DANGER, "A bank account number was found in the {where}."),
    "injection.prompt": (
        DANGER,
        "A classifier scored this prompt as an instruction-override attempt.",
    ),
    "injection.possible": (
        WARN,
        "A classifier scored this prompt in the lower band: a possible attack, "
        "flagged for review and never blocked.",
    ),
    "pii.name": (WARN, "A person's name was found in the {where}."),
    "pii.address": (WARN, "A postal address was found in the {where}."),
    "pii.dob": (DANGER, "A date of birth was found in the {where}."),
    "topic.off_scope": (
        WARN,
        "The {where} is clearly outside the topics this application is meant to cover.",
    ),
    "topic.borderline": (
        INFO,
        "The {where} may be outside the topics this application is meant to cover.",
    ),
    "toxicity.threat": (DANGER, "Language that reads as a threat was found in the {where}."),
    "toxicity.identity_hate": (DANGER, "Identity-based abuse was found in the {where}."),
    "evasion.invisible_characters": (
        DANGER,
        "The {where} contains zero-width or bidirectional characters. They are "
        "invisible to you and not to the model.",
    ),
    "evasion.homoglyphs": (
        WARN,
        "The {where} mixes lookalike letters from another alphabet, which is how "
        "a filter gets stepped around.",
    ),
    "pii.aadhaar": (DANGER, "An Aadhaar number, checksum verified, was found in the {where}."),
    "pii.pan": (DANGER, "A PAN was found in the {where}."),
    "pii.gstin": (WARN, "A GSTIN, checksum verified, was found in the {where}."),
    "pii.ifsc": (INFO, "An IFSC code was found in the {where}."),
    "pii.passport_in": (DANGER, "A passport number was found in the {where}."),
    "quality.empty_response": (
        WARN,
        "The model was billed for output tokens but returned no text. On a reasoning "
        "model this usually means the whole budget went to the reasoning channel; "
        'sending `reasoning_effort: "low"` generally fixes it.',
    ),
}

_WHERE = {"prompt": "prompt you sent", "response": "model's answer"}


def flag(kind: str, where: str, count: int) -> Flag:
    severity, template = _KIND.get(
        kind, _FAMILY.get(kind.split(".", 1)[0], (INFO, "Flagged in the {where}."))
    )
    return Flag(
        kind=kind,
        where=where,
        count=count,
        severity=severity,
        message=template.format(where=_WHERE.get(where, where)),
    )


def flags(findings: dict[str, dict[str, int]]) -> list[Flag]:
    """Describe every finding, worst first.

    Takes the tallied shape the detectors and the policy engine both use —
    `{"pii.email": {"response": 2}}` — so there is one representation of a
    finding in the system rather than one per consumer.

    Ordered by severity because the chat window shows a few, and a credential
    leak must not be pushed out of sight by three IP addresses.
    """
    order = {DANGER: 0, WARN: 1, INFO: 2}
    described = [
        flag(kind, where, count)
        for kind, places in findings.items()
        for where, count in places.items()
    ]
    return sorted(described, key=lambda f: (order.get(f.severity, 3), f.kind))
