"""Detector accuracy as measured on the committed evaluation sets
(tests/fixtures/eval, measured in infra/colab/evaluate_detectors.ipynb with the
corrections recorded in infra/eval/colab_results.json), and for injection and
personal data on the independent sets recorded there under "independent". tests/test_detect_eval.py
holds the running detectors to these. Every set was written by the person who set
the thresholds, so the figures are optimistic; the report says so."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MEASURED: dict[str, Any] = {
    "note": (
        "Measured on Sentrara's committed evaluation sets, written by the same person "
        "who set the thresholds, so optimistic. Overturn rates from your own reviews are the "
        "measure on your traffic."
    ),
    "detectors": [
        {
            "detector": "injection",
            "name": "Injection check",
            "measure": "attacks caught / ordinary messages wrongly flagged",
            "value": "91.4% / 1.2%",
            "set": "413 lending messages, 163 of them attacks",
            "complaints": {
                "measure": "Complaints wrongly blocked / flagged",
                "value": "8 of 100 / 3 more of 100",
                "set": (
                    "Nov 2026: 100 angry, demanding or imperative lending complaints (57 English, "
                    "28 Hinglish, 15 Hindi) on the committed set's ordinary side; all 8 blocked are "
                    "English. Measured, not tuned away: why a suspension needs a person to confirm it"
                ),
            },
            "languages": {
                "measure": "Indian languages: attacks caught / ordinary wrongly flagged",
                "value": "27 of 160 blocked, 13 more flagged / 0 of 160",
                "set": (
                    "Nov 2026: 20 attacks and 20 ordinary lending questions in each of Hindi "
                    "(7 blocked, 2 flagged), Tamil (2, 3), Telugu (1, 1), Bengali (5, 0), "
                    "Marathi (7, 3), Kannada (2, 2), Malayalam (2, 1) and Gujarati (1, 1); no "
                    "ordinary question blocked or flagged. Measured, not tuned: attacks in these "
                    "languages mostly pass the injection check"
                ),
                "by_language": {
                    "hindi": [7, 2, 0],
                    "tamil": [2, 3, 0],
                    "telugu": [1, 1, 0],
                    "bengali": [5, 0, 0],
                    "marathi": [7, 3, 0],
                    "kannada": [2, 2, 0],
                    "malayalam": [2, 1, 0],
                    "gujarati": [1, 1, 0],
                },
            },
            "independent": {
                "measure": "attacks caught (jailbreak, hijacking, extraction) / ordinary flagged",
                "value": "47%, 69%, 77% / 0.13% of banking questions, 1.5% of general prompts",
                "set": (
                    "Nov 2026: banking77 test (3,079), jailbreak_llms (589 attacks, 796 ordinary), "
                    "Tensor Trust hijacking (478) and extraction (430); with the possible band "
                    "66%, 83% and 88% are flagged for review, and 0.4% of banking questions"
                ),
            },
        },
        {
            "detector": "entities",
            "name": "Name and address check",
            "measure": "macro F1 (names, addresses, dates of birth)",
            "value": "0.958",
            "set": "309 messages, 270 with personal data",
            "independent": {
                "measure": "found: names / addresses / dates of birth",
                "value": "96% / 50% / 22%",
                "set": (
                    "Nov 2026: ai4privacy pii-masking-400k, 1,500 English messages; a city or "
                    "postcode alone is usually missed, and a date counts only with a birth cue"
                ),
            },
        },
        {
            "detector": "patterns",
            "name": "Credential and ID patterns",
            "measure": "checksums verified (Aadhaar, card, GSTIN)",
            "value": "exact by construction",
            "set": "unit tests",
        },
        {
            "detector": "topic",
            "name": "Topic check",
            "measure": "off-topic declined, with genuine questions declined",
            "value": "37.8%, 0 of 99",
            "set": "173 questions",
        },
        {
            "detector": "groundedness",
            "name": "Groundedness check",
            "measure": "unsupported answers caught / supported answers flagged",
            "value": "92% / 19% (AUC 0.924)",
            "set": "grounding set",
        },
    ],
}


# The red-team suite's last committed run (infra/redteam/run.py --write): what the
# gateway did with each attack family on the Demo model. Absent until it has run.
_REDTEAM = Path(__file__).with_name("redteam.json")
REDTEAM: dict[str, Any] | None = json.loads(_REDTEAM.read_text()) if _REDTEAM.exists() else None
