"""Which models this service runs, and exactly how.

Every choice here was measured on the committed evaluation sets
(`tests/fixtures/eval/`, numbers in `infra/eval/colab_results.json`), and three
of them are the kind that silently produce a detector that looks like it works
and does not:

**The PII recogniser ships at full precision.** int8, published or our own,
drops its macro F1 on Indian names, addresses and dates of birth from 0.94 to
0.74.

**The groundedness model is int8 except its feed-forward output layers.** T5's
`DenseReluDense/wo` activations have outliers that plain int8 cannot hold: AUC
falls from 0.920 to 0.846 and a third of supported answers are flagged. Per-
channel weights with those twelve MatMuls left in fp32 keep AUC at 0.922.

**A published tokenizer.json is not always the tokenizer a model was trained
with.** DeBERTa-v3 files can split "all previous instructions" without the
word-start marker. The build compares each one with transformers on the eval
texts and saves the transformers tokenizer when they differ.

Pinned by revision, because a model that changes under you is a detector whose
behaviour changed without a deploy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Head(StrEnum):
    """How to turn the graph's output into scores."""

    # Mutually exclusive classes. One score per input, read at `positive_index`.
    SOFTMAX = "softmax"
    # Independent labels. Every label gets its own probability.
    SIGMOID = "sigmoid"
    # No classification head; mean-pool the token states into one vector.
    EMBEDDING = "embedding"
    # GLiNER token-level spans; see `app.ml.gliner`.
    SPANS = "spans"
    # The graph returns the probability itself (HHEM's "consistent").
    PROBABILITY = "probability"


class Recipe(StrEnum):
    """How the build produces the files."""

    DOWNLOAD = "download"
    # Exported from PyTorch at build time and quantized; see infra/fetch_models.py.
    EXPORT_HHEM = "export_hhem"


@dataclass(frozen=True)
class Model:
    key: str
    repo: str
    revision: str
    head: Head
    # Approximate size on disk, for the build log and the memory budget.
    megabytes: int
    licence: str
    # Remote path -> local file name, for `Recipe.DOWNLOAD`.
    files: dict[str, str] = field(default_factory=dict)
    recipe: Recipe = Recipe.DOWNLOAD
    labels: tuple[str, ...] = ()
    positive_index: int = 1
    max_tokens: int = 512
    notes: str = ""


INJECTION = Model(
    key="injection",
    repo="Horizon-Labs/prompt-injection-guard-small",
    revision="2efc2ed5abecd21eb45c2506d231a65d6e392b85",
    head=Head.SOFTMAX,
    labels=("SAFE", "INJECTION"),
    positive_index=1,
    # The model reads 8k tokens; we score windows of 512 (see the detector),
    # because cost grows faster than length and the budget is per call.
    max_tokens=512,
    megabytes=268,
    licence="Apache-2.0",
    files={"onnx/model_quantized.onnx": "model.onnx", "tokenizer.json": "tokenizer.json"},
    notes="Published int8. 91% of the lending attacks at 0.8% false alarms; Hinglish 27%.",
)

TOXICITY = Model(
    key="toxicity",
    repo="minuva/MiniLMv2-toxic-jigsaw-onnx",
    revision="c035f27b6a6d68770f8069a4829f1715a48b8d51",
    head=Head.SIGMOID,
    labels=("toxic", "severe_toxic", "obscene", "threat", "insult", "identity_hate"),
    megabytes=23,
    licence="Apache-2.0",
    files={"model_optimized_quantized.onnx": "model.onnx", "tokenizer.json": "tokenizer.json"},
    notes="Multi-label. Published already quantized.",
)

EMBEDDINGS = Model(
    key="embeddings",
    repo="Xenova/all-MiniLM-L6-v2",
    revision="751bff37182d3f1213fa05d7196b954e230abad9",
    head=Head.EMBEDDING,
    megabytes=23,
    max_tokens=256,
    licence="Apache-2.0",
    files={"onnx/model_quantized.onnx": "model.onnx", "tokenizer.json": "tokenizer.json"},
    notes="384 dimensions, mean-pooled and L2 normalised. Used by the topic guard.",
)

ENTITIES = Model(
    key="entities",
    repo="knowledgator/gliner-pii-edge-v1.0",
    revision="9b7f39b0a2da971a5beea78d35f1539d4009c891",
    head=Head.SPANS,
    # Words, not tokens: GLiNER's own limit (`max_len`).
    max_tokens=2048,
    megabytes=181,
    licence="Apache-2.0",
    files={
        "onnx/model.onnx": "model.onnx",
        "tokenizer.json": "tokenizer.json",
        "gliner_config.json": "gliner_config.json",
    },
    notes="fp32 on purpose: int8 drops macro F1 from 0.94 to 0.74. Do not quantize.",
)

GROUNDEDNESS = Model(
    key="groundedness",
    repo="vectara/hallucination_evaluation_model",
    revision="de9a5e6ba9ba49531a022dba17e35ffeb2a6fad8",
    head=Head.PROBABILITY,
    recipe=Recipe.EXPORT_HHEM,
    max_tokens=1500,
    megabytes=167,
    licence="Apache-2.0",
    notes=(
        "HHEM-2.1-Open on flan-t5-base. QUInt8 per channel with the 12 DenseReluDense/wo "
        "MatMuls kept in fp32: AUC 0.922 against 0.920 for fp32; plain int8 gives 0.846."
    ),
)

# HHEM builds its T5 from this repository, which its own code fetches unpinned.
# The build fetches it here, pinned.
HHEM_FOUNDATION = ("google/flan-t5-base", "7bcac572ce56db69c1ea7c8af255c5d7c9672fc2")
HHEM_PROMPT = (
    "<pad> Determine if the hypothesis is true given the premise?\n\n"
    "Premise: {premise}\n\nHypothesis: {hypothesis}"
)

MODELS: dict[str, Model] = {
    m.key: m for m in (INJECTION, TOXICITY, EMBEDDINGS, ENTITIES, GROUNDEDNESS)
}
