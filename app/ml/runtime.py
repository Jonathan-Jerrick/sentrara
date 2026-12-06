"""Loading and running the ONNX models.

Weights are baked into the image and read from disk. Nothing downloads at boot:
a service that fetches its weights from a third party on startup is one that
fails to start when that third party is having a bad day, which is exactly when
you least want a restart to turn into an outage.

Sessions are cached for the life of the process and built once, at startup,
rather than lazily. Lazy loading means the first user request of every deploy
pays two seconds of graph construction, and that request is usually the one
somebody is watching.

Inference is CPU and synchronous. ONNX Runtime releases the GIL inside `run`,
but the Python around it does not, so callers push these onto a thread rather
than awaiting them on the event loop — see `modules.detect.pipeline`.
"""

from __future__ import annotations

import contextlib
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import numpy as np

from app.core.logging import get_logger
from app.ml.registry import MODELS, Head, Model

logger = get_logger(__name__)

# Where the build puts the weights. Overridable so a developer can point at a
# local cache without rebuilding an image.
MODEL_ROOT = Path(os.environ.get("MODEL_ROOT", "/models"))

# A tokenizer is never handed more text than its model reads: a 1.2 MB message
# once went through every tokenizer whole and took the gateway from 1 GB to 2 GB.
# Measured on the evaluation sets, the models' tokenizers average 4.1-4.3
# characters a token, so a budget of N tokens is N * 4 characters.
CHARS_PER_TOKEN = 4


def clip(text: str, tokens: int) -> tuple[str, bool]:
    """The part of `text` a model reading `tokens` tokens can read, and whether
    anything was left out. What is left out is never tokenized."""
    limit = tokens * CHARS_PER_TOKEN
    return (text, False) if len(text) <= limit else (text[:limit], True)


# One thread per session. These run inside a thread pool already, and letting
# ONNX spawn its own pool underneath multiplies threads by request concurrency
# until the box spends its time context-switching.
_THREADS = 1


class Loaded:
    """One model, ready to run."""

    def __init__(self, spec: Model, session: Any, tokenizer: Any) -> None:
        self.spec = spec
        self.session = session
        self.tokenizer = tokenizer
        self.inputs = {i.name for i in session.get_inputs()}

    def ids(self, text: str) -> list[int]:
        """Every token, special ones included, with no length limit."""
        return list(self.tokenizer.encode(text).ids)

    def run(self, ids: list[int]) -> Any:
        """The graph's first output for one sequence of ids."""
        feed: dict[str, Any] = {
            "input_ids": np.array([ids], dtype=np.int64),
            "attention_mask": np.ones((1, len(ids)), dtype=np.int64),
            "token_type_ids": np.zeros((1, len(ids)), dtype=np.int64),
        }
        # Exports disagree about whether they want token_type_ids. Sending one
        # the graph does not declare is a hard failure, so the session is asked.
        return self.session.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0]

    def _limited(self, text: str) -> list[int]:
        ids = self.ids(clip(text, self.spec.max_tokens)[0])
        limit = self.spec.max_tokens
        # Cut inside the text, keeping the closing special token the model
        # was trained to see last.
        return ids if len(ids) <= limit else [*ids[: limit - 1], ids[-1]]

    def scores(self, ids: list[int]) -> dict[str, float]:
        """Label -> probability for one sequence of ids."""
        logits = np.asarray(self.run(ids)[0], dtype=np.float64)
        if self.spec.head is Head.SIGMOID:
            # Independent labels. Each gets its own probability; they do not
            # sum to one and must not be made to.
            values = 1.0 / (1.0 + np.exp(-logits))
        elif self.spec.head is Head.SOFTMAX:
            shifted = np.exp(logits - logits.max())
            values = shifted / shifted.sum()
        else:
            return {}
        return {
            label: float(values[index])
            for index, label in enumerate(self.spec.labels)
            if index < len(values)
        }

    def classify(self, text: str) -> dict[str, float]:
        """Label -> probability. Empty when the model has no classifier head."""
        return self.scores(self._limited(text))

    def embed(self, text: str) -> np.ndarray:
        """One L2-normalised vector, mean-pooled over the tokens.

        One input at a time and unpadded, so every position is a real token.
        """
        states = np.asarray(self.run(self._limited(text))[0], dtype=np.float32)
        pooled = states.mean(axis=0)
        norm = float(np.linalg.norm(pooled))
        vector: np.ndarray[Any, Any] = pooled / norm if norm > 0 else pooled
        return vector

    def probability(self, ids: list[int]) -> float:
        """For a graph that returns the probability itself."""
        return float(np.asarray(self.run(ids)).reshape(-1)[0])


def lower_priority(niceness: int) -> Callable[[], None]:
    """A thread initializer that gives up CPU to the rest of the process.

    Model work is the part of a call that can wait. At equal priority on two
    busy CPUs a local Redis PING missed its 100 ms and opened the recording
    breaker; the event loop, Redis and Postgres must be scheduled first.
    """

    def lower() -> None:
        # Not Linux, or not allowed: equal priority, as before.
        with contextlib.suppress(AttributeError, OSError):
            os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), niceness)

    return lower


_loaded: dict[str, Loaded] = {}
_lock = threading.Lock()
_unavailable: dict[str, str] = {}


def directory(spec: Model) -> Path:
    return MODEL_ROOT / spec.key


def paths(spec: Model) -> tuple[Path, Path]:
    return directory(spec) / "model.onnx", directory(spec) / "tokenizer.json"


def load(key: str) -> Loaded | None:
    """The model, or None when it is not on disk or will not load.

    None rather than an exception: a missing model is a degraded detector, and
    a degraded detector must not be able to fail a customer's call. The reason
    is recorded once so an operator can see which one is missing without it
    filling the log on every request.
    """
    if key in _loaded:
        return _loaded[key]
    if key in _unavailable:
        return None

    with _lock:
        if key in _loaded:
            return _loaded[key]
        if key in _unavailable:
            return None

        spec = MODELS.get(key)
        if spec is None:
            _unavailable[key] = "no such model"
            return None

        model_path, tokenizer_path = paths(spec)
        if not model_path.exists() or not tokenizer_path.exists():
            _unavailable[key] = f"weights not found at {model_path}"
            logger.warning(
                "model unavailable, its detector will report degraded",
                extra={"model": key, "path": str(model_path)},
            )
            return None

        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer

            options = ort.SessionOptions()
            options.intra_op_num_threads = _THREADS
            options.inter_op_num_threads = _THREADS
            options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            # No arena: ONNX Runtime's keeps every model's largest activations for
            # good, and worst-case inputs (long turns, fifty documents) held by all
            # models at once take the gateway past its 2 GB limit.
            # Freed after each run, the peak is one run's, not every model's.
            options.enable_cpu_mem_arena = False
            options.enable_mem_pattern = False

            session = ort.InferenceSession(
                str(model_path), sess_options=options, providers=["CPUExecutionProvider"]
            )
            tokenizer = Tokenizer.from_file(str(tokenizer_path))
            # Published tokenizer.json files carry their own padding and
            # truncation: one padded every input to 128 tokens, which made a
            # five-word message cost as much as a paragraph. One input at a
            # time needs no padding, and every length limit is applied here,
            # by the caller that knows what it is cutting.
            tokenizer.no_padding()
            tokenizer.no_truncation()

            _loaded[key] = Loaded(spec, session, tokenizer)
            logger.info("model loaded", extra={"model": key, "mb": spec.megabytes})
            return _loaded[key]
        except Exception as exc:
            _unavailable[key] = f"{type(exc).__name__}: {exc}"
            logger.exception("model failed to load", extra={"model": key})
            return None


def warm() -> dict[str, bool]:
    """Load everything and run one inference through each.

    The first `run` on a session builds kernels, so a model that is merely
    loaded still costs a second on its first real use. Doing it here moves that
    cost off the first user request.
    """
    return {key: run_once(key) for key in MODELS}


def run_once(key: str, text: str = "warm") -> bool:
    """One inference through a model; False, and the model marked unavailable,
    if it fails. Also the gateway's keep-warm tick, with a short real sentence."""
    from app.ml import gliner

    spec = MODELS[key]
    model = load(key)
    if model is None:
        return False
    try:
        if spec.head is Head.EMBEDDING:
            model.embed(text)
        elif spec.head is Head.SPANS:
            gliner.predict(model, text, ("person",), threshold=0.5)
        elif spec.head is Head.PROBABILITY:
            model.probability(model.ids(text))
        else:
            model.classify(text)
    except Exception:
        logger.exception("model failed its warm-up", extra={"model": key})
        _unavailable[key] = "failed warm-up"
        _loaded.pop(key, None)
        return False
    return True


def status() -> dict[str, Any]:
    """What loaded and what did not, for `/ready` and the dashboard."""
    return {
        "root": str(MODEL_ROOT),
        "loaded": sorted(_loaded),
        "unavailable": dict(_unavailable),
    }


def reset() -> None:
    """Drop every cached session. Tests use this; nothing else should."""
    with _lock:
        _loaded.clear()
        _unavailable.clear()
