"""Tests that need detector weights."""

from __future__ import annotations

import os
from typing import Any

import pytest

from app.ml import runtime


def need_model(key: str) -> Any:
    """The loaded model. Without MODEL_ROOT the test is skipped; with it, missing
    weights fail the test, so a run that was meant to check the models cannot
    pass by skipping them."""
    model = runtime.load(key)
    if model is not None:
        return model
    if os.environ.get("MODEL_ROOT"):
        pytest.fail(f"{key} weights are missing under MODEL_ROOT={os.environ['MODEL_ROOT']}")
    pytest.skip(f"needs the {key} weights; set MODEL_ROOT=infra/models")
