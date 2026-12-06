"""What ships beside the code: the model licences and the model lock."""

from __future__ import annotations

import json
from pathlib import Path

from app.ml.registry import HHEM_FOUNDATION, MODELS, Recipe

ROOT = Path(__file__).resolve().parent.parent


def test_the_image_carries_the_notice() -> None:
    dockerfile = (ROOT / "infra" / "Dockerfile").read_text()
    assert "COPY --chown=sentrara:sentrara NOTICE ./NOTICE" in dockerfile
    assert "NOTICE" not in (ROOT / ".dockerignore").read_text()


def test_the_notice_names_every_shipped_model_at_its_revision() -> None:
    notice = (ROOT / "NOTICE").read_text()
    for spec in MODELS.values():
        assert spec.repo in notice, spec.repo
        assert spec.revision in notice, spec.repo
        assert spec.licence in notice
    assert HHEM_FOUNDATION[1] in notice


def test_the_lock_covers_every_model_and_exports_per_platform() -> None:
    lock = json.loads((ROOT / "infra" / "models.lock.json").read_text())
    assert set(lock) == set(MODELS)
    for key, spec in MODELS.items():
        if spec.recipe is Recipe.DOWNLOAD:
            assert "model.onnx" in lock[key]
        else:
            assert "linux/arm64" in lock[key]["by_platform"]


def test_the_simulator_carries_no_key_and_production_does_not_ask_it_for_one() -> None:
    """It decrypts nothing and signs nothing: compose gives it none of the three
    keys, and its settings start in production without them."""
    import re

    import pytest
    from pydantic import ValidationError

    from app.core.config import Settings

    compose = (ROOT / "docker-compose.yml").read_text()
    service = compose.split("\n  simulator:\n", 1)[1].split("\n  backup:\n", 1)[0]
    variables = set(re.findall(r"^\s{6}([A-Z_]+):", service, flags=re.MULTILINE))
    assert not {"CREDENTIAL_KEY", "CHECKPOINT_KEY", "TRAINING_KEY"} & variables
    assert "PROCESS" in variables
    assert "PROCESS: simulator" in service
    from tests.production import ready

    keyless = {"credential_key": None, "checkpoint_key": None, "training_key": None}
    Settings(**ready(process="simulator", signup_secret="", **keyless))
    with pytest.raises(ValidationError, match="credential_key"):
        Settings(**ready(**keyless))
