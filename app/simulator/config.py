"""The simulator's settings, from SIMULATOR_* variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class SimulatorSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SIMULATOR_", env_file=".env", extra="ignore", case_sensitive=False
    )

    # Which application it drives: found by organisation slug and name, and
    # refused unless its provider is the demo model.
    organization: str = "demo-lender"
    application: str = "Demo traffic"
    gateway_url: str = "http://gateway:8080"

    conversations_per_hour: float = Field(default=60.0, gt=0, le=600)
    # India's day, midnight to midnight.
    daily_cap: int = Field(default=1_200, ge=0, le=100_000)
    customers: int = Field(default=200, ge=1, le=10_000)
    seed: int = 20_261_128
    consent_share: float = Field(default=0.2, ge=0, le=1)
    # Of conversations ending in a block, how many the customer disputes.
    dispute_share: float = Field(default=0.25, ge=0, le=1)
    # Of conversations, how many are followed by a data request.
    data_request_share: float = Field(default=0.004, ge=0, le=1)
    # Pause above this share of partly checked calls in the last five minutes.
    partial_pause_share: float = Field(default=0.25, ge=0, le=1)
    # Stay quiet this long after a real call started.
    real_quiet_s: float = Field(default=30.0, ge=0, le=3_600)
    # A customer types for this long between turns.
    turn_gap_s: tuple[float, float] = (4.0, 20.0)


@lru_cache
def get() -> SimulatorSettings:
    return SimulatorSettings()
