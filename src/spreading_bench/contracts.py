from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SHA256_PATTERN = r"^[0-9a-f]{64}$"


class FrozenRecord(BaseModel):
    """Base contract for immutable, fail-closed records."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class ArtifactIdentity(FrozenRecord):
    artifact_id: str = Field(pattern=r"^[a-z][a-z0-9-]+-[0-9]{8}$")
    schema_version: str = Field(min_length=3)
    packet_version: str = Field(min_length=3)
    taxonomy_version: str = Field(pattern=r"^sbtax\.v[0-9]+$")
    benchmark_version: str = Field(pattern=r"^spreading-bench\.v[0-9]+$")


class GateRecord(FrozenRecord):
    gate_id: str = Field(pattern=r"^gate-[a-z0-9-]*[0-9]{8}$")
    phase: str = Field(min_length=1)
    status: Literal["passed", "failed", "blocked"]
    evidence_hashes: tuple[str, ...]
    recorded_at: str

    @field_validator("evidence_hashes")
    @classmethod
    def validate_hashes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(len(value) != 64 or set(value) - set("0123456789abcdef") for value in values):
            raise ValueError("evidence hashes must be lowercase SHA-256 values")
        return values


class VoidRecord(FrozenRecord):
    status_id: str = Field(pattern=r"^void-[a-z0-9-]+$")
    incident_id: str = Field(pattern=r"^CR-[0-9]{4}$")
    independent_reproduction_status: Literal["void"] = "void"
    recorded_at: datetime
