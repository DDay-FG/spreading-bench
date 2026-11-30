from __future__ import annotations

from typing import Literal

from pydantic import field_validator

from spreading_bench.contracts import FrozenRecord


class HoldbackOwnerError(PermissionError):
    """Raised when another actor attempts the irreversible holdback decision."""


class HoldbackDecision(FrozenRecord):
    owner: Literal["Darrell"] = "Darrell"
    state: Literal["private", "released"] = "private"
    partition_hashes: tuple[str, ...]

    @field_validator("partition_hashes")
    @classmethod
    def validate_hashes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if not values:
            raise ValueError("holdback requires at least one partition hash")
        if any(len(value) != 64 or set(value) - set("0123456789abcdef") for value in values):
            raise ValueError("partition hashes must be lowercase SHA-256 values")
        return values

    def release(self, actor: str) -> HoldbackDecision:
        if actor != self.owner:
            raise HoldbackOwnerError("only Darrell can release the private test partition")
        return self.model_copy(update={"state": "released"})

    def public_view(self) -> dict[str, object]:
        return {
            "owner": self.owner,
            "state": self.state,
            "partition_hashes": list(self.partition_hashes),
        }
