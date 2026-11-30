from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import Field

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import append_jsonl, replay_and_verify


class IdReuseError(ValueError):
    """Raised when an append-only identifier already exists."""


class NonMonotonicIdError(ValueError):
    """Raised when a packet identifier backfills an earlier ordinal."""


class TaxonomyDefinitionError(ValueError):
    """Raised when a taxonomy path or definition is incomplete."""


class IdReservation(FrozenRecord):
    reservation_id: str = Field(pattern=r"^idres-[0-9]{8}$")
    kind: Literal["packet", "taxonomy"]
    identifier: str
    version: str
    definition_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    sequence: int = Field(ge=1)
    reserved_at: datetime


PACKET_PATTERN = re.compile(r"^packet-([0-9]{8})$")
TAXONOMY_PATTERN = re.compile(r"^sb(?:\.[a-z][a-z0-9_]*)+$")


class IdRegistry:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._state = replay_and_verify(path)

    def _reload(self) -> None:
        self._state = replay_and_verify(self.path)

    @property
    def identifiers(self) -> tuple[str, ...]:
        self._reload()
        return tuple(str(payload["identifier"]) for payload in self._state.payloads)

    def reserve(
        self,
        kind: Literal["packet", "taxonomy"],
        identifier: str,
        version: str,
        *,
        definition_hash: str | None = None,
    ) -> IdReservation:
        self._reload()
        existing = {str(payload["identifier"]) for payload in self._state.payloads}
        if identifier in existing:
            raise IdReuseError(identifier)

        if kind == "packet":
            match = PACKET_PATTERN.fullmatch(identifier)
            if match is None or not version.startswith("sbpacket.v"):
                raise ValueError("packet identifiers require packet-NNNNNNNN and sbpacket.vN")
            ordinal = int(match.group(1))
            prior_ordinals = [
                int(prior.group(1))
                for payload in self._state.payloads
                if payload["kind"] == "packet"
                and (prior := PACKET_PATTERN.fullmatch(str(payload["identifier"]))) is not None
            ]
            if prior_ordinals and ordinal <= max(prior_ordinals):
                raise NonMonotonicIdError(identifier)
        else:
            if TAXONOMY_PATTERN.fullmatch(identifier) is None or not version.startswith("sbtax.v"):
                raise TaxonomyDefinitionError("taxonomy IDs require an sb.* path and sbtax.vN")
            if definition_hash is None:
                raise TaxonomyDefinitionError("taxonomy IDs require a definition hash")

        sequence = self._state.record_count + 1
        reservation = IdReservation(
            reservation_id=f"idres-{sequence:08d}",
            kind=kind,
            identifier=identifier,
            version=version,
            definition_hash=definition_hash,
            sequence=sequence,
            reserved_at=datetime.now(UTC),
        )
        append_jsonl(self.path, reservation)
        self._reload()
        return reservation
