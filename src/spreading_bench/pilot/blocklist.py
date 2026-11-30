from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import append_jsonl, replay_and_verify


class PilotDuplicateError(ValueError):
    """Raised when a pilot issuer or accession is already blocked."""


class PilotCollision(FrozenRecord):
    source_record_id: str
    reasons: tuple[str, ...]
    normalized_cik: str
    normalized_accession: str


class PilotLeakageError(ValueError):
    def __init__(self, collisions: tuple[PilotCollision, ...]) -> None:
        self.collisions = collisions
        reasons = sorted({reason for collision in collisions for reason in collision.reasons})
        super().__init__(f"pilot release collision: {', '.join(reasons)}")


class BlockedFiling(FrozenRecord):
    record_id: str = Field(pattern=r"^pilot-block-[0-9]{8}$")
    cik: str = Field(pattern=r"^[0-9]{10}$")
    accession: str = Field(pattern=r"^[0-9]{18}$")
    accession_display: str = Field(pattern=r"^[0-9]{10}-[0-9]{2}-[0-9]{6}$")
    packet_id: str = Field(pattern=r"^packet-[0-9]{8}$")
    blocked_at: datetime


def normalize_cik(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if not digits or len(digits) > 10:
        raise ValueError(f"invalid CIK: {value}")
    return digits.zfill(10)


def normalize_accession(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) != 18:
        raise ValueError(f"invalid accession: {value}")
    return digits


def display_accession(value: str) -> str:
    normalized = normalize_accession(value)
    return f"{normalized[:10]}-{normalized[10:12]}-{normalized[12:]}"


class PilotBlocklist:
    def __init__(self, path: Path) -> None:
        self.path = path

    def _payloads(self) -> tuple[dict[str, Any], ...]:
        return replay_and_verify(self.path).payloads

    def append(self, cik: str, accession: str, packet_id: str) -> BlockedFiling:
        normalized_cik = normalize_cik(cik)
        normalized_accession = normalize_accession(accession)
        payloads = self._payloads()
        if any(
            payload["cik"] == normalized_cik or payload["accession"] == normalized_accession
            for payload in payloads
        ):
            raise PilotDuplicateError(f"pilot identity already blocked: {cik} {accession}")
        sequence = len(payloads) + 1
        record = BlockedFiling(
            record_id=f"pilot-block-{sequence:08d}",
            cik=normalized_cik,
            accession=normalized_accession,
            accession_display=display_accession(normalized_accession),
            packet_id=packet_id,
            blocked_at=datetime.now(UTC),
        )
        append_jsonl(self.path, record)
        return record

    def assert_release_candidates(self, candidates: Iterable[Any]) -> None:
        payloads = self._payloads()
        blocked_ciks = {str(payload["cik"]) for payload in payloads}
        blocked_accessions = {str(payload["accession"]) for payload in payloads}
        collisions: list[PilotCollision] = []
        for candidate in candidates:
            cik = normalize_cik(str(candidate.cik))
            accession = normalize_accession(str(candidate.accession))
            reasons: list[str] = []
            if cik in blocked_ciks:
                reasons.append("CIK")
            if accession in blocked_accessions:
                reasons.append("accession")
            if reasons:
                collisions.append(
                    PilotCollision(
                        source_record_id=str(candidate.source_record_id),
                        reasons=tuple(reasons),
                        normalized_cik=cik,
                        normalized_accession=accession,
                    )
                )
        if collisions:
            raise PilotLeakageError(tuple(collisions))
