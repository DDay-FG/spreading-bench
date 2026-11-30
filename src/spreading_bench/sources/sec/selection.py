from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from datetime import date
from typing import Any, Final, Literal

from pydantic import Field, ValidationError, model_validator

from spreading_bench.contracts import FrozenRecord

SELECTION_RULE_ID: Final[Literal["sec-pilot-2017-deterministic-v0"]] = (
    "sec-pilot-2017-deterministic-v0"
)
SELECTION_SEED = "spreading-bench-v2-sacrificial-pilot-2017-v0"
SMOKE_CANDIDATE_POOL: tuple[Mapping[str, Any], ...] = (
    {
        "cik": "0000320193",
        "accession": "0000320193-17-000070",
        "form": "10-K",
        "filing_date": date(2017, 11, 3),
        "fiscal_year": 2017,
        "sic": 3571,
    },
)


class PilotCandidate(FrozenRecord):
    cik: str = Field(pattern=r"^[0-9]{10}$")
    accession: str = Field(pattern=r"^[0-9]{10}-[0-9]{2}-[0-9]{6}$")
    form: Literal["10-K", "10-K/A"]
    filing_date: date
    fiscal_year: int = Field(ge=1900, le=2200)
    sic: int = Field(ge=100, le=9999)
    amendment_parent_accession: str | None = Field(
        default=None,
        pattern=r"^[0-9]{10}-[0-9]{2}-[0-9]{6}$",
    )
    amendment_lineage: tuple[str, ...] = ()
    selection_rule_id: Literal["sec-pilot-2017-deterministic-v0"] = SELECTION_RULE_ID
    release_split: None = None

    @model_validator(mode="after")
    def amendment_contract_verifies(self) -> PilotCandidate:
        if self.form == "10-K/A" and self.amendment_parent_accession is None:
            raise ValueError("amendment candidates require a parent accession")
        if self.form == "10-K" and self.amendment_parent_accession is not None:
            raise ValueError("original candidates cannot name an amendment parent")
        return self


def _eligible(candidate: PilotCandidate) -> bool:
    return (
        candidate.fiscal_year == 2017
        and not 4900 <= candidate.sic <= 4999
        and not 6000 <= candidate.sic <= 6999
    )


def _rank(candidate: PilotCandidate) -> tuple[str, str, str]:
    digest = hashlib.sha256(
        f"{SELECTION_SEED}:{candidate.cik}:{candidate.accession}".encode()
    ).hexdigest()
    return digest, candidate.cik, candidate.accession


def select_2017_pilot_candidates(
    candidates: Iterable[Mapping[str, Any]],
    *,
    limit: int,
) -> tuple[PilotCandidate, ...]:
    if limit < 1:
        raise ValueError("pilot selection limit must be positive")
    valid: list[PilotCandidate] = []
    for payload in candidates:
        try:
            candidate = PilotCandidate.model_validate(payload)
        except ValidationError:
            continue
        if _eligible(candidate):
            valid.append(candidate)

    selected_by_issuer: list[PilotCandidate] = []
    for key in sorted({(candidate.cik, candidate.fiscal_year) for candidate in valid}):
        group = [
            candidate
            for candidate in valid
            if (candidate.cik, candidate.fiscal_year) == key
        ]
        originals = sorted(
            (candidate for candidate in group if candidate.form == "10-K"),
            key=lambda candidate: (candidate.filing_date, candidate.accession),
        )
        if not originals:
            continue
        original = originals[-1]
        amendments = sorted(
            (
                candidate
                for candidate in group
                if candidate.form == "10-K/A"
                and candidate.amendment_parent_accession == original.accession
                and 0 <= (candidate.filing_date - original.filing_date).days <= 90
            ),
            key=lambda candidate: (candidate.filing_date, candidate.accession),
        )
        chosen = amendments[-1] if amendments else original
        lineage = (
            (original.accession, chosen.accession)
            if chosen.form == "10-K/A"
            else (original.accession,)
        )
        selected_by_issuer.append(chosen.model_copy(update={"amendment_lineage": lineage}))

    return tuple(sorted(selected_by_issuer, key=_rank)[:limit])


def sacrificial_smoke_candidate() -> PilotCandidate:
    selected = select_2017_pilot_candidates(SMOKE_CANDIDATE_POOL, limit=1)
    if len(selected) != 1:
        raise ValueError("registered SEC sacrificial smoke candidate does not verify")
    return selected[0]
