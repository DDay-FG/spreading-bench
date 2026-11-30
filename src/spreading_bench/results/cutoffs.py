from __future__ import annotations

from datetime import date
from typing import Literal

from pydantic import Field, model_validator

from spreading_bench.contracts import FrozenRecord

CutoffStratum = Literal["pre-cutoff", "overlap", "post-cutoff", "unknown"]


class CutoffInterval(FrozenRecord):
    earliest_possible: date
    latest_possible: date
    source_citation: str = Field(min_length=1)
    source_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    stated_precision: str = Field(min_length=1)
    evidence_status: Literal["documented", "inferred", "unknown"]
    rationale: str = Field(min_length=1)

    @model_validator(mode="after")
    def interval_runs_forward(self) -> CutoffInterval:
        if self.earliest_possible > self.latest_possible:
            raise ValueError("earliest cutoff date cannot follow latest cutoff date")
        return self


def classify_filing_date(
    filing_date: date,
    cutoff_interval: CutoffInterval | None,
) -> CutoffStratum:
    if cutoff_interval is None:
        return "unknown"
    if filing_date < cutoff_interval.earliest_possible:
        return "pre-cutoff"
    if filing_date > cutoff_interval.latest_possible:
        return "post-cutoff"
    return "overlap"
