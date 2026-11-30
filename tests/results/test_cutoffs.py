from datetime import date

import pytest
from pydantic import ValidationError

from spreading_bench.results.cutoffs import CutoffInterval, classify_filing_date


def interval() -> CutoffInterval:
    return CutoffInterval(
        earliest_possible=date(2025, 6, 1),
        latest_possible=date(2025, 12, 31),
        source_citation="model card revision fixture",
        source_hash="a" * 64,
        stated_precision="interval",
        evidence_status="documented",
        rationale="The publisher disclosed an interval rather than an exact training stop.",
    )


@pytest.mark.parametrize(
    ("filing_date", "cutoff_interval", "expected"),
    [
        (date(2026, 1, 1), interval(), "post-cutoff"),
        (date(2025, 12, 31), interval(), "overlap"),
        (date(2025, 6, 1), interval(), "overlap"),
        (date(2025, 5, 31), interval(), "pre-cutoff"),
        (date(2025, 1, 1), None, "unknown"),
    ],
)
def test_cutoff_strata(
    filing_date: date,
    cutoff_interval: CutoffInterval | None,
    expected: str,
) -> None:
    assert classify_filing_date(filing_date, cutoff_interval) == expected


def test_cutoff_interval_cannot_run_backwards() -> None:
    with pytest.raises(ValidationError, match="earliest"):
        CutoffInterval(
            earliest_possible=date(2026, 1, 1),
            latest_possible=date(2025, 1, 1),
            source_citation="fixture",
            source_hash="a" * 64,
            stated_precision="day",
            evidence_status="documented",
            rationale="fixture",
        )
