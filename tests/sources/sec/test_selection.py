from __future__ import annotations

from datetime import date

from spreading_bench.sources.sec.selection import (
    SELECTION_RULE_ID,
    sacrificial_smoke_candidate,
    select_2017_pilot_candidates,
)


def candidate(
    cik: str,
    accession: str,
    *,
    form: str = "10-K",
    filing_date: date = date(2017, 3, 1),
    fiscal_year: int = 2017,
    sic: int = 3571,
    amendment_parent_accession: str | None = None,
) -> dict[str, object]:
    return {
        "cik": cik,
        "accession": accession,
        "form": form,
        "filing_date": filing_date,
        "fiscal_year": fiscal_year,
        "sic": sic,
        "amendment_parent_accession": amendment_parent_accession,
    }


def test_selection_is_stable_under_input_order_and_has_no_release_split() -> None:
    candidates = [
        candidate("0000320193", "0000320193-17-000070"),
        candidate("0000789019", "0000789019-17-000010"),
        candidate("0001652044", "0001652044-17-000001"),
    ]

    forward = select_2017_pilot_candidates(candidates, limit=3)
    reverse = select_2017_pilot_candidates(reversed(candidates), limit=3)

    assert [item.accession for item in forward] == [item.accession for item in reverse]
    assert all(item.selection_rule_id == SELECTION_RULE_ID for item in forward)
    assert all(item.release_split is None for item in forward)


def test_selection_excludes_financial_utility_wrong_year_and_malformed_candidates() -> None:
    candidates = [
        candidate("0000320193", "0000320193-17-000070"),
        candidate("0000000002", "0000000002-17-000001", sic=6021),
        candidate("0000000003", "0000000003-17-000001", sic=4911),
        candidate("0000000004", "0000000004-18-000001", fiscal_year=2018),
        candidate("not-a-cik", "not-an-accession"),
    ]

    selected = select_2017_pilot_candidates(candidates, limit=100)

    assert [item.accession for item in selected] == ["0000320193-17-000070"]


def test_selection_resolves_timely_amendment_to_latest_valid_filing() -> None:
    original = candidate(
        "0000320193",
        "0000320193-17-000070",
        filing_date=date(2017, 10, 1),
    )
    timely_amendment = candidate(
        "0000320193",
        "0000320193-17-000080",
        form="10-K/A",
        filing_date=date(2017, 11, 1),
        amendment_parent_accession="0000320193-17-000070",
    )
    late_amendment = candidate(
        "0000320193",
        "0000320193-17-000090",
        form="10-K/A",
        filing_date=date(2018, 2, 1),
        amendment_parent_accession="0000320193-17-000070",
    )

    selected = select_2017_pilot_candidates(
        [late_amendment, original, timely_amendment], limit=1
    )

    assert selected[0].accession == "0000320193-17-000080"
    assert selected[0].amendment_lineage == (
        "0000320193-17-000070",
        "0000320193-17-000080",
    )


def test_registered_smoke_candidate_is_sacrificial_and_not_a_release_assignment() -> None:
    selected = sacrificial_smoke_candidate()

    assert selected.fiscal_year == 2017
    assert selected.release_split is None
    assert selected.amendment_lineage == (selected.accession,)


def test_selection_keeps_timely_next_year_amendment_for_fiscal_2017() -> None:
    original = candidate(
        "0000320193",
        "0000320193-17-000070",
        filing_date=date(2017, 12, 15),
    )
    timely_amendment = candidate(
        "0000320193",
        "0000320193-18-000001",
        form="10-K/A",
        filing_date=date(2018, 1, 15),
        amendment_parent_accession="0000320193-17-000070",
    )

    selected = select_2017_pilot_candidates([timely_amendment, original], limit=1)

    assert selected[0].accession == "0000320193-18-000001"
    assert selected[0].amendment_lineage == (
        "0000320193-17-000070",
        "0000320193-18-000001",
    )


def test_selection_preserves_registrant_cik_when_accession_prefix_differs() -> None:
    selected = select_2017_pilot_candidates(
        [
            candidate(
                "0001563665",
                "0001144204-17-015232",
                filing_date=date(2018, 3, 17),
                sic=3841,
            )
        ],
        limit=1,
    )

    assert selected[0].cik == "0001563665"
    assert selected[0].accession == "0001144204-17-015232"
