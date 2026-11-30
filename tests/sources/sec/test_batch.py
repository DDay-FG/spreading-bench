from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from spreading_bench.ids import IdRegistry
from spreading_bench.ledger import append_jsonl
from spreading_bench.pilot.blocklist import PilotBlocklist
from spreading_bench.sources.sec.collector import (
    PilotAttemptEvent,
    PilotStopConditionError,
    assert_pilot_stop_conditions,
    plan_pilot_batch,
    run_pilot_batch,
)
from spreading_bench.sources.sec.selection import select_2017_pilot_candidates


def population() -> tuple[object, ...]:
    return select_2017_pilot_candidates(
        [
            {
                "cik": f"{index:010d}",
                "accession": f"{index:010d}-17-000001",
                "form": "10-K",
                "filing_date": "2017-12-20",
                "fiscal_year": 2017,
                "sic": 3571,
            }
            for index in range(1, 6)
        ],
        limit=5,
    )


def block(root: Path, candidate: object, packet_number: int) -> None:
    manifests = root / "data/manifests"
    packet_id = f"packet-{packet_number:08d}"
    IdRegistry(manifests / "id-registry.jsonl").reserve("packet", packet_id, "sbpacket.v0")
    PilotBlocklist(manifests / "pilot-blocklist.jsonl").append(
        cik=str(candidate.cik),
        accession=str(candidate.accession),
        packet_id=packet_id,
    )


def test_batch_plan_is_bounded_and_advances_after_permanently_touched_candidate(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    candidates = population()
    first_ranked = candidates[0]
    block(root, first_ranked, 1)

    first_plan = plan_pilot_batch(
        root=root,
        candidates=candidates,
        target=100,
        batch_size=2,
    )

    assert len(first_plan.candidates) == 2
    assert first_ranked not in first_plan.candidates
    assert first_plan.completed_count == 0
    assert first_plan.target == 100

    failed = first_plan.candidates[0]
    block(root, failed, 2)
    resumed = plan_pilot_batch(
        root=root,
        candidates=reversed(candidates),
        target=100,
        batch_size=2,
    )

    assert failed not in resumed.candidates
    assert resumed.candidates[0] == first_plan.candidates[1]
    assert len({candidate.cik for candidate in resumed.candidates}) == 2


def test_batch_plan_rejects_unbounded_or_out_of_scope_limits(tmp_path: Path) -> None:
    for target, batch_size in ((0, 1), (101, 1), (100, 0), (100, 21)):
        try:
            plan_pilot_batch(
                root=tmp_path,
                candidates=population(),
                target=target,
                batch_size=batch_size,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted target={target} batch_size={batch_size}")


@pytest.mark.asyncio
async def test_batch_runner_uses_one_collector_and_advances_after_dead_end(
    tmp_path: Path,
) -> None:
    candidates = population()
    plan = plan_pilot_batch(
        root=tmp_path,
        candidates=candidates,
        target=100,
        batch_size=3,
    )

    class RecordingCollector:
        def __init__(self) -> None:
            self.calls: list[str] = []
            self.request_count = 10
            self.retry_count = 2

        async def collect(self, candidate: object) -> object:
            self.calls.append(str(candidate.accession))
            self.request_count += 1
            if len(self.calls) == 1:
                self.retry_count += 1
                raise httpx.ReadTimeout("SEC response timed out")
            return SimpleNamespace(accession=candidate.accession)

    collector = RecordingCollector()

    result = await run_pilot_batch(root=tmp_path, plan=plan, collector=collector)

    assert result.touched == 3
    assert result.completed == 2
    assert result.failed == 1
    assert result.requests == 3
    assert result.retries == 1
    assert result.failed_accessions == (plan.candidates[0].accession,)
    assert result.completed_accessions == tuple(
        candidate.accession for candidate in plan.candidates[1:]
    )
    assert collector.calls == [candidate.accession for candidate in plan.candidates]


def append_attempt(
    root: Path,
    number: int,
    *,
    state: str,
    failure_fingerprint: str | None = None,
) -> None:
    path = root / "data/manifests/sec-pilot-attempts.jsonl"
    base = {
        "attempt_id": f"pilot-attempt-{number:08d}",
        "packet_id": f"packet-{number:08d}",
        "cik": f"{number:010d}",
        "accession": f"{number:010d}-17-000001",
        "event_at": datetime(2026, 7, 20, 15, number, tzinfo=UTC),
        "request_count_total": number,
        "retry_count_total": 0,
    }
    append_jsonl(
        path,
        PilotAttemptEvent(
            event_id=f"pilot-attempt-event-{number * 2 - 1:08d}",
            state="started",
            **base,
        ),
    )
    if state == "started":
        return
    failed = state == "failed"
    append_jsonl(
        path,
        PilotAttemptEvent(
            event_id=f"pilot-attempt-event-{number * 2:08d}",
            state=state,
            request_count_delta=1,
            retry_count_delta=0,
            failure_type="ValueError" if failed else None,
            failure_message="same parser contract" if failed else None,
            failure_fingerprint=failure_fingerprint if failed else None,
            **base,
        ),
    )


def test_five_consecutive_identical_systemic_failures_stop_the_pilot(tmp_path: Path) -> None:
    for number in range(1, 6):
        append_attempt(tmp_path, number, state="failed", failure_fingerprint="a" * 64)

    with pytest.raises(PilotStopConditionError, match="five consecutive"):
        assert_pilot_stop_conditions(tmp_path)


def test_more_than_quarter_of_first_twenty_touched_failures_stops_the_pilot(
    tmp_path: Path,
) -> None:
    failed_numbers = {1, 4, 7, 10, 13, 16}
    for number in range(1, 21):
        append_attempt(
            tmp_path,
            number,
            state="failed" if number in failed_numbers else "completed",
            failure_fingerprint=f"{number:064x}" if number in failed_numbers else None,
        )

    with pytest.raises(PilotStopConditionError, match="first 20"):
        assert_pilot_stop_conditions(tmp_path)
