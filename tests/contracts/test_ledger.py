from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import orjson
import pytest

from spreading_bench.ledger import (
    DuplicateLedgerRecordError,
    LedgerIntegrityError,
    append_jsonl,
    replay_and_verify,
)
from spreading_bench.telemetry import BuildEvent, TokenUsage


def event(event_id: str) -> BuildEvent:
    return BuildEvent(
        event_id=event_id,
        project_slug="spreading-bench",
        phase="phase-0",
        task="contracts",
        session_id="session-1",
        agent_provider="codex",
        token_source="fixture-ledger-source",
        token_usage=TokenUsage(input=50, cached_input=20, output=30, reasoning=20, total=120),
        raw_provider_usage_hash="b" * 64,
        wall_time_seconds=2.5,
        commit_sha="7ba79fc",
        config_hash="a" * 64,
        outcome="passed",
        recorded_at=datetime(2026, 7, 18, tzinfo=UTC),
    )


def test_append_jsonl_never_rewrites_existing_bytes(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    first_hash = append_jsonl(path, event("build-00000001"))
    before = path.read_bytes()
    second_hash = append_jsonl(path, event("build-00000002"))
    assert path.read_bytes().startswith(before)
    assert first_hash != second_hash
    with pytest.raises(DuplicateLedgerRecordError):
        append_jsonl(path, event("build-00000001"))


def test_append_jsonl_uses_stable_collision_safe_repository_local_locks(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".git").write_text("gitdir: fixture\n", encoding="utf-8")
    first = root / "data/manifests/first/events.jsonl"
    second = root / "data/manifests/second/events.jsonl"

    append_jsonl(first, event("build-00000001"))

    lock_root = root / ".state/locks"
    first_lock = tuple(lock_root.iterdir())
    assert len(first_lock) == 1
    first_inode = first_lock[0].stat().st_ino
    assert not first.with_suffix(".jsonl.lock").exists()

    append_jsonl(first, event("build-00000002"))
    assert tuple(lock_root.iterdir()) == first_lock
    assert first_lock[0].stat().st_ino == first_inode

    append_jsonl(second, event("build-00000003"))
    assert len(tuple(lock_root.iterdir())) == 2
    assert not second.with_suffix(".jsonl.lock").exists()


def test_replay_rejects_altered_prior_bytes(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    append_jsonl(path, event("build-00000001"))
    envelope = orjson.loads(path.read_bytes())
    envelope["payload"]["task"] = "altered"
    path.write_bytes(orjson.dumps(envelope, option=orjson.OPT_SORT_KEYS) + b"\n")
    with pytest.raises(LedgerIntegrityError):
        replay_and_verify(path)


def test_replay_rejects_truncated_final_line(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    append_jsonl(path, event("build-00000001"))
    path.write_bytes(path.read_bytes()[:-1])
    with pytest.raises(LedgerIntegrityError):
        replay_and_verify(path)


def test_concurrent_appends_reserve_unique_sequences(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    records = [event(f"build-{index:08d}") for index in range(1, 17)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda record: append_jsonl(path, record), records))
    state = replay_and_verify(path)
    assert state.record_count == 16
    assert state.last_sequence == 16
    assert len(state.record_ids) == 16
