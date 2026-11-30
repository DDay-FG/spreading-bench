from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from spreading_bench.models.interactions import (
    BinaryField,
    InteractionArchive,
    InteractionIntegrityError,
    RawInteractionRecord,
)
from spreading_bench.telemetry import TokenUsage


def record(sequence: int, parent_hash: str) -> RawInteractionRecord:
    return RawInteractionRecord.build(
        interaction_id=f"interaction-{sequence:08d}",
        sequence=sequence,
        parent_record_hash=parent_hash,
        system=b"system\x00prompt\n",
        user=b"user:\xff\n",
        assistant=b"assistant trailing\n\n",
        tool_calls=(b'{"call":1}\n',),
        tool_results=(b"result\x00",),
        prompt_template=b"template {line}\n",
        parameters=b'{"temperature":0}\n',
        complete_output=b"assistant trailing\n\n",
        sampling_settings_hash="a" * 64,
        seed=7,
        started_at=datetime(2026, 7, 18, tzinfo=UTC),
        finished_at=datetime(2026, 7, 18, 0, 0, 1, tzinfo=UTC),
        token_usage=TokenUsage(input=10, cached_input=2, output=3, reasoning=1, total=16),
        raw_provider_usage_hash="b" * 64,
        normalization_version="sbtoken.v0",
        model_manifest_hash="c" * 64,
    )


def test_binary_fields_round_trip_exact_bytes() -> None:
    value = b"nul\x00nonutf\xfftrailing\n\n"
    field = BinaryField.from_bytes(value)
    assert field.to_bytes() == value
    assert field.byte_length == len(value)


def test_segment_checkpoints_and_full_replay(tmp_path: Path) -> None:
    archive = InteractionArchive(tmp_path / "interactions", max_records_per_segment=2)
    first = record(1, "0" * 64)
    archive.append(first)
    second = record(2, first.record_hash)
    archive.append(second)
    third = record(3, second.record_hash)
    archive.append(third)
    state = archive.full_replay()
    assert state.record_count == 3
    assert state.checkpoint_count == 1
    assert state.last_record_hash == third.record_hash


def test_closed_segment_tampering_fails_full_replay(tmp_path: Path) -> None:
    archive = InteractionArchive(tmp_path / "interactions", max_records_per_segment=2)
    first = record(1, "0" * 64)
    archive.append(first)
    archive.append(record(2, first.record_hash))
    segment = archive.root / "segment-00000001.jsonl"
    segment.chmod(0o644)
    segment.write_bytes(segment.read_bytes().replace(b"c3lzdGVt", b"dGFtcGVy", 1))
    with pytest.raises(InteractionIntegrityError):
        archive.full_replay()


def test_checkpoint_tampering_blocks_next_append(tmp_path: Path) -> None:
    archive = InteractionArchive(tmp_path / "interactions", max_records_per_segment=1)
    first = record(1, "0" * 64)
    archive.append(first)
    checkpoints = archive.root / "checkpoints.jsonl"
    checkpoints.write_bytes(checkpoints.read_bytes().replace(b"segment_hash", b"segment_hush"))
    with pytest.raises(InteractionIntegrityError):
        archive.append(record(2, first.record_hash))
