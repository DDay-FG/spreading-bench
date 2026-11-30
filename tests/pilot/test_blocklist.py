from pathlib import Path
from types import SimpleNamespace

import pytest

from spreading_bench.pilot.blocklist import (
    PilotBlocklist,
    PilotDuplicateError,
    PilotLeakageError,
)


def candidate_record(cik: str, accession: str) -> SimpleNamespace:
    return SimpleNamespace(
        source_record_id=f"source-{cik[-8:].zfill(8)}",
        cik=cik,
        accession=accession,
    )


def test_release_candidate_matching_pilot_accession_is_rejected(tmp_path: Path) -> None:
    blocklist = PilotBlocklist(tmp_path / "pilot.jsonl")
    blocklist.append(
        cik="0000320193",
        accession="0000320193-17-000070",
        packet_id="packet-00000001",
    )
    candidate = candidate_record(cik="999999", accession="000032019317000070")
    with pytest.raises(PilotLeakageError, match="accession"):
        blocklist.assert_release_candidates([candidate])


def test_release_candidate_matching_pilot_issuer_is_rejected(tmp_path: Path) -> None:
    blocklist = PilotBlocklist(tmp_path / "pilot.jsonl")
    blocklist.append(
        cik="0000320193",
        accession="0000320193-17-000070",
        packet_id="packet-00000001",
    )
    candidate = candidate_record(cik="320193", accession="000032019326999999")
    with pytest.raises(PilotLeakageError, match="CIK"):
        blocklist.assert_release_candidates([candidate])


def test_duplicate_pilot_identity_is_rejected_on_replay(tmp_path: Path) -> None:
    path = tmp_path / "pilot.jsonl"
    PilotBlocklist(path).append(
        cik="320193",
        accession="000032019317000070",
        packet_id="packet-00000001",
    )
    replayed = PilotBlocklist(path)
    with pytest.raises(PilotDuplicateError):
        replayed.append(
            cik="0000320193",
            accession="0000320193-18-000001",
            packet_id="packet-00000002",
        )


def test_all_release_collisions_are_reported_without_writing_manifest(tmp_path: Path) -> None:
    blocklist = PilotBlocklist(tmp_path / "pilot.jsonl")
    blocklist.append(
        cik="320193",
        accession="000032019317000070",
        packet_id="packet-00000001",
    )
    candidates = [
        candidate_record("320193", "000032019326999999"),
        candidate_record("999999", "000032019317000070"),
    ]
    with pytest.raises(PilotLeakageError) as error:
        blocklist.assert_release_candidates(candidates)
    assert len(error.value.collisions) == 2
    assert not (tmp_path / "release.jsonl").exists()
