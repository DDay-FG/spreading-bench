from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from spreading_bench.freeze.manifest import build_freeze_artifact
from spreading_bench.freeze.timestamp import (
    ExternalTimestampGateError,
    OtsCliAdapter,
    TimestampReceipt,
    TimestampVerification,
    verify_freeze,
)


class FakeTimestampAdapter:
    def submit(self, commitment_path: Path) -> TimestampReceipt:
        commitment_hash = hashlib.sha256(commitment_path.read_bytes()).hexdigest()
        manifest_hash = commitment_path.read_text().removeprefix("sha256:").strip()
        return TimestampReceipt(
            receipt_id="timestamp-receipt-00000001",
            external_state="submitted",
            submitted_at=datetime(2026, 7, 18, tzinfo=UTC),
            manifest_hash=manifest_hash,
            commitment_file_hash=commitment_hash,
            client_revision="fixture.v0",
            argument_vector=("fixture", "stamp"),
            stdout_hash="a" * 64,
            stderr_hash="b" * 64,
            exit_status=0,
            proof_hash="c" * 64,
            calendar_ids=("fixture-calendar",),
        )

    def verify(
        self,
        commitment_path: Path,
        receipt: TimestampReceipt,
    ) -> TimestampVerification:
        return TimestampVerification(
            verification_id="timestamp-verification-00000001",
            verified=True,
            manifest_hash=receipt.manifest_hash,
            commitment_file_hash=hashlib.sha256(commitment_path.read_bytes()).hexdigest(),
            proof_hash=receipt.proof_hash,
            verified_at=datetime(2026, 7, 18, tzinfo=UTC),
            transcript_hash="d" * 64,
        )


def test_freeze_requires_submitted_external_timestamp(tmp_path: Path) -> None:
    artifact = build_freeze_artifact(
        {"packets": ["packet-00000001"]},
        {"primary": "exact"},
        output_dir=tmp_path,
    )
    adapter = FakeTimestampAdapter()
    receipt = adapter.submit(artifact.commitment_path)
    assert receipt.external_state in {"submitted", "anchored"}
    assert verify_freeze(artifact, receipt, adapter).manifest_hash == artifact.manifest_hash


def test_real_adapter_refuses_submission_without_external_gate(tmp_path: Path) -> None:
    binary = tmp_path / "ots-cli"
    binary.write_bytes(b"fixture binary")
    adapter = OtsCliAdapter(
        binary=binary,
        client_revision="opentimestamps-client-fixture",
        binary_hash=hashlib.sha256(binary.read_bytes()).hexdigest(),
    )
    commitment = tmp_path / "freeze-commitment.txt"
    commitment.write_text(f"sha256:{'a' * 64}\n")
    with pytest.raises(ExternalTimestampGateError):
        adapter.submit(commitment)


def test_offline_verification_parser_records_anchor_state() -> None:
    transcript = b"Success! Bitcoin block 900000 attests data existed as of 2026-07-18 UTC\n"
    parsed = OtsCliAdapter.parse_verification_transcript(transcript)
    assert parsed.verified is True
    assert parsed.bitcoin_block == 900000
