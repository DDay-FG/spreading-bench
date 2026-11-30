from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from spreading_bench.annotation.repass import (
    CommitmentAlreadyExistsError,
    RepassIntegrityError,
    RepassTooSoonError,
    open_repass_session,
    record_first_pass_closed,
    seal_repass_sample,
)


class MemorySecretStore:
    def __init__(self) -> None:
        self.values = {
            "selection-ref": b"selection-key-material-32-bytes!",
            "order-ref": b"order-key-material-32-bytes-long!",
        }

    def get(self, reference: str) -> bytes:
        return self.values[reference]


class FixtureCipher:
    def encrypt(self, plaintext: bytes) -> bytes:
        return b"age-fixture-v0:" + base64.b64encode(plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        prefix = b"age-fixture-v0:"
        if not ciphertext.startswith(prefix):
            raise ValueError("invalid fixture ciphertext")
        return base64.b64decode(ciphertext[len(prefix) :])


def populations() -> dict[str, list[str]]:
    return {
        "development": [f"dev-packet-{index:08d}" for index in range(1, 101)],
        "test": [f"test-packet-{index:08d}" for index in range(1, 101)],
    }


def seal(tmp_path: Path):
    return seal_repass_sample(
        populations(),
        selection_secret_ref="selection-ref",
        order_secret_ref="order-ref",
        public_path=tmp_path / "commitment.json",
        encrypted_path=tmp_path / "selection.age",
        secret_store=MemorySecretStore(),
        cipher=FixtureCipher(),
        now=datetime(2026, 7, 18, tzinfo=UTC),
    )


def test_public_commitment_hides_membership_and_secret_material(tmp_path: Path) -> None:
    commitment = seal(tmp_path)
    public_bytes = (tmp_path / "commitment.json").read_bytes()
    assert commitment.sample_counts == {"development": 25, "test": 25}
    assert commitment.population_counts == {"development": 100, "test": 100}
    assert all(
        packet_id.encode() not in public_bytes
        for packet_ids in populations().values()
        for packet_id in packet_ids
    )
    assert MemorySecretStore().values["selection-ref"] not in public_bytes
    assert MemorySecretStore().values["order-ref"] not in public_bytes
    assert (tmp_path / "selection.age").read_bytes() != b"\n".join(
        value.encode() for packet_ids in populations().values() for value in packet_ids
    )


def test_population_contract_is_partition_specific(tmp_path: Path) -> None:
    bad = populations()
    bad["development"] = bad["development"][:-1]
    with pytest.raises(ValueError, match="exactly 100"):
        seal_repass_sample(
            bad,
            selection_secret_ref="selection-ref",
            order_secret_ref="order-ref",
            public_path=tmp_path / "commitment.json",
            encrypted_path=tmp_path / "selection.age",
            secret_store=MemorySecretStore(),
            cipher=FixtureCipher(),
        )


def test_commitment_uses_exclusive_create(tmp_path: Path) -> None:
    seal(tmp_path)
    with pytest.raises(CommitmentAlreadyExistsError):
        seal(tmp_path)


def test_repass_before_seventy_two_hours_is_rejected(tmp_path: Path) -> None:
    commitment = seal(tmp_path)
    closed_at = datetime(2026, 7, 20, tzinfo=UTC)
    record_first_pass_closed(tmp_path / "pass-one-events.jsonl", closed_at)
    with pytest.raises(RepassTooSoonError):
        open_repass_session(
            commitment,
            tmp_path / "selection.age",
            now=closed_at + timedelta(hours=71, minutes=59),
            pass_one_closed_at=closed_at,
            source_store=tmp_path,
            secret_store=MemorySecretStore(),
            cipher=FixtureCipher(),
        )


def test_repass_process_has_no_first_pass_or_candidate_mount(tmp_path: Path) -> None:
    commitment = seal(tmp_path)
    closed_at = datetime(2026, 7, 20, tzinfo=UTC)
    session = open_repass_session(
        commitment,
        tmp_path / "selection.age",
        now=closed_at + timedelta(hours=72),
        pass_one_closed_at=closed_at,
        source_store=tmp_path,
        secret_store=MemorySecretStore(),
        cipher=FixtureCipher(),
    )
    assert session.first_pass_store is None
    assert session.candidate_store is None
    assert len(session.packet_order) == 50
    assert session.packet_order != tuple(sorted(session.packet_order))
    assert sum(value.startswith("dev-") for value in session.packet_order) == 25
    assert sum(value.startswith("test-") for value in session.packet_order) == 25


def test_ciphertext_tampering_is_rejected(tmp_path: Path) -> None:
    commitment = seal(tmp_path)
    path = tmp_path / "selection.age"
    path.write_bytes(path.read_bytes() + b"tamper")
    closed_at = datetime(2026, 7, 20, tzinfo=UTC)
    with pytest.raises(RepassIntegrityError):
        open_repass_session(
            commitment,
            path,
            now=closed_at + timedelta(hours=72),
            pass_one_closed_at=closed_at,
            source_store=tmp_path,
            secret_store=MemorySecretStore(),
            cipher=FixtureCipher(),
        )
