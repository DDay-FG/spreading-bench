from __future__ import annotations

import hashlib
import hmac
import os
import subprocess
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

import orjson
from pydantic import Field, field_validator

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import append_jsonl, replay_and_verify


class CommitmentAlreadyExistsError(FileExistsError):
    """Raised when a commitment or ciphertext path has already been used."""


class RepassTooSoonError(PermissionError):
    """Raised before the 72-hour separation has elapsed."""


class RepassIntegrityError(ValueError):
    """Raised when a commitment, ciphertext, or payload fails verification."""


class SecretStore(Protocol):
    def get(self, reference: str) -> bytes: ...


class Cipher(Protocol):
    def encrypt(self, plaintext: bytes) -> bytes: ...

    def decrypt(self, ciphertext: bytes) -> bytes: ...


class KeychainSecretStore:
    """Read controller secrets from the local macOS Keychain without logging values."""

    def __init__(self, service: str = "spreading-bench-repass") -> None:
        self.service = service

    def get(self, reference: str) -> bytes:
        completed = subprocess.run(
            [
                "/usr/bin/security",
                "find-generic-password",
                "-s",
                self.service,
                "-a",
                reference,
                "-w",
            ],
            check=True,
            capture_output=True,
        )
        return completed.stdout.rstrip(b"\n")


class AgeCliCipher:
    """Pinned command boundary for controller-owned age encryption."""

    def __init__(self, binary: Path, recipient: str, identity_file: Path) -> None:
        if not binary.is_absolute() or not identity_file.is_absolute():
            raise ValueError("age binary and identity paths must be absolute")
        self.binary = binary
        self.recipient = recipient
        self.identity_file = identity_file

    def encrypt(self, plaintext: bytes) -> bytes:
        completed = subprocess.run(
            [str(self.binary), "--recipient", self.recipient],
            input=plaintext,
            check=True,
            capture_output=True,
        )
        return completed.stdout

    def decrypt(self, ciphertext: bytes) -> bytes:
        completed = subprocess.run(
            [str(self.binary), "--decrypt", "--identity", str(self.identity_file)],
            input=ciphertext,
            check=True,
            capture_output=True,
        )
        return completed.stdout


class RepassCommitment(FrozenRecord):
    commitment_id: str = "repass-commitment-00000001"
    schema_version: str = "sbrepass.v0"
    population_hashes: dict[str, str]
    population_counts: dict[str, int]
    sample_counts: dict[str, int]
    selection_algorithm_version: str = "hmac-rank.v0"
    selection_commitment: str = Field(pattern=r"^[0-9a-f]{64}$")
    order_commitment: str = Field(pattern=r"^[0-9a-f]{64}$")
    ciphertext_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    sealed_at: datetime
    commitment_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("sealed_at")
    @classmethod
    def sealed_at_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("sealed_at must be timezone-aware")
        return value


class PassOneClosedEvent(FrozenRecord):
    event_id: str = Field(pattern=r"^pass-one-closed-[0-9]{8}$")
    closed_at: datetime
    annotator_id: str
    population_hashes: dict[str, str]

    @field_validator("closed_at")
    @classmethod
    def closed_at_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("closed_at must be timezone-aware")
        return value


class RepassSession(FrozenRecord):
    packet_order: tuple[str, ...]
    source_store: Path
    first_pass_store: None = None
    candidate_store: None = None
    model_endpoint: None = None
    network_access: str = "disabled"
    metric_name: str = "intra-annotator agreement"


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical(value: object) -> bytes:
    return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)


def _rank(secret: bytes, scope: str, values: list[str]) -> list[str]:
    return sorted(
        values,
        key=lambda value: hmac.digest(secret, f"{scope}\0{value}".encode(), "sha256"),
    )


def _exclusive_write(path: Path, value: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as error:
        raise CommitmentAlreadyExistsError(path) from error
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(value)
        handle.flush()
        os.fsync(handle.fileno())


def _commitment_base(
    *,
    population_hashes: dict[str, str],
    ciphertext_hash: str,
    selection_commitment: str,
    order_commitment: str,
    sealed_at: datetime,
) -> dict[str, object]:
    return {
        "commitment_id": "repass-commitment-00000001",
        "schema_version": "sbrepass.v0",
        "population_hashes": population_hashes,
        "population_counts": {"development": 100, "test": 100},
        "sample_counts": {"development": 25, "test": 25},
        "selection_algorithm_version": "hmac-rank.v0",
        "selection_commitment": selection_commitment,
        "order_commitment": order_commitment,
        "ciphertext_hash": ciphertext_hash,
        "sealed_at": sealed_at.isoformat().replace("+00:00", "Z"),
    }


def seal_repass_sample(
    partition_packet_ids: Mapping[str, list[str]],
    selection_secret_ref: str,
    order_secret_ref: str,
    public_path: Path,
    encrypted_path: Path,
    *,
    secret_store: SecretStore,
    cipher: Cipher,
    now: datetime | None = None,
) -> RepassCommitment:
    if public_path.exists() or encrypted_path.exists():
        raise CommitmentAlreadyExistsError("re-pass commitment paths are never reused")
    if set(partition_packet_ids) != {"development", "test"}:
        raise ValueError("re-pass populations must contain development and test")
    populations = {
        partition: sorted(packet_ids)
        for partition, packet_ids in partition_packet_ids.items()
    }
    for partition, packet_ids in populations.items():
        if len(packet_ids) != 100 or len(set(packet_ids)) != 100:
            raise ValueError(f"{partition} requires exactly 100 unique gold packet IDs")

    selection_secret = secret_store.get(selection_secret_ref)
    order_secret = secret_store.get(order_secret_ref)
    if len(selection_secret) < 16 or len(order_secret) < 16:
        raise ValueError("controller secrets must contain at least 128 bits")
    if hmac.compare_digest(selection_secret, order_secret):
        raise ValueError("selection and order secrets must be distinct")

    selected = {
        partition: _rank(selection_secret, f"selection:{partition}", packet_ids)[:25]
        for partition, packet_ids in populations.items()
    }
    combined = selected["development"] + selected["test"]
    packet_order = _rank(order_secret, "order", combined)
    population_hashes = {
        partition: _sha256(_canonical(packet_ids))
        for partition, packet_ids in populations.items()
    }
    encrypted_payload = _canonical(
        {
            "schema_version": "sbrepass-private.v0",
            "population_hashes": population_hashes,
            "selected": selected,
            "packet_order": packet_order,
            "selection_algorithm_version": "hmac-rank.v0",
            "order_algorithm_version": "hmac-rank.v0",
        }
    )
    ciphertext = cipher.encrypt(encrypted_payload)
    sealed_at = now or datetime.now(UTC)
    if sealed_at.tzinfo is None or sealed_at.utcoffset() is None:
        raise ValueError("seal time must be timezone-aware")
    base = _commitment_base(
        population_hashes=population_hashes,
        ciphertext_hash=_sha256(ciphertext),
        selection_commitment=_sha256(b"selection-commitment.v0\0" + selection_secret),
        order_commitment=_sha256(b"order-commitment.v0\0" + order_secret),
        sealed_at=sealed_at,
    )
    commitment_hash = _sha256(_canonical(base))
    commitment = RepassCommitment(
        population_hashes=population_hashes,
        population_counts={"development": 100, "test": 100},
        sample_counts={"development": 25, "test": 25},
        selection_commitment=str(base["selection_commitment"]),
        order_commitment=str(base["order_commitment"]),
        ciphertext_hash=str(base["ciphertext_hash"]),
        sealed_at=sealed_at,
        commitment_hash=commitment_hash,
    )
    _exclusive_write(encrypted_path, ciphertext)
    _exclusive_write(public_path, _canonical(commitment.model_dump(mode="json")) + b"\n")
    return commitment


def record_first_pass_closed(
    events_path: Path,
    closed_at: datetime,
    *,
    annotator_id: str = "controller",
    population_hashes: Mapping[str, str] | None = None,
) -> PassOneClosedEvent:
    state = replay_and_verify(events_path)
    event = PassOneClosedEvent(
        event_id=f"pass-one-closed-{state.record_count + 1:08d}",
        closed_at=closed_at,
        annotator_id=annotator_id,
        population_hashes=dict(population_hashes or {}),
    )
    append_jsonl(events_path, event)
    return event


def _verify_commitment(commitment: RepassCommitment) -> None:
    base = commitment.model_dump(mode="json", exclude={"commitment_hash"})
    if _sha256(_canonical(base)) != commitment.commitment_hash:
        raise RepassIntegrityError("public commitment hash mismatch")


def verify_repass_commitment(
    commitment: RepassCommitment,
    encrypted_path: Path,
) -> None:
    _verify_commitment(commitment)
    if commitment.population_counts != {"development": 100, "test": 100}:
        raise RepassIntegrityError("public commitment has invalid population counts")
    if commitment.sample_counts != {"development": 25, "test": 25}:
        raise RepassIntegrityError("public commitment has invalid sample counts")
    if set(commitment.population_hashes) != {"development", "test"}:
        raise RepassIntegrityError("public commitment has invalid population partitions")
    if hmac.compare_digest(commitment.selection_commitment, commitment.order_commitment):
        raise RepassIntegrityError("selection and order commitments must be distinct")
    try:
        ciphertext = encrypted_path.read_bytes()
    except OSError as error:
        raise RepassIntegrityError("encrypted re-pass selection is absent") from error
    if _sha256(ciphertext) != commitment.ciphertext_hash:
        raise RepassIntegrityError("encrypted selection payload hash mismatch")


def open_repass_session(
    commitment: RepassCommitment,
    encrypted_path: Path,
    now: datetime,
    source_store: Path,
    *,
    pass_one_closed_at: datetime,
    secret_store: SecretStore,
    cipher: Cipher,
) -> RepassSession:
    del secret_store
    verify_repass_commitment(commitment, encrypted_path)
    if now - pass_one_closed_at < timedelta(hours=72):
        raise RepassTooSoonError("blind re-pass requires at least 72 elapsed hours")
    if not source_store.exists():
        raise FileNotFoundError(source_store)
    if any(
        os.environ.get(key)
        for key in (
            "SPREADING_BENCH_FIRST_PASS_STORE",
            "SPREADING_BENCH_CANDIDATE_STORE",
            "SPREADING_BENCH_MODEL_ENDPOINT",
        )
    ):
        raise RepassIntegrityError("re-pass process can resolve a prohibited dependency")
    ciphertext = encrypted_path.read_bytes()
    try:
        payload = orjson.loads(cipher.decrypt(ciphertext))
    except (ValueError, orjson.JSONDecodeError) as error:
        raise RepassIntegrityError("encrypted selection payload cannot be decoded") from error
    if payload.get("population_hashes") != commitment.population_hashes:
        raise RepassIntegrityError("private and public population hashes disagree")
    packet_order = tuple(str(value) for value in payload.get("packet_order", ()))
    selected = payload.get("selected", {})
    if (
        len(packet_order) != 50
        or len(set(packet_order)) != 50
        or len(selected.get("development", ())) != 25
        or len(selected.get("test", ())) != 25
        or set(packet_order)
        != set(selected.get("development", ())) | set(selected.get("test", ()))
    ):
        raise RepassIntegrityError("private re-pass selection has invalid partition counts")
    return RepassSession(packet_order=packet_order, source_store=source_store)
