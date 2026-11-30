from __future__ import annotations

import fcntl
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import orjson
from pydantic import BaseModel

GENESIS_HASH = "0" * 64


class DuplicateLedgerRecordError(ValueError):
    """Raised when a primary record identifier already exists."""


class LedgerIntegrityError(ValueError):
    """Raised when prior ledger bytes do not verify."""


@dataclass(frozen=True)
class LedgerState:
    record_count: int
    last_sequence: int
    last_hash: str
    record_ids: tuple[str, ...]
    payloads: tuple[dict[str, Any], ...]


def _canonical(value: Any) -> bytes:
    return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def primary_record_id(record: BaseModel | dict[str, Any]) -> str:
    payload = record.model_dump(mode="json") if isinstance(record, BaseModel) else record
    priority = (
        "event_id",
        "gate_id",
        "status_id",
        "attestation_id",
        "annotation_id",
        "manifest_id",
        "rights_reference_id",
        "reservation_id",
        "source_record_id",
        "record_id",
        "interaction_id",
        "result_id",
    )
    for key in priority:
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    candidates = [
        str(value)
        for key, value in payload.items()
        if key.endswith("_id") and isinstance(value, str) and value
    ]
    if len(candidates) != 1:
        raise ValueError("record must contain one recognizable primary record ID")
    return candidates[0]


def _record_hash(envelope_without_hash: dict[str, Any]) -> str:
    return _sha256(_canonical(envelope_without_hash))


def _make_envelope(state: LedgerState, record_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    base: dict[str, Any] = {
        "sequence": state.last_sequence + 1,
        "record_id": record_id,
        "parent_hash": state.last_hash,
        "payload_hash": _sha256(_canonical(payload)),
        "payload": payload,
    }
    return {**base, "record_hash": _record_hash(base)}


def _repository_root(path: Path) -> Path:
    resolved = path.resolve(strict=False)
    for candidate in resolved.parents:
        if (candidate / ".git").exists():
            return candidate
    if resolved.parent.name == "manifests" and resolved.parent.parent.name == "data":
        return resolved.parent.parent.parent
    return resolved.parent


def _lock_path(path: Path) -> Path:
    resolved = path.resolve(strict=False)
    digest = _sha256(os.fsencode(str(resolved)))
    return _repository_root(resolved) / ".state/locks" / f"ledger-{digest}.lock"


def replay_and_verify(path: Path) -> LedgerState:
    if not path.exists():
        return LedgerState(0, 0, GENESIS_HASH, (), ())
    raw = path.read_bytes()
    if not raw:
        return LedgerState(0, 0, GENESIS_HASH, (), ())
    if not raw.endswith(b"\n"):
        raise LedgerIntegrityError("ledger must end with a complete newline-terminated record")

    expected_parent = GENESIS_HASH
    record_ids: list[str] = []
    payloads: list[dict[str, Any]] = []
    for expected_sequence, line in enumerate(raw.splitlines(), start=1):
        try:
            envelope = orjson.loads(line)
        except orjson.JSONDecodeError as error:
            raise LedgerIntegrityError(f"invalid JSON at sequence {expected_sequence}") from error
        required = {
            "sequence",
            "record_id",
            "parent_hash",
            "payload_hash",
            "payload",
            "record_hash",
        }
        if set(envelope) != required:
            raise LedgerIntegrityError(f"invalid envelope fields at sequence {expected_sequence}")
        if envelope["sequence"] != expected_sequence:
            raise LedgerIntegrityError(f"sequence mismatch at {expected_sequence}")
        if envelope["parent_hash"] != expected_parent:
            raise LedgerIntegrityError(f"parent hash mismatch at sequence {expected_sequence}")
        if not isinstance(envelope["payload"], dict):
            raise LedgerIntegrityError(f"payload must be an object at sequence {expected_sequence}")
        if _sha256(_canonical(envelope["payload"])) != envelope["payload_hash"]:
            raise LedgerIntegrityError(f"payload hash mismatch at sequence {expected_sequence}")
        base = {key: envelope[key] for key in required if key != "record_hash"}
        if _record_hash(base) != envelope["record_hash"]:
            raise LedgerIntegrityError(f"record hash mismatch at sequence {expected_sequence}")
        record_id = str(envelope["record_id"])
        if record_id in record_ids:
            raise LedgerIntegrityError(f"duplicate record ID at sequence {expected_sequence}")
        if primary_record_id(envelope["payload"]) != record_id:
            raise LedgerIntegrityError(
                f"primary record ID mismatch at sequence {expected_sequence}"
            )
        record_ids.append(record_id)
        payloads.append(envelope["payload"])
        expected_parent = envelope["record_hash"]

    return LedgerState(
        record_count=len(record_ids),
        last_sequence=len(record_ids),
        last_hash=expected_parent,
        record_ids=tuple(record_ids),
        payloads=tuple(payloads),
    )


def append_jsonl(path: Path, record: BaseModel) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = _lock_path(path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock_handle:
        fcntl.flock(lock_handle, fcntl.LOCK_EX)
        state = replay_and_verify(path)
        record_id = primary_record_id(record)
        if record_id in state.record_ids:
            raise DuplicateLedgerRecordError(record_id)
        payload = record.model_dump(mode="json")
        envelope = _make_envelope(state=state, record_id=record_id, payload=payload)
        line = _canonical(envelope) + b"\n"
        with path.open("ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        return str(envelope["record_hash"])
