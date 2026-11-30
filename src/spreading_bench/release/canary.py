from __future__ import annotations

import csv
import hashlib
import io
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import orjson
from pydantic import Field

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import append_jsonl, replay_and_verify


class CanaryFormatError(ValueError):
    """Raised when a release file cannot carry or verify a canary."""


class UuidSource(Protocol):
    def uuid4(self) -> uuid.UUID: ...


class SystemUuidSource:
    def uuid4(self) -> uuid.UUID:
        return uuid.uuid4()


class CanaryReservation(FrozenRecord):
    reservation_id: str = Field(pattern=r"^canary-reservation-[0-9]{8}$")
    canary_guid: str
    release_id: str
    relative_path: str
    pre_canary_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    reserved_at: datetime


class CanaryRecord(FrozenRecord):
    record_id: str = Field(pattern=r"^canary-embed-[0-9]{8}$")
    canary_guid: str
    release_id: str
    path: Path
    relative_path: str
    pre_canary_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    post_canary_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    registry_record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    embedded_at: datetime


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class CanaryRegistry:
    def __init__(
        self,
        path: Path,
        *,
        uuid_source: UuidSource | None = None,
        release_root: Path,
    ) -> None:
        self.path = path
        self.uuid_source = uuid_source or SystemUuidSource()
        self.release_root = release_root.resolve()

    def reserve(
        self,
        path: Path,
        release_id: str,
        pre_canary_hash: str,
    ) -> tuple[CanaryReservation, str]:
        try:
            relative_path = path.resolve().relative_to(self.release_root).as_posix()
        except ValueError as error:
            raise CanaryFormatError(
                "release file is outside the registered release root"
            ) from error
        state = replay_and_verify(self.path)
        reservations = [payload for payload in state.payloads if "reservation_id" in payload]
        existing_guids = {str(payload["canary_guid"]) for payload in reservations}
        canary = self.uuid_source.uuid4()
        if canary.version != 4 or str(canary) in existing_guids:
            raise CanaryFormatError("UUID source returned a reused or non-v4 canary")
        reservation = CanaryReservation(
            reservation_id=f"canary-reservation-{len(reservations) + 1:08d}",
            canary_guid=str(canary),
            release_id=release_id,
            relative_path=relative_path,
            pre_canary_hash=pre_canary_hash,
            reserved_at=datetime.now(UTC),
        )
        return reservation, append_jsonl(self.path, reservation)

    def record_embedding(
        self,
        reservation: CanaryReservation,
        reservation_hash: str,
        path: Path,
        post_canary_hash: str,
    ) -> CanaryRecord:
        state = replay_and_verify(self.path)
        embedding_count = sum("record_id" in payload for payload in state.payloads)
        record = CanaryRecord(
            record_id=f"canary-embed-{embedding_count + 1:08d}",
            canary_guid=reservation.canary_guid,
            release_id=reservation.release_id,
            path=path,
            relative_path=reservation.relative_path,
            pre_canary_hash=reservation.pre_canary_hash,
            post_canary_hash=post_canary_hash,
            registry_record_hash=reservation_hash,
            embedded_at=datetime.now(UTC),
        )
        append_jsonl(self.path, record)
        return record


def _embed_json(path: Path, canary: str) -> None:
    try:
        payload = orjson.loads(path.read_bytes())
    except orjson.JSONDecodeError as error:
        raise CanaryFormatError("invalid JSON release file") from error
    if not isinstance(payload, dict) or "_spreading_bench_canary" in payload:
        raise CanaryFormatError("JSON canary metadata is unavailable or already present")
    payload["_spreading_bench_canary"] = canary
    path.write_bytes(orjson.dumps(payload, option=orjson.OPT_SORT_KEYS) + b"\n")


def _embed_jsonl(path: Path, canary: str) -> None:
    lines = path.read_bytes().splitlines()
    try:
        for line in lines:
            orjson.loads(line)
    except orjson.JSONDecodeError as error:
        raise CanaryFormatError("invalid JSONL release file") from error
    metadata = orjson.dumps({"_spreading_bench_canary": canary}, option=orjson.OPT_SORT_KEYS)
    path.write_bytes(metadata + b"\n" + b"\n".join(lines) + (b"\n" if lines else b""))


def _embed_csv(path: Path, canary: str) -> None:
    source = io.StringIO(path.read_text(encoding="utf-8"), newline="")
    reader = csv.DictReader(source)
    if reader.fieldnames is None or "_spreading_bench_canary" in reader.fieldnames:
        raise CanaryFormatError("CSV canary metadata is unavailable or already present")
    rows = list(reader)
    output = io.StringIO(newline="")
    fieldnames = [*reader.fieldnames, "_spreading_bench_canary"]
    writer = csv.DictWriter(output, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({**row, "_spreading_bench_canary": canary})
    path.write_text(output.getvalue(), encoding="utf-8", newline="")


def _embed_parquet(path: Path, canary: str) -> None:
    try:
        import pyarrow.parquet as parquet  # type: ignore[import-not-found]
    except ImportError as error:
        raise CanaryFormatError("Parquet canary embedding requires the pyarrow extra") from error
    table = parquet.read_table(path)
    metadata = dict(table.schema.metadata or {})
    key = b"spreading_bench_canary"
    if key in metadata:
        raise CanaryFormatError("Parquet canary metadata already exists")
    metadata[key] = canary.encode()
    parquet.write_table(table.replace_schema_metadata(metadata), path)


def embed_canary(path: Path, release_id: str, registry: CanaryRegistry) -> CanaryRecord:
    pre_canary_hash = _sha256(path.read_bytes())
    reservation, reservation_hash = registry.reserve(path, release_id, pre_canary_hash)
    handlers = {
        ".json": _embed_json,
        ".jsonl": _embed_jsonl,
        ".csv": _embed_csv,
        ".parquet": _embed_parquet,
    }
    handler = handlers.get(path.suffix.casefold())
    if handler is None:
        raise CanaryFormatError(f"unsupported release format: {path.suffix}")
    handler(path, reservation.canary_guid)
    return registry.record_embedding(
        reservation,
        reservation_hash,
        path,
        _sha256(path.read_bytes()),
    )


def verify_canaries(records: Iterable[CanaryRecord]) -> None:
    values = tuple(records)
    guids = [record.canary_guid for record in values]
    if len(guids) != len(set(guids)):
        raise CanaryFormatError("release canary GUIDs are not unique")
    for record in values:
        value = record.path.read_bytes()
        if _sha256(value) != record.post_canary_hash:
            raise CanaryFormatError(f"post-canary hash mismatch: {record.relative_path}")
        if record.canary_guid.encode() not in value:
            raise CanaryFormatError(f"canary is absent: {record.relative_path}")
