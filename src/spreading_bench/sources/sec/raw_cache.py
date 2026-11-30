from __future__ import annotations

import hashlib
import os
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import orjson
from pydantic import Field, ValidationError, field_validator

from spreading_bench.contracts import FrozenRecord


class CacheIntegrityError(ValueError):
    """Raised when an existing content-addressed object does not match."""


class RawCacheEntry(FrozenRecord):
    requested_url: str
    final_url: str
    status_code: int = Field(ge=100, le=599)
    headers: tuple[tuple[str, str], ...]
    retrieved_at: datetime
    body_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    body_path: Path
    metadata_path: Path
    metadata_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    client_policy_version: str = "sbsec-policy.v0"

    @field_validator("retrieved_at")
    @classmethod
    def timezone_required(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("retrieval time must be timezone-aware")
        return value


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write_exclusive_or_verify(path: Path, expected: bytes) -> None:
    try:
        with path.open("xb") as handle:
            handle.write(expected)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError:
        if path.read_bytes() != expected:
            raise CacheIntegrityError(f"existing cache bytes do not match: {path}") from None


class RawCache:
    def __init__(self, root: Path) -> None:
        if not root.is_absolute():
            raise ValueError("raw cache root must be absolute")
        if "derived" in {part.casefold() for part in root.parts}:
            raise ValueError("raw cache root cannot be nested under a derived root")
        self.root = root

    def store(
        self,
        requested_url: str | httpx.URL,
        response: httpx.Response,
        retrieved_at: datetime,
    ) -> RawCacheEntry:
        return self.store_raw(
            requested_url=str(requested_url),
            final_url=str(response.url),
            status_code=response.status_code,
            headers=tuple(response.headers.multi_items()),
            body=response.content,
            retrieved_at=retrieved_at,
        )

    def store_raw(
        self,
        *,
        requested_url: str,
        final_url: str,
        status_code: int,
        headers: tuple[tuple[str, str], ...],
        body: bytes,
        retrieved_at: datetime,
    ) -> RawCacheEntry:
        if retrieved_at.tzinfo is None or retrieved_at.utcoffset() is None:
            raise ValueError("retrieved_at must be timezone-aware")
        body_hash = _sha256(body)
        object_root = self.root / body_hash
        object_root.mkdir(parents=True, exist_ok=True)
        body_path = object_root / "body.bin"
        metadata_path = object_root / "response.json"
        normalized_headers = tuple((key.casefold(), value) for key, value in headers)
        metadata = {
            "body_hash": body_hash,
            "client_policy_version": "sbsec-policy.v0",
            "final_url": final_url,
            "headers": normalized_headers,
            "requested_url": requested_url,
            "retrieved_at": retrieved_at.isoformat(),
            "status_code": status_code,
        }
        metadata_bytes = orjson.dumps(metadata, option=orjson.OPT_SORT_KEYS) + b"\n"
        _write_exclusive_or_verify(body_path, body)
        _write_exclusive_or_verify(metadata_path, metadata_bytes)
        return RawCacheEntry(
            requested_url=requested_url,
            final_url=final_url,
            status_code=status_code,
            headers=normalized_headers,
            retrieved_at=retrieved_at,
            body_hash=body_hash,
            body_path=body_path,
            metadata_path=metadata_path,
            metadata_hash=_sha256(metadata_bytes),
        )

    def load(self, body_hash: str, metadata_hash: str) -> RawCacheEntry:
        if len(body_hash) != 64 or set(body_hash) - set("0123456789abcdef"):
            raise CacheIntegrityError("invalid cache body hash")
        if len(metadata_hash) != 64 or set(metadata_hash) - set("0123456789abcdef"):
            raise CacheIntegrityError("invalid cache metadata hash")
        object_root = self.root / body_hash
        body_path = object_root / "body.bin"
        metadata_path = object_root / "response.json"
        try:
            body = body_path.read_bytes()
            metadata_bytes = metadata_path.read_bytes()
        except OSError as error:
            raise CacheIntegrityError("raw cache object is incomplete") from error
        if _sha256(body) != body_hash:
            raise CacheIntegrityError("raw cache body hash does not match")
        if _sha256(metadata_bytes) != metadata_hash:
            raise CacheIntegrityError("raw cache metadata hash does not match")
        try:
            metadata: dict[str, Any] = orjson.loads(metadata_bytes)
            headers = tuple((str(key), str(value)) for key, value in metadata["headers"])
            entry = RawCacheEntry(
                requested_url=str(metadata["requested_url"]),
                final_url=str(metadata["final_url"]),
                status_code=int(metadata["status_code"]),
                headers=headers,
                retrieved_at=datetime.fromisoformat(str(metadata["retrieved_at"])),
                body_hash=str(metadata["body_hash"]),
                body_path=body_path,
                metadata_path=metadata_path,
                metadata_hash=metadata_hash,
                client_policy_version=str(metadata["client_policy_version"]),
            )
        except (KeyError, TypeError, ValueError, orjson.JSONDecodeError, ValidationError) as error:
            raise CacheIntegrityError("raw cache metadata schema does not verify") from error
        if entry.body_hash != body_hash:
            raise CacheIntegrityError("raw cache metadata binds a different body hash")
        return entry

    def find_by_requested_url(self, requested_url: str) -> RawCacheEntry | None:
        matches: list[RawCacheEntry] = []
        if not self.root.exists():
            return None
        for metadata_path in sorted(self.root.glob("*/response.json")):
            try:
                metadata_bytes = metadata_path.read_bytes()
                metadata = orjson.loads(metadata_bytes)
                observed_url = str(metadata["requested_url"])
            except (KeyError, OSError, TypeError, orjson.JSONDecodeError) as error:
                raise CacheIntegrityError("raw cache metadata index does not verify") from error
            if observed_url != requested_url:
                continue
            body_hash = metadata_path.parent.name
            matches.append(self.load(body_hash, _sha256(metadata_bytes)))
        if len(matches) > 1:
            raise CacheIntegrityError("requested URL resolves to multiple raw cache objects")
        return matches[0] if matches else None
