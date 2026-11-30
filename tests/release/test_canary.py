from __future__ import annotations

from pathlib import Path
from uuid import UUID

import pytest

from spreading_bench.release.canary import (
    CanaryFormatError,
    CanaryRegistry,
    embed_canary,
    verify_canaries,
)


class DeterministicUuidSource:
    def __init__(self) -> None:
        self.counter = 1

    def uuid4(self) -> UUID:
        value = UUID(int=self.counter, version=4)
        self.counter += 1
        return value


def test_every_published_file_gets_unique_canary(tmp_path: Path) -> None:
    files = [tmp_path / "train.jsonl", tmp_path / "manifest.json"]
    files[0].write_text("{}\n", encoding="utf-8")
    files[1].write_text("{}\n", encoding="utf-8")
    registry = CanaryRegistry(
        tmp_path / "canary-registry.jsonl",
        uuid_source=DeterministicUuidSource(),
        release_root=tmp_path,
    )
    records = [embed_canary(path, release_id="v2.0.0", registry=registry) for path in files]
    assert len({record.canary_guid for record in records}) == len(files)
    assert all(record.canary_guid in record.path.read_text(encoding="utf-8") for record in records)
    verify_canaries(records)


def test_reserved_canary_is_not_reused_after_embedding_failure(tmp_path: Path) -> None:
    unsupported = tmp_path / "payload.bin"
    unsupported.write_bytes(b"payload")
    source = DeterministicUuidSource()
    registry = CanaryRegistry(
        tmp_path / "canary-registry.jsonl",
        uuid_source=source,
        release_root=tmp_path,
    )
    with pytest.raises(CanaryFormatError):
        embed_canary(unsupported, release_id="v2.0.0", registry=registry)
    supported = tmp_path / "payload.json"
    supported.write_text("{}\n")
    record = embed_canary(supported, release_id="v2.0.0", registry=registry)
    assert record.canary_guid == str(UUID(int=2, version=4))


def test_canary_verification_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json"
    path.write_text("{}\n")
    registry = CanaryRegistry(
        tmp_path / "canary-registry.jsonl",
        uuid_source=DeterministicUuidSource(),
        release_root=tmp_path,
    )
    record = embed_canary(path, release_id="v2.0.0", registry=registry)
    path.write_text("{}\n")
    with pytest.raises(CanaryFormatError):
        verify_canaries([record])
