from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

import orjson
from pydantic import Field

from spreading_bench.contracts import FrozenRecord


class FreezeAlreadyExistsError(FileExistsError):
    """Raised when a freeze output path has already been used."""


class FreezeIntegrityError(ValueError):
    """Raised when frozen bytes no longer match their commitment."""


class FreezeArtifact(FrozenRecord):
    manifest_path: Path
    commitment_path: Path
    manifest_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    commitment_file_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _exclusive_write(path: Path, value: bytes) -> None:
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as error:
        raise FreezeAlreadyExistsError(path) from error
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(value)
        handle.flush()
        os.fsync(handle.fileno())


def build_freeze_artifact(
    split_manifest: dict[str, Any],
    metrics_manifest: dict[str, Any],
    output_dir: Path,
) -> FreezeArtifact:
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = output_dir / "freeze-manifest.json"
    commitment_path = output_dir / "freeze-commitment.txt"
    if manifest_path.exists() or commitment_path.exists():
        raise FreezeAlreadyExistsError("freeze artifact paths are never reused")
    payload = {
        "schema_version": "sbfreeze.v0",
        "split_manifest": split_manifest,
        "metrics_manifest": metrics_manifest,
    }
    manifest_bytes = orjson.dumps(payload, option=orjson.OPT_SORT_KEYS) + b"\n"
    manifest_hash = _sha256(manifest_bytes)
    commitment_bytes = f"sha256:{manifest_hash}\n".encode()
    _exclusive_write(manifest_path, manifest_bytes)
    _exclusive_write(commitment_path, commitment_bytes)
    return FreezeArtifact(
        manifest_path=manifest_path,
        commitment_path=commitment_path,
        manifest_hash=manifest_hash,
        commitment_file_hash=_sha256(commitment_bytes),
    )


def verify_freeze_artifact(artifact: FreezeArtifact) -> None:
    manifest_bytes = artifact.manifest_path.read_bytes()
    commitment_bytes = artifact.commitment_path.read_bytes()
    if _sha256(manifest_bytes) != artifact.manifest_hash:
        raise FreezeIntegrityError("freeze manifest hash mismatch")
    if commitment_bytes != f"sha256:{artifact.manifest_hash}\n".encode():
        raise FreezeIntegrityError("freeze commitment does not name the manifest hash")
    if _sha256(commitment_bytes) != artifact.commitment_file_hash:
        raise FreezeIntegrityError("freeze commitment-file hash mismatch")
