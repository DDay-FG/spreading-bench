from __future__ import annotations

import hashlib
import os
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

import orjson
from pydantic import Field

from spreading_bench.contracts import FrozenRecord


class ModelArchiveIntegrityError(ValueError):
    """Raised when a model archive is incomplete, mutable, or changed."""


class QuantizationConfig(FrozenRecord):
    method: str = Field(min_length=1)
    dtype: str = Field(min_length=1)
    group_size: int | None = Field(default=None, ge=1)
    quantizer_revision: str | None = None


class ModelArchiveFile(FrozenRecord):
    relative_path: str
    role: str
    byte_length: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ModelRevisionManifest(FrozenRecord):
    manifest_id: str = "model-revision-00000001"
    schema_version: str = "sbmodel-revision.v0"
    model_id: str
    upstream_revision_sha: str
    files: tuple[ModelArchiveFile, ...]
    quantization: QuantizationConfig
    license_snapshot_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    local_archive_root_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    archive_root: Path
    archived_at: datetime


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _role(path: Path) -> str:
    name = path.name.casefold()
    if "tokenizer" in name:
        return "tokenizer"
    if "generation" in name and "config" in name:
        return "generation-config"
    if name.startswith("license"):
        return "license"
    if path.suffix in {".safetensors", ".bin", ".gguf"}:
        return "weight"
    return "model-asset"


def _root_descriptor(
    model_id: str,
    upstream_revision_sha: str,
    files: tuple[ModelArchiveFile, ...],
    quantization: QuantizationConfig,
) -> bytes:
    return orjson.dumps(
        {
            "model_id": model_id,
            "upstream_revision_sha": upstream_revision_sha,
            "files": [entry.model_dump(mode="json") for entry in files],
            "quantization": quantization.model_dump(mode="json"),
        },
        option=orjson.OPT_SORT_KEYS,
    )


def archive_model_revision(
    source_root: Path,
    archive_base: Path,
    *,
    model_id: str,
    upstream_revision_sha: str,
    quantization: QuantizationConfig,
) -> ModelRevisionManifest:
    if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", upstream_revision_sha) is None:
        raise ValueError("model archive requires an exact upstream revision SHA")
    if not source_root.is_dir():
        raise FileNotFoundError(source_root)
    source_files = sorted(path for path in source_root.rglob("*") if path.is_file())
    if not source_files:
        raise ModelArchiveIntegrityError("model source is empty")
    if any(path.is_symlink() for path in source_root.rglob("*")):
        raise ModelArchiveIntegrityError("model archives reject mutable symlinks")
    entries = tuple(
        ModelArchiveFile(
            relative_path=path.relative_to(source_root).as_posix(),
            role=_role(path),
            byte_length=path.stat().st_size,
            sha256=_sha256(path.read_bytes()),
        )
        for path in source_files
    )
    license_entries = [entry for entry in entries if entry.role == "license"]
    if len(license_entries) != 1:
        raise ModelArchiveIntegrityError("model archive requires one license snapshot")
    root_hash = _sha256(_root_descriptor(model_id, upstream_revision_sha, entries, quantization))
    archive_root = archive_base / root_hash
    if archive_root.exists():
        raise ModelArchiveIntegrityError("model archive root already exists")
    archive_root.mkdir(parents=True)
    for source, entry in zip(source_files, entries, strict=True):
        destination = archive_root / entry.relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        destination.chmod(0o444)
    for directory in sorted(
        (path for path in archive_root.rglob("*") if path.is_dir()),
        key=lambda path: len(path.parts),
        reverse=True,
    ):
        directory.chmod(0o555)
    archive_root.chmod(0o555)
    manifest = ModelRevisionManifest(
        model_id=model_id,
        upstream_revision_sha=upstream_revision_sha,
        files=entries,
        quantization=quantization,
        license_snapshot_hash=license_entries[0].sha256,
        local_archive_root_hash=root_hash,
        archive_root=archive_root,
        archived_at=datetime.now(UTC),
    )
    verify_model_archive(manifest)
    return manifest


def verify_model_archive(manifest: ModelRevisionManifest) -> None:
    if manifest.archive_root.is_symlink() or not manifest.archive_root.is_dir():
        raise ModelArchiveIntegrityError("model archive root is missing or linked")
    actual_paths = sorted(
        path.relative_to(manifest.archive_root).as_posix()
        for path in manifest.archive_root.rglob("*")
        if path.is_file()
    )
    expected_paths = sorted(entry.relative_path for entry in manifest.files)
    if actual_paths != expected_paths:
        raise ModelArchiveIntegrityError("model archive file set changed")
    for entry in manifest.files:
        path = manifest.archive_root / entry.relative_path
        if path.is_symlink() or _sha256(path.read_bytes()) != entry.sha256:
            raise ModelArchiveIntegrityError(f"model archive file changed: {entry.relative_path}")
        if path.stat().st_size != entry.byte_length or path.stat().st_mode & 0o222:
            raise ModelArchiveIntegrityError(
                f"model archive file is mutable: {entry.relative_path}"
            )
    root_hash = _sha256(
        _root_descriptor(
            manifest.model_id,
            manifest.upstream_revision_sha,
            manifest.files,
            manifest.quantization,
        )
    )
    if root_hash != manifest.local_archive_root_hash:
        raise ModelArchiveIntegrityError("model archive root hash mismatch")
    if not os.path.samefile(manifest.archive_root, manifest.archive_root.resolve()):
        raise ModelArchiveIntegrityError("model archive root resolves through a link")
