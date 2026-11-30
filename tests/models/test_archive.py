from pathlib import Path

import pytest

from spreading_bench.models.archive import (
    ModelArchiveIntegrityError,
    QuantizationConfig,
    archive_model_revision,
    verify_model_archive,
)


def source_fixture(tmp_path: Path) -> Path:
    source = tmp_path / "source"
    source.mkdir()
    (source / "model.safetensors").write_bytes(b"tiny-weights")
    (source / "tokenizer.json").write_bytes(b'{"tokenizer":"fixture"}\n')
    (source / "generation_config.json").write_bytes(b'{"temperature":0}\n')
    (source / "LICENSE").write_text("fixture license\n")
    return source


def test_exact_revision_is_archived_and_tamper_evident(tmp_path: Path) -> None:
    manifest = archive_model_revision(
        source_fixture(tmp_path),
        tmp_path / "archive",
        model_id="fixture/model",
        upstream_revision_sha="a" * 40,
        quantization=QuantizationConfig(
            method="none",
            dtype="float32",
            group_size=None,
            quantizer_revision=None,
        ),
    )
    verify_model_archive(manifest)
    weight = manifest.archive_root / "model.safetensors"
    weight.chmod(0o644)
    weight.write_bytes(b"tampered")
    with pytest.raises(ModelArchiveIntegrityError):
        verify_model_archive(manifest)


@pytest.mark.parametrize("revision", ["main", "latest", "abc123"])
def test_revision_aliases_and_short_shas_are_rejected(tmp_path: Path, revision: str) -> None:
    with pytest.raises(ValueError, match="exact upstream revision"):
        archive_model_revision(
            source_fixture(tmp_path),
            tmp_path / "archive",
            model_id="fixture/model",
            upstream_revision_sha=revision,
            quantization=QuantizationConfig(method="none", dtype="float32"),
        )


def test_mutable_symlinks_are_rejected(tmp_path: Path) -> None:
    source = source_fixture(tmp_path)
    (source / "alias.bin").symlink_to(source / "model.safetensors")
    with pytest.raises(ModelArchiveIntegrityError, match="symlink"):
        archive_model_revision(
            source,
            tmp_path / "archive",
            model_id="fixture/model",
            upstream_revision_sha="b" * 40,
            quantization=QuantizationConfig(method="none", dtype="float32"),
        )
