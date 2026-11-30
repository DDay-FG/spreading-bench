from pathlib import Path

import pytest

from spreading_bench.freeze.manifest import (
    FreezeAlreadyExistsError,
    FreezeIntegrityError,
    build_freeze_artifact,
    verify_freeze_artifact,
)


def split_fixture() -> dict[str, object]:
    return {"schema_version": "sbsplit.v0", "packets": ["packet-00000001"]}


def metrics_fixture() -> dict[str, object]:
    return {"schema_version": "sbmetric.v0", "primary": "packet-macro-exact"}


def test_manifest_hash_commits_final_canonical_bytes_once(tmp_path: Path) -> None:
    artifact = build_freeze_artifact(split_fixture(), metrics_fixture(), output_dir=tmp_path)
    assert artifact.commitment_path.read_text() == f"sha256:{artifact.manifest_hash}\n"
    assert artifact.manifest_hash.encode() not in artifact.manifest_path.read_bytes()
    verify_freeze_artifact(artifact)


def test_freeze_artifacts_are_exclusive_and_tamper_evident(tmp_path: Path) -> None:
    artifact = build_freeze_artifact(split_fixture(), metrics_fixture(), output_dir=tmp_path)
    with pytest.raises(FreezeAlreadyExistsError):
        build_freeze_artifact(split_fixture(), metrics_fixture(), output_dir=tmp_path)
    artifact.manifest_path.write_bytes(artifact.manifest_path.read_bytes() + b" ")
    with pytest.raises(FreezeIntegrityError):
        verify_freeze_artifact(artifact)
