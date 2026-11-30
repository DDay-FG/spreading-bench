import hashlib
from pathlib import Path

import orjson
import pytest
import yaml
from pydantic import ValidationError

from spreading_bench.contracts import ArtifactIdentity, GateRecord


def test_identity_requires_explicit_versions() -> None:
    identity = ArtifactIdentity(
        artifact_id="packet-00000001",
        schema_version="sbpacket.v0",
        packet_version="sbpacket.v0",
        taxonomy_version="sbtax.v0",
        benchmark_version="spreading-bench.v2",
    )
    assert identity.taxonomy_version == "sbtax.v0"


def test_identity_rejects_missing_or_malformed_versions() -> None:
    with pytest.raises(ValidationError):
        ArtifactIdentity(
            artifact_id="packet-1",
            schema_version="sbpacket.v0",
            packet_version="sbpacket.v0",
            taxonomy_version="taxonomy-zero",
            benchmark_version="spreading-bench.v2",
        )


def test_gate_record_is_frozen_and_hashes_are_valid() -> None:
    record = GateRecord(
        gate_id="gate-00000001",
        phase="collection",
        status="blocked",
        evidence_hashes=("a" * 64,),
        recorded_at="2026-07-18T00:00:00Z",
    )
    with pytest.raises(ValidationError):
        record.status = "passed"  # type: ignore[misc]


def test_project_config_defaults_to_fail_closed_control_plane() -> None:
    root = Path(__file__).resolve().parents[2]
    payload = yaml.safe_load((root / "configs/project.yaml").read_text(encoding="utf-8"))
    assert payload["project_slug"] == "spreading-bench"
    assert payload["project_root"] == "."
    assert payload["execution_gate"] == "control-plane-only"
    assert payload["external_actions"] == {
        "collection": "blocked",
        "remote_creation": "blocked",
        "push": "blocked",
        "model_execution": "blocked",
        "freeze_timestamp_submission": "blocked",
        "publication": "blocked",
    }
    assert payload["taxonomy_version"] == "sbtax.v0"
    assert len(payload["cleanroom_denylist_sha256"]) == 64


def test_ratification_record_hash_is_self_verifying(tmp_path: Path) -> None:
    record = {
        "approved_commit_sha": "15255f71899db081d31e7bb79254f38f6600be0b",
        "scope": {"authorized": ["local-control-plane-implementation"]},
        "status": "passed",
        "task_0_closure_commit_sha": "15255f71899db081d31e7bb79254f38f6600be0b",
    }
    canonical = orjson.dumps(record, option=orjson.OPT_SORT_KEYS) + b"\n"
    stored_hash = hashlib.sha256(canonical).hexdigest()
    path = tmp_path / "spec-plan-ratification.jsonl"
    path.write_bytes(
        orjson.dumps({**record, "record_hash": stored_hash}, option=orjson.OPT_SORT_KEYS) + b"\n"
    )
    loaded = orjson.loads(path.read_bytes())
    loaded_hash = loaded.pop("record_hash")
    recomputed = hashlib.sha256(
        orjson.dumps(loaded, option=orjson.OPT_SORT_KEYS) + b"\n"
    ).hexdigest()
    assert loaded_hash == recomputed
    assert loaded["approved_commit_sha"] == loaded["task_0_closure_commit_sha"]


def test_contributor_attestation_chain_is_self_verifying(tmp_path: Path) -> None:
    path = tmp_path / "contributor-attestations.jsonl"
    parent = "0" * 64
    lines: list[bytes] = []
    for index in range(1, 4):
        body = {
            "attestation_id": f"attestation-{index:08d}",
            "parent_hash": parent,
            "statement_sha256": hashlib.sha256(f"statement-{index}".encode()).hexdigest(),
        }
        record_hash = hashlib.sha256(orjson.dumps(body, option=orjson.OPT_SORT_KEYS)).hexdigest()
        lines.append(
            orjson.dumps({**body, "record_hash": record_hash}, option=orjson.OPT_SORT_KEYS)
        )
        parent = record_hash
    path.write_bytes(b"\n".join(lines) + b"\n")

    verified_parent = "0" * 64
    records = path.read_bytes().splitlines()
    assert len(records) == 3
    for line in records:
        record = orjson.loads(line)
        assert record["parent_hash"] == verified_parent
        stored_hash = record.pop("record_hash")
        actual_hash = hashlib.sha256(orjson.dumps(record, option=orjson.OPT_SORT_KEYS)).hexdigest()
        assert actual_hash == stored_hash
        verified_parent = stored_hash
