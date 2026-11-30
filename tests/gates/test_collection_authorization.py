from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import orjson
import pytest
import yaml
from pydantic import ValidationError

from spreading_bench.authorization import (
    APPROVAL_SOURCE,
    APPROVED_ACTIONS,
    APPROVED_REPOSITORY_COMMIT,
    APPROVER,
    BLOCKED_ACTIONS,
    DECISION_SHA256,
    DECISION_TEXT,
    CollectionAuthorizationEvidenceError,
    CollectionAuthorizationRecord,
    validate_collection_authorization,
)
from spreading_bench.ledger import append_jsonl


def _record(**updates: object) -> CollectionAuthorizationRecord:
    payload: dict[str, object] = {
        "schema_version": "sbcollection-authorization.v0",
        "authorization_id": "collection-authorization-00000001",
        "decision_text": DECISION_TEXT,
        "decision_sha256": DECISION_SHA256,
        "approval_source": APPROVAL_SOURCE,
        "approver": APPROVER,
        "recorded_at": datetime(2026, 7, 20, 10, 30, tzinfo=UTC),
        "repository_commit": APPROVED_REPOSITORY_COMMIT,
        "authorized_actions": APPROVED_ACTIONS,
        "blocked_actions": BLOCKED_ACTIONS,
    }
    payload.update(updates)
    return CollectionAuthorizationRecord.model_validate(payload)


def _write_policy(root: Path, *, collection: str, execution_gate: str) -> Path:
    path = root / "configs/project.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "sbproject.v0",
                "project_slug": "spreading-bench",
                "project_root": root.as_posix(),
                "execution_gate": execution_gate,
                "external_actions": {
                    "collection": collection,
                    "remote_creation": "blocked",
                    "push": "blocked",
                    "model_execution": "blocked",
                    "freeze_timestamp_submission": "blocked",
                    "publication": "blocked",
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return path


def _append_record(root: Path, record: CollectionAuthorizationRecord | None = None) -> Path:
    path = root / "data/manifests/collection-authorizations.jsonl"
    append_jsonl(path, record or _record())
    return path


def test_binding_decision_hash_is_exact() -> None:
    assert DECISION_TEXT == (
        "I have reviewed and approved the collection authorization package entirely."
    )
    assert hashlib.sha256(DECISION_TEXT.encode()).hexdigest() == DECISION_SHA256


def test_valid_record_and_narrow_policy_satisfy_authorization(tmp_path: Path) -> None:
    _write_policy(tmp_path, collection="approved", execution_gate="collection-approved")
    ledger = _append_record(tmp_path)

    evidence = validate_collection_authorization(tmp_path)

    assert evidence.record.authorization_id == "collection-authorization-00000001"
    assert evidence.paths == (ledger, tmp_path / "configs/project.yaml")
    assert evidence.ledger_hash == orjson.loads(ledger.read_bytes())["record_hash"]


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"decision_text": "Approved."}, "decision text"),
        ({"decision_sha256": "f" * 64}, "decision hash"),
        ({"approval_source": "local-note"}, "approval source"),
        ({"approver": "Unknown"}, "approver"),
        ({"repository_commit": "a" * 40}, "repository commit"),
        ({"authorized_actions": APPROVED_ACTIONS[:-1]}, "authorized actions"),
        ({"blocked_actions": BLOCKED_ACTIONS[:-1]}, "blocked actions"),
    ],
)
def test_semantically_altered_record_is_rejected(
    tmp_path: Path,
    updates: dict[str, object],
    message: str,
) -> None:
    _write_policy(tmp_path, collection="approved", execution_gate="collection-approved")
    _append_record(tmp_path, _record(**updates))

    with pytest.raises(CollectionAuthorizationEvidenceError, match=message):
        validate_collection_authorization(tmp_path)


def test_synthesized_signature_is_rejected() -> None:
    payload = _record().model_dump(mode="json")
    payload["signature"] = "synthetic"

    with pytest.raises(ValidationError, match="signature"):
        CollectionAuthorizationRecord.model_validate(payload)


def test_non_utc_record_time_is_rejected(tmp_path: Path) -> None:
    _write_policy(tmp_path, collection="approved", execution_gate="collection-approved")
    _append_record(
        tmp_path,
        _record(recorded_at=datetime.fromisoformat("2026-07-20T04:30:00-06:00")),
    )

    with pytest.raises(CollectionAuthorizationEvidenceError, match="UTC"):
        validate_collection_authorization(tmp_path)


def test_broken_authorization_chain_is_rejected(tmp_path: Path) -> None:
    _write_policy(tmp_path, collection="approved", execution_gate="collection-approved")
    ledger = _append_record(tmp_path)
    envelope = orjson.loads(ledger.read_bytes())
    envelope["payload"]["approver"] = "tampered"
    ledger.write_bytes(orjson.dumps(envelope, option=orjson.OPT_SORT_KEYS) + b"\n")

    with pytest.raises(CollectionAuthorizationEvidenceError, match="ledger"):
        validate_collection_authorization(tmp_path)


def test_policy_without_durable_record_is_rejected(tmp_path: Path) -> None:
    _write_policy(tmp_path, collection="approved", execution_gate="collection-approved")

    with pytest.raises(CollectionAuthorizationEvidenceError, match="record"):
        validate_collection_authorization(tmp_path)


@pytest.mark.parametrize(
    ("collection", "execution_gate"),
    [
        ("blocked", "collection-approved"),
        ("approved", "control-plane-only"),
        ("approved", "full-execution-approved"),
    ],
)
def test_record_cannot_override_blocked_or_broadened_policy(
    tmp_path: Path,
    collection: str,
    execution_gate: str,
) -> None:
    _write_policy(tmp_path, collection=collection, execution_gate=execution_gate)
    _append_record(tmp_path)

    with pytest.raises(CollectionAuthorizationEvidenceError, match="execution policy"):
        validate_collection_authorization(tmp_path)


@pytest.mark.parametrize(
    "action",
    [
        "remote_creation",
        "push",
        "model_execution",
        "freeze_timestamp_submission",
        "publication",
    ],
)
def test_unapproved_external_action_must_remain_blocked(tmp_path: Path, action: str) -> None:
    policy = _write_policy(tmp_path, collection="approved", execution_gate="collection-approved")
    payload = yaml.safe_load(policy.read_text(encoding="utf-8"))
    payload["external_actions"][action] = "approved"
    policy.write_text(yaml.safe_dump(payload, sort_keys=True), encoding="utf-8")
    _append_record(tmp_path)

    with pytest.raises(CollectionAuthorizationEvidenceError, match=action.replace("_", " ")):
        validate_collection_authorization(tmp_path)
