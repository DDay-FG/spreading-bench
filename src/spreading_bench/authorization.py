from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field, ValidationError

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import LedgerIntegrityError, replay_and_verify

DECISION_TEXT = "I have reviewed and approved the collection authorization package entirely."
DECISION_SHA256 = "9243a03b2b716498e01704af171b3ae8cdda6608d8262c11bb4a468dafd71559"
APPROVAL_SOURCE = "codex-user-message"
APPROVER = "Darrell J. Day"
APPROVED_REPOSITORY_COMMIT = "2654ff5856d005b6bf784ad5a945dfd82092e5d7"

APPROVED_ACTIONS = (
    "local-code-test-documentation-manifest-configuration-changes",
    "local-commits",
    "isolated-branch-and-worktree",
    "token-dashboard-registration",
    "chronicle-project-root-reconciliation",
    "measured-build-telemetry",
    "local-sec-contact-configuration",
    "approved-source-network-retrieval",
    "phase-1-sacrificial-pilot-collection",
)

BLOCKED_ACTIONS = (
    "remote-creation",
    "push",
    "publication",
    "external-sharing",
    "freeze-timestamp-submission",
    "model-execution",
    "model-download",
    "checkpoint-download",
    "checkpoint-upload",
    "private-test-holdback-change",
    "outside-collection-and-phase-1-source-scope",
    "delegation-or-subagents",
)

POLICY_ACTIONS_REMAINING_BLOCKED = (
    "remote_creation",
    "push",
    "model_execution",
    "freeze_timestamp_submission",
    "publication",
)


class CollectionAuthorizationEvidenceError(ValueError):
    """Raised when durable approval and current execution policy do not both verify."""


class CollectionAuthorizationRecord(FrozenRecord):
    schema_version: Literal["sbcollection-authorization.v0"]
    authorization_id: str = Field(pattern=r"^collection-authorization-[0-9]{8}$")
    decision_text: str = Field(min_length=1)
    decision_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approval_source: str = Field(min_length=1)
    approver: str = Field(min_length=1)
    recorded_at: datetime
    repository_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    authorized_actions: tuple[str, ...]
    blocked_actions: tuple[str, ...]


class CollectionAuthorizationEvidence(FrozenRecord):
    record: CollectionAuthorizationRecord
    paths: tuple[Path, Path]
    ledger_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def _require_equal(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise CollectionAuthorizationEvidenceError(
            f"collection authorization {label} does not verify"
        )


def _load_record(path: Path) -> tuple[CollectionAuthorizationRecord, str]:
    try:
        state = replay_and_verify(path)
    except (OSError, LedgerIntegrityError, ValueError) as error:
        raise CollectionAuthorizationEvidenceError(
            "collection authorization ledger does not verify"
        ) from error
    if state.record_count == 0:
        raise CollectionAuthorizationEvidenceError(
            "durable collection authorization record is absent"
        )
    try:
        records = tuple(
            CollectionAuthorizationRecord.model_validate(value) for value in state.payloads
        )
    except ValidationError as error:
        raise CollectionAuthorizationEvidenceError(
            "collection authorization record schema does not verify"
        ) from error
    return records[-1], state.last_hash


def _validate_record(record: CollectionAuthorizationRecord) -> None:
    _require_equal(record.decision_text, DECISION_TEXT, "decision text")
    _require_equal(
        hashlib.sha256(record.decision_text.encode("utf-8")).hexdigest(),
        record.decision_sha256,
        "decision hash",
    )
    _require_equal(record.decision_sha256, DECISION_SHA256, "decision hash")
    _require_equal(record.approval_source, APPROVAL_SOURCE, "approval source")
    _require_equal(record.approver, APPROVER, "approver")
    _require_equal(record.repository_commit, APPROVED_REPOSITORY_COMMIT, "repository commit")
    _require_equal(record.authorized_actions, APPROVED_ACTIONS, "authorized actions")
    _require_equal(record.blocked_actions, BLOCKED_ACTIONS, "blocked actions")
    recorded_at = record.recorded_at
    if (
        not hasattr(recorded_at, "utcoffset")
        or recorded_at.utcoffset() != timedelta(0)
    ):
        raise CollectionAuthorizationEvidenceError(
            "collection authorization record time must be UTC"
        )


def _validate_policy(path: Path) -> None:
    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        external_actions = payload["external_actions"]
    except (OSError, KeyError, TypeError, yaml.YAMLError) as error:
        raise CollectionAuthorizationEvidenceError(
            "collection execution policy does not verify"
        ) from error
    if (
        payload.get("execution_gate") != "collection-approved"
        or external_actions.get("collection") != "approved"
    ):
        raise CollectionAuthorizationEvidenceError(
            "collection execution policy does not match the durable approval"
        )
    for action in POLICY_ACTIONS_REMAINING_BLOCKED:
        if external_actions.get(action) != "blocked":
            label = action.replace("_", " ")
            raise CollectionAuthorizationEvidenceError(
                f"collection execution policy must keep {label} blocked"
            )


def validate_collection_authorization(root: Path) -> CollectionAuthorizationEvidence:
    ledger_path = root / "data/manifests/collection-authorizations.jsonl"
    policy_path = root / "configs/project.yaml"
    record, ledger_hash = _load_record(ledger_path)
    _validate_record(record)
    _validate_policy(policy_path)
    return CollectionAuthorizationEvidence(
        record=record,
        paths=(ledger_path, policy_path),
        ledger_hash=ledger_hash,
    )
