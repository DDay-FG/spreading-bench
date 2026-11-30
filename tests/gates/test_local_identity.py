from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import orjson
import pytest

from spreading_bench.local_identity import (
    CANONICAL_PROJECT_ROOT,
    TOKEN_DASHBOARD_ROOT,
    LocalIdentityEvidenceError,
    TokenDashboardProjectEvidence,
    build_chronicle_project_root_evidence,
    build_token_dashboard_project_evidence,
    canonical_json_sha256,
    validate_chronicle_project_root,
    validate_token_dashboard_project,
)


def _json_bytes(payload: object) -> bytes:
    return orjson.dumps(payload, option=orjson.OPT_SORT_KEYS)


def _project() -> dict[str, object]:
    return {
        "project_id": "proj_0123456789abcdef0123456789abcdef",
        "slug": "spreading-bench",
        "name": "Spreading Bench",
        "root": CANONICAL_PROJECT_ROOT.as_posix(),
        "repo_remote": None,
        "default_branch": "main",
        "created_at": "2026-07-20T10:45:00Z",
        "updated_at": "2026-07-20T10:45:00Z",
    }


def _health() -> dict[str, object]:
    fingerprint = "sha256:" + "a" * 64
    return {
        "status": "ok",
        "generated_at": "2026-07-20T10:45:00Z",
        "server": {
            "pid": 123,
            "cwd": TOKEN_DASHBOARD_ROOT.as_posix(),
            "host": "127.0.0.1",
            "port": 8080,
            "uptime_seconds": 120,
            "python": "3.14.5",
            "implementation": "cpython",
            "launch_mode": "LaunchAgent",
        },
        "source": {
            "dirty": False,
            "dirty_files": ["private-local-detail"],
            "runtime_fingerprint": fingerprint,
            "source_fingerprint": fingerprint,
            "stale_runtime": False,
        },
        "db": {
            "path": "/var/lib/local/token-dashboard.db",
            "readable": True,
        },
    }


def _token_evidence() -> TokenDashboardProjectEvidence:
    project = _json_bytes(_project())
    return build_token_dashboard_project_evidence(
        health_response=_json_bytes(_health()),
        registration_response=project,
        readback_response=project,
        observed_at=datetime(2026, 7, 20, 10, 45, 1, tzinfo=UTC),
    )


def _write_manifest(root: Path, name: str, payload: dict[str, object]) -> None:
    path = root / f"data/manifests/{name}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(orjson.dumps(payload, option=orjson.OPT_SORT_KEYS) + b"\n")


def test_live_project_responses_build_minimum_self_verifying_evidence(tmp_path: Path) -> None:
    evidence = _token_evidence()
    payload = evidence.model_dump(mode="json")
    _write_manifest(tmp_path, "token-dashboard-project.json", payload)

    validated = validate_token_dashboard_project(tmp_path)

    assert validated.project_id == "proj_0123456789abcdef0123456789abcdef"
    assert validated.project_root == CANONICAL_PROJECT_ROOT
    assert validated.evidence_sha256 == canonical_json_sha256(
        {key: value for key, value in payload.items() if key != "evidence_sha256"}
    )


def test_checked_in_token_evidence_excludes_raw_local_telemetry() -> None:
    payload = _token_evidence().model_dump(mode="json")
    serialized = orjson.dumps(payload).decode()

    for prohibited in (
        "health_payload",
        "registration_payload",
        "readback_payload",
        "token-dashboard.db",
        "private-local-detail",
        "uptime_seconds",
        '"pid"',
        "action_token",
    ):
        assert prohibited not in serialized


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("project_root", "/tmp/fabricated", "canonical root"),
        ("health_status", "warn", "health_status"),
        ("project_id", "placeholder", "project_id"),
    ],
)
def test_fabricated_normalized_token_evidence_is_rejected(
    tmp_path: Path,
    field: str,
    value: object,
    message: str,
) -> None:
    payload = _token_evidence().model_dump(mode="json")
    payload[field] = value
    payload["evidence_sha256"] = canonical_json_sha256(
        {key: content for key, content in payload.items() if key != "evidence_sha256"}
    )
    _write_manifest(tmp_path, "token-dashboard-project.json", payload)

    with pytest.raises(LocalIdentityEvidenceError, match=message):
        validate_token_dashboard_project(tmp_path)


def test_token_evidence_rejects_tampered_normalized_hash() -> None:
    payload = _token_evidence().model_dump(mode="json")
    payload["evidence_sha256"] = "f" * 64

    with pytest.raises(ValueError, match="normalized evidence hash"):
        TokenDashboardProjectEvidence.model_validate(payload)


def _chronicle_inputs(*, stale: bool = False) -> tuple[bytes, bytes, bytes, str]:
    summary_name = "2026-07-20T10-31-00-JiLG-10min-memory-summary.md"
    summary = (
        "Active project `spreading-bench` at "
        f"`{CANONICAL_PROJECT_ROOT.as_posix()}`.\n"
    ).encode()
    packet = _json_bytes(
        {
            "schema": "chronicle.evidence_packet.v1",
            "packet_id": "cep-0123456789abcdef",
            "observations": [
                {
                    "evidence_id": "ev-0123456789ab",
                    "source_kind": "chronicle_summary",
                    "source_path": f"/private/chronicle/{summary_name}",
                }
            ],
        }
    )
    status = _json_bytes(
        {
            "recorder_running": True,
            "process_count": 1,
            "summaries": {"stale": stale},
            "frames": {"stale": False},
        }
    )
    return status, packet, summary, summary_name


def _chronicle_evidence(*, stale: bool = False):
    status, packet, summary, name = _chronicle_inputs(stale=stale)
    return build_chronicle_project_root_evidence(
        chronicle_status_response=status,
        packet_response=packet,
        summary_bytes=summary,
        summary_name=name,
        observed_at=datetime(2026, 7, 20, 10, 46, 1, tzinfo=UTC),
    )


def test_chronicle_packet_reconciles_root_without_raw_local_telemetry(tmp_path: Path) -> None:
    evidence = _chronicle_evidence()
    payload = evidence.model_dump(mode="json")
    _write_manifest(tmp_path, "chronicle-project-root.json", payload)

    validated = validate_chronicle_project_root(tmp_path)
    serialized = orjson.dumps(payload).decode()

    assert validated.observed_root == CANONICAL_PROJECT_ROOT
    assert validated.packet_id == "cep-0123456789abcdef"
    assert "/private/chronicle" not in serialized
    assert "process_count" not in serialized


def test_chronicle_stale_status_is_not_verified() -> None:
    with pytest.raises(ValueError, match="stale"):
        _chronicle_evidence(stale=True)


def test_chronicle_packet_must_bind_summary() -> None:
    status, packet, summary, name = _chronicle_inputs()
    packet_payload = orjson.loads(packet)
    packet_payload["observations"] = []

    with pytest.raises(ValueError, match="bind the summary"):
        build_chronicle_project_root_evidence(
            chronicle_status_response=status,
            packet_response=_json_bytes(packet_payload),
            summary_bytes=summary,
            summary_name=name,
            observed_at=datetime(2026, 7, 20, 10, 46, 1, tzinfo=UTC),
        )
