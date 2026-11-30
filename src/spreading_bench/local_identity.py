from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import orjson
from pydantic import Field, ValidationError, model_validator

from spreading_bench.contracts import FrozenRecord

CANONICAL_PROJECT_ROOT = Path(
    os.environ.get("SPREADING_BENCH_PROJECT_ROOT", Path(__file__).resolve().parents[2])
).resolve()
TOKEN_DASHBOARD_ROOT = Path(
    os.environ.get("SPREADING_BENCH_TOKEN_DASHBOARD_ROOT", "/opt/spreading-bench/token-dashboard")
)


class LocalIdentityEvidenceError(ValueError):
    """Raised when normalized local project identity evidence does not verify."""


def canonical_json_sha256(value: object) -> str:
    return hashlib.sha256(orjson.dumps(value, option=orjson.OPT_SORT_KEYS)).hexdigest()


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _parse_json(value: bytes, label: str) -> dict[str, Any]:
    try:
        parsed = orjson.loads(value)
    except orjson.JSONDecodeError as error:
        raise ValueError(f"{label} is not valid JSON") from error
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} must be a JSON object")
    return parsed


def _parse_datetime(value: object, label: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"{label} must be an ISO-8601 timestamp") from error
    if parsed.utcoffset() is None:
        raise ValueError(f"{label} must be timezone-aware")
    return parsed


def _require_utc(value: datetime, label: str) -> None:
    if value.utcoffset() != timedelta(0):
        raise ValueError(f"{label} must be UTC")


def _valid_fingerprint(value: str) -> bool:
    return (
        len(value) == 71
        and value.startswith("sha256:")
        and not set(value[7:]) - set("0123456789abcdef")
    )


class TokenDashboardRuntimeIdentity(FrozenRecord):
    root: Path
    host: Literal["127.0.0.1"]
    port: Literal[8080]
    launch_mode: Literal["LaunchAgent"]
    python_version: str = Field(min_length=1)
    implementation: Literal["cpython"]
    runtime_fingerprint: str
    source_fingerprint: str
    stale_runtime: Literal[False]
    database_readable: Literal[True]

    @model_validator(mode="after")
    def runtime_matches_source(self) -> TokenDashboardRuntimeIdentity:
        if self.root != TOKEN_DASHBOARD_ROOT:
            raise ValueError("token-dashboard runtime root does not verify")
        if (
            not _valid_fingerprint(self.runtime_fingerprint)
            or self.runtime_fingerprint != self.source_fingerprint
        ):
            raise ValueError("token-dashboard runtime fingerprints do not verify")
        return self


class TokenDashboardProjectEvidence(FrozenRecord):
    schema_version: Literal["sbtoken-dashboard-project.v0"]
    evidence_id: str = Field(pattern=r"^token-dashboard-project-[0-9]{8}$")
    project_id: str = Field(pattern=r"^proj_[0-9a-f]{32}$")
    slug: Literal["spreading-bench"]
    name: Literal["Spreading Bench"]
    project_root: Path
    health_status: Literal["ok"]
    health_generated_at: datetime
    runtime: TokenDashboardRuntimeIdentity
    observed_at: datetime
    health_response_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    registration_response_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    readback_response_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def normalized_evidence_is_consistent(self) -> TokenDashboardProjectEvidence:
        _require_utc(self.observed_at, "token-dashboard observation time")
        if self.health_generated_at.utcoffset() is None:
            raise ValueError("health generated_at must be timezone-aware")
        if self.health_generated_at > self.observed_at:
            raise ValueError("health generated_at follows the observation time")
        if self.project_root != CANONICAL_PROJECT_ROOT:
            raise ValueError("token-dashboard project canonical root does not verify")
        normalized = self.model_dump(mode="json", exclude={"evidence_sha256"})
        if canonical_json_sha256(normalized) != self.evidence_sha256:
            raise ValueError("token-dashboard normalized evidence hash does not verify")
        return self


class ChronicleProjectRootEvidence(FrozenRecord):
    schema_version: Literal["sbchronicle-project-root.v0"]
    evidence_id: str = Field(pattern=r"^chronicle-project-root-[0-9]{8}$")
    source: Literal["chronicle-summary-and-evidence-packet"]
    packet_id: str = Field(pattern=r"^cep-[0-9a-f]{16}$")
    summary_name: str = Field(pattern=r"^[A-Za-z0-9_.-]+\.md$")
    slug: Literal["spreading-bench"]
    project_root: Path
    observed_root: Path
    observed_at: datetime
    recorder_running: Literal[True]
    summaries_fresh: Literal[True]
    frames_fresh: Literal[True]
    chronicle_status_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    packet_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    summary_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    filesystem_root_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def normalized_evidence_reconciles_root(self) -> ChronicleProjectRootEvidence:
        _require_utc(self.observed_at, "Chronicle observation time")
        if (
            self.project_root != CANONICAL_PROJECT_ROOT
            or self.observed_root != CANONICAL_PROJECT_ROOT
        ):
            raise ValueError("Chronicle observed root does not match the canonical root")
        resolved_root = CANONICAL_PROJECT_ROOT.resolve()
        if resolved_root != CANONICAL_PROJECT_ROOT or not resolved_root.is_dir():
            raise ValueError("canonical project root is unavailable")
        if canonical_json_sha256(resolved_root.as_posix()) != self.filesystem_root_sha256:
            raise ValueError("canonical filesystem root hash does not verify")
        normalized = self.model_dump(mode="json", exclude={"evidence_sha256"})
        if canonical_json_sha256(normalized) != self.evidence_sha256:
            raise ValueError("Chronicle normalized evidence hash does not verify")
        return self


def build_token_dashboard_project_evidence(
    *,
    health_response: bytes,
    registration_response: bytes,
    readback_response: bytes,
    observed_at: datetime,
) -> TokenDashboardProjectEvidence:
    health = _parse_json(health_response, "token-dashboard health response")
    registration = _parse_json(registration_response, "token-dashboard registration response")
    readback = _parse_json(readback_response, "token-dashboard read-back response")
    if health.get("status") != "ok":
        raise ValueError("token-dashboard health status is not ok")
    server = health.get("server")
    source = health.get("source")
    database = health.get("db")
    if (
        not isinstance(server, dict)
        or not isinstance(source, dict)
        or not isinstance(database, dict)
    ):
        raise ValueError("token-dashboard health response lacks runtime identity")
    normalized_keys = ("project_id", "slug", "name", "root")
    registration_identity = tuple(registration.get(key) for key in normalized_keys)
    readback_identity = tuple(readback.get(key) for key in normalized_keys)
    if registration_identity != readback_identity:
        raise ValueError("token-dashboard project read-back does not match registration")
    if (
        registration.get("slug") != "spreading-bench"
        or registration.get("name") != "Spreading Bench"
    ):
        raise ValueError("token-dashboard registered project identity does not verify")
    if Path(str(registration.get("root"))) != CANONICAL_PROJECT_ROOT:
        raise ValueError("token-dashboard project canonical root does not verify")

    runtime = TokenDashboardRuntimeIdentity.model_validate(
        {
            "root": Path(str(server.get("cwd"))),
            "host": server.get("host"),
            "port": server.get("port"),
            "launch_mode": server.get("launch_mode"),
            "python_version": str(server.get("python", "")),
            "implementation": server.get("implementation"),
            "runtime_fingerprint": str(source.get("runtime_fingerprint", "")),
            "source_fingerprint": str(source.get("source_fingerprint", "")),
            "stale_runtime": source.get("stale_runtime"),
            "database_readable": database.get("readable"),
        }
    )
    payload: dict[str, Any] = {
        "schema_version": "sbtoken-dashboard-project.v0",
        "evidence_id": "token-dashboard-project-00000001",
        "project_id": registration.get("project_id"),
        "slug": "spreading-bench",
        "name": "Spreading Bench",
        "project_root": CANONICAL_PROJECT_ROOT,
        "health_status": "ok",
        "health_generated_at": _parse_datetime(health.get("generated_at"), "health generated_at"),
        "runtime": runtime,
        "observed_at": observed_at,
        "health_response_sha256": _sha256(health_response),
        "registration_response_sha256": _sha256(registration_response),
        "readback_response_sha256": _sha256(readback_response),
    }
    payload["evidence_sha256"] = canonical_json_sha256(
        TokenDashboardProjectEvidence.model_construct(
            **payload, evidence_sha256="0" * 64
        ).model_dump(mode="json", exclude={"evidence_sha256"})
    )
    return TokenDashboardProjectEvidence.model_validate(payload)


def build_chronicle_project_root_evidence(
    *,
    chronicle_status_response: bytes,
    packet_response: bytes,
    summary_bytes: bytes,
    summary_name: str,
    observed_at: datetime,
) -> ChronicleProjectRootEvidence:
    status = _parse_json(chronicle_status_response, "Chronicle status response")
    packet = _parse_json(packet_response, "Chronicle packet response")
    summaries = status.get("summaries")
    frames = status.get("frames")
    if status.get("recorder_running") is not True:
        raise ValueError("Chronicle recorder is not running")
    if not isinstance(summaries, dict) or not isinstance(frames, dict):
        raise ValueError("Chronicle status lacks freshness evidence")
    if summaries.get("stale") is not False or frames.get("stale") is not False:
        raise ValueError("Chronicle evidence surface is stale")
    try:
        summary_text = summary_bytes.decode("utf-8")
    except UnicodeError as error:
        raise ValueError("Chronicle summary is not UTF-8") from error
    if (
        "spreading-bench" not in summary_text
        or CANONICAL_PROJECT_ROOT.as_posix() not in summary_text
    ):
        raise ValueError("Chronicle summary does not identify the canonical project root")
    packet_id = packet.get("packet_id")
    if not isinstance(packet_id, str):
        raise ValueError("Chronicle packet ID is absent")
    observations = packet.get("observations")
    if not isinstance(observations, list) or not any(
        isinstance(item, dict)
        and item.get("source_kind") == "chronicle_summary"
        and Path(str(item.get("source_path"))).name == summary_name
        for item in observations
    ):
        raise ValueError("Chronicle packet does not bind the summary evidence")

    payload: dict[str, Any] = {
        "schema_version": "sbchronicle-project-root.v0",
        "evidence_id": "chronicle-project-root-00000001",
        "source": "chronicle-summary-and-evidence-packet",
        "packet_id": packet_id,
        "summary_name": summary_name,
        "slug": "spreading-bench",
        "project_root": CANONICAL_PROJECT_ROOT,
        "observed_root": CANONICAL_PROJECT_ROOT,
        "observed_at": observed_at,
        "recorder_running": True,
        "summaries_fresh": True,
        "frames_fresh": True,
        "chronicle_status_sha256": _sha256(chronicle_status_response),
        "packet_sha256": _sha256(packet_response),
        "summary_sha256": _sha256(summary_bytes),
        "filesystem_root_sha256": canonical_json_sha256(
            CANONICAL_PROJECT_ROOT.resolve().as_posix()
        ),
    }
    payload["evidence_sha256"] = canonical_json_sha256(
        ChronicleProjectRootEvidence.model_construct(
            **payload, evidence_sha256="0" * 64
        ).model_dump(mode="json", exclude={"evidence_sha256"})
    )
    return ChronicleProjectRootEvidence.model_validate(payload)


def validate_token_dashboard_project(root: Path) -> TokenDashboardProjectEvidence:
    path = root / "data/manifests/token-dashboard-project.json"
    try:
        return TokenDashboardProjectEvidence.model_validate(orjson.loads(path.read_bytes()))
    except (OSError, orjson.JSONDecodeError, ValidationError, ValueError) as error:
        raise LocalIdentityEvidenceError(
            f"token-dashboard project evidence does not verify: {error}"
        ) from error


def validate_chronicle_project_root(root: Path) -> ChronicleProjectRootEvidence:
    path = root / "data/manifests/chronicle-project-root.json"
    try:
        return ChronicleProjectRootEvidence.model_validate(orjson.loads(path.read_bytes()))
    except (OSError, orjson.JSONDecodeError, ValidationError, ValueError) as error:
        raise LocalIdentityEvidenceError(
            f"Chronicle project-root evidence does not verify: {error}"
        ) from error
