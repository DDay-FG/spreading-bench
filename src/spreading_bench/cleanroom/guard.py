from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from spreading_bench.contracts import VoidRecord
from spreading_bench.ledger import append_jsonl, replay_and_verify


class ProhibitedReferenceError(PermissionError):
    """Raised before a prohibited cache or network access."""


class UnknownSourceError(PermissionError):
    """Raised when an adapter has no registered source policy."""


class SourcePolicyError(PermissionError):
    """Raised when a registered source URL violates its policy."""


@dataclass(frozen=True)
class RepositoryScanReport:
    files_scanned: int
    violation_count: int
    denylist_sha256: str


REGISTERED_SOURCE_HOSTS = {
    "sec-edgar": ("sec.gov",),
    "companies-house": ("companieshouse.gov.uk", "gov.uk"),
    "fmp": ("financialmodelingprep.com",),
    "huggingface-approved": ("huggingface.co",),
    "kaggle-approved": ("kaggle.com",),
}


def _default_denylist_path() -> Path:
    return Path(__file__).resolve().parents[3] / "configs/cleanroom-denylist.yaml"


_INCIDENT_DOCUMENT_CARVEOUTS = {
    "CLEANROOM.md",
    "docs/superpowers/specs/2026-07-17-spreading-bench-real-data-first-design.md",
    "docs/superpowers/plans/2026-07-17-spreading-bench-v2-gate-controls.md",
}
_SCAN_SKIP_PARTS = {
    ".git",
    ".hypothesis",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
}
_URL_PATTERN = re.compile(r"https?://[^\s<>()\]}`\"']+", re.IGNORECASE)


def _policy_values(payload: dict[str, Any], key: str) -> tuple[str, ...]:
    values = payload.get(key)
    if not isinstance(values, list) or not values:
        raise ProhibitedReferenceError(f"canonical clean-room denylist has no {key}")
    normalized = tuple(str(value).strip().casefold() for value in values)
    if any(not value for value in normalized):
        raise ProhibitedReferenceError(f"canonical clean-room denylist has an empty {key} entry")
    return normalized


def _load_scan_policy(root: Path) -> tuple[Path, tuple[str, ...], str]:
    denylist_path = root / "configs/cleanroom-denylist.yaml"
    project_path = root / "configs/project.yaml"
    try:
        denylist_bytes = denylist_path.read_bytes()
        denylist = yaml.safe_load(denylist_bytes)
        project = yaml.safe_load(project_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        raise ProhibitedReferenceError("clean-room scan policy cannot be loaded") from error
    if not isinstance(denylist, dict) or not isinstance(project, dict):
        raise ProhibitedReferenceError("clean-room scan policy must contain mappings")
    aliases = _policy_values(denylist, "aliases")
    path_fragments = _policy_values(denylist, "path_fragments")
    denylist_hash = hashlib.sha256(denylist_bytes).hexdigest()
    if project.get("cleanroom_denylist_sha256") != denylist_hash:
        raise ProhibitedReferenceError("canonical clean-room denylist hash is not pinned")
    return denylist_path, tuple(dict.fromkeys((*aliases, *path_fragments))), denylist_hash


def _contains_prohibited_reference(value: str, tokens: tuple[str, ...]) -> bool:
    normalized = value.casefold()
    return any(token in normalized for token in tokens)


def scan_repository(root: Path) -> RepositoryScanReport:
    """Fail closed when repository material crosses the canonical denylist boundary."""

    resolved_root = root.resolve()
    denylist_path, tokens, denylist_hash = _load_scan_policy(resolved_root)
    violations: list[str] = []
    files_scanned = 0
    for path in sorted(resolved_root.rglob("*")):
        relative = path.relative_to(resolved_root).as_posix()
        if any(part in _SCAN_SKIP_PARTS for part in Path(relative).parts):
            continue
        if path.is_symlink():
            violations.append(f"{relative}: symlinked repository material is prohibited")
            continue
        if not path.is_file():
            continue
        files_scanned += 1
        if path == denylist_path:
            continue
        if _contains_prohibited_reference(relative, tokens):
            violations.append(f"{relative}: prohibited reference in path")
            continue
        try:
            value = path.read_bytes().decode("utf-8", errors="ignore")
        except OSError as error:
            raise ProhibitedReferenceError(f"clean-room scan cannot read {relative}") from error
        if relative in _INCIDENT_DOCUMENT_CARVEOUTS:
            prohibited_urls = [
                url
                for url in _URL_PATTERN.findall(value)
                if _contains_prohibited_reference(url, tokens)
            ]
            if prohibited_urls:
                violations.append(f"{relative}: outbound prohibited URL in incident document")
            continue
        if _contains_prohibited_reference(value, tokens):
            violations.append(f"{relative}: prohibited reference in content")
    if violations:
        joined = "; ".join(violations)
        raise ProhibitedReferenceError(f"repository clean-room scan failed: {joined}")
    return RepositoryScanReport(
        files_scanned=files_scanned,
        violation_count=0,
        denylist_sha256=denylist_hash,
    )


class CleanroomGuard:
    def __init__(self, status_ledger: Path, denylist_path: Path | None = None) -> None:
        self.status_ledger = status_ledger
        path = denylist_path or _default_denylist_path()
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        self.aliases = tuple(str(value).casefold() for value in payload["aliases"])
        self.path_fragments = tuple(str(value).casefold() for value in payload["path_fragments"])

    @property
    def independent_reproduction_status(self) -> str:
        state = replay_and_verify(self.status_ledger)
        statuses = {
            payload.get("independent_reproduction_status")
            for payload in state.payloads
            if payload.get("incident_id") == "CR-0001"
        }
        return "void" if "void" in statuses else "unknown"

    def authorize_url(self, source_id: str, url: str, material_type: str) -> None:
        del material_type
        normalized_source = source_id.casefold()
        normalized_url = url.casefold()
        if normalized_source in self.aliases or any(
            token in normalized_url for token in (*self.aliases, *self.path_fragments)
        ):
            raise ProhibitedReferenceError("request rejected by the canonical clean-room denylist")
        allowed_hosts = REGISTERED_SOURCE_HOSTS.get(normalized_source)
        if allowed_hosts is None:
            raise UnknownSourceError(f"unregistered source ID: {source_id}")
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").casefold()
        if parsed.scheme != "https" or not any(
            hostname == host or hostname.endswith(f".{host}") for host in allowed_hosts
        ):
            raise SourcePolicyError(f"URL is outside the registered policy for {source_id}")


def write_void_status(path: Path, incident_id: str) -> Path:
    record = VoidRecord(
        status_id=f"void-{incident_id.casefold()}",
        incident_id=incident_id,
        recorded_at=datetime.now(UTC),
    )
    append_jsonl(path, record)
    return path


def record_permanent_void(path: Path, incident_id: str) -> str:
    """Append a permanent void record and return its ledger hash."""

    record = VoidRecord(
        status_id=f"void-{incident_id.casefold()}",
        incident_id=incident_id,
        recorded_at=datetime.now(UTC),
    )
    return append_jsonl(path, record)
