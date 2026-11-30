from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Literal, cast

import orjson
import yaml

from spreading_bench.contracts import FrozenRecord


class ClaimsEvidenceError(ValueError):
    """Raised when publication prose lacks matching machine evidence."""


class ProhibitedClaimError(ClaimsEvidenceError):
    """Raised when release prose crosses the permanent claim boundary."""


class ClaimsGateReport(FrozenRecord):
    status: Literal["passed"]
    claim_count: int
    result_count: int
    evidence_hashes: tuple[str, ...]


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _default_denylist_path() -> Path:
    return Path(__file__).resolve().parents[3] / "configs/cleanroom-denylist.yaml"


def _normalize_phrase(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.casefold()).strip()


def _load_prohibited_aliases(root: Path) -> tuple[str, ...]:
    candidates = (root / "configs/cleanroom-denylist.yaml", _default_denylist_path())
    for denylist_path in candidates:
        if not denylist_path.is_file():
            continue
        try:
            payload = yaml.safe_load(denylist_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(payload, dict) and isinstance(payload.get("aliases"), list):
            aliases = tuple(
                str(alias).strip() for alias in payload["aliases"] if str(alias).strip()
            )
            if aliases:
                return aliases
    return ()


def _prohibited_claim(text: str, prohibited_aliases: tuple[str, ...]) -> bool:
    normalized = _normalize_phrase(text)
    normalized_aliases = tuple(_normalize_phrase(alias) for alias in prohibited_aliases)
    if not any(alias and alias in normalized for alias in normalized_aliases):
        return False
    claim_terms = ("independent", "reproduction", "equivalent", "clean room")
    return any(term in normalized for term in claim_terms)


def _load_result(results_root: Path, result_id: str) -> tuple[dict[str, Any], str]:
    path = results_root / f"{result_id}.json"
    if not path.is_file():
        raise ClaimsEvidenceError(f"missing result: {result_id}")
    value = path.read_bytes()
    try:
        payload = orjson.loads(value)
    except orjson.JSONDecodeError as error:
        raise ClaimsEvidenceError(f"invalid result JSON: {result_id}") from error
    if not isinstance(payload, dict):
        raise ClaimsEvidenceError(f"result must be an object: {result_id}")
    return payload, _sha256(value)


def _require_incident_disclosure(root: Path) -> None:
    required = (root / "DATASHEET.md", root / "paper/sections/limitations.md")
    missing = [path for path in required if not path.is_file() or "CR-0001" not in path.read_text()]
    if missing:
        raise ClaimsEvidenceError("release candidate lacks the required CR-0001 disclosure")


def check_claims_match_results(claims_path: Path, results_root: Path) -> ClaimsGateReport:
    root = claims_path.parent.parent
    _require_incident_disclosure(root)
    private_test_paths = [
        path
        for path in root.rglob("*")
        if "private" in path.name.casefold() and "test" in path.name.casefold()
    ]
    if private_test_paths:
        raise ClaimsEvidenceError("private-test material is present in the release candidate")
    try:
        payload = yaml.safe_load(claims_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ClaimsEvidenceError("claims manifest cannot be loaded") from error
    if not isinstance(payload, dict) or not isinstance(payload.get("claims"), list):
        raise ClaimsEvidenceError("claims manifest has no claims list")
    claims = payload["claims"]
    if not claims:
        raise ClaimsEvidenceError("claims manifest is empty")

    prohibited_aliases = _load_prohibited_aliases(root)
    evidence_hashes: list[str] = []
    seen_results: set[str] = set()
    for claim in claims:
        if not isinstance(claim, dict):
            raise ClaimsEvidenceError("claim entry must be an object")
        exact_prose = str(claim.get("exact_prose", ""))
        if _prohibited_claim(exact_prose, prohibited_aliases):
            raise ProhibitedClaimError("claim implies a permanently voided reproduction boundary")
        result_ids = claim.get("result_ids")
        result_hashes = claim.get("result_hashes")
        invalid_result_links = (
            not isinstance(result_ids, list)
            or not result_ids
            or not isinstance(result_hashes, dict)
        )
        if invalid_result_links:
            raise ClaimsEvidenceError("claim must name result IDs and hashes")
        result_id_values = cast(list[Any], result_ids)
        result_hash_values = cast(dict[str, Any], result_hashes)
        values: list[float] = []
        for result_id_value in result_id_values:
            result_id = str(result_id_value)
            result, actual_hash = _load_result(results_root, result_id)
            if result_hash_values.get(result_id) != actual_hash:
                raise ClaimsEvidenceError(f"result hash mismatch: {result_id}")
            if result.get("metric") != claim.get("metric"):
                raise ClaimsEvidenceError(f"metric mismatch: {result_id}")
            if result.get("slice") != claim.get("slice"):
                raise ClaimsEvidenceError(f"slice mismatch: {result_id}")
            if result.get("commit_sha") != claim.get("commit_sha"):
                raise ClaimsEvidenceError(f"commit mismatch: {result_id}")
            if result.get("cutoff_stratum") != "post-cutoff":
                raise ClaimsEvidenceError(f"diagnostic cutoff stratum: {result_id}")
            if result.get("label_layer") != "gold":
                raise ClaimsEvidenceError(f"diagnostic label layer: {result_id}")
            values.append(float(result["value"]))
            evidence_hashes.append(actual_hash)
            seen_results.add(result_id)
        if "displayed_value" not in claim:
            raise ClaimsEvidenceError(f"displayed value is missing: {claim.get('claim_id')}")
        displayed = float(claim["displayed_value"])
        recomputed = sum(values) / len(values)
        if abs(displayed - recomputed) > 1e-12:
            raise ClaimsEvidenceError(f"displayed value mismatch: {claim.get('claim_id')}")
    return ClaimsGateReport(
        status="passed",
        claim_count=len(claims),
        result_count=len(seen_results),
        evidence_hashes=tuple(evidence_hashes),
    )
