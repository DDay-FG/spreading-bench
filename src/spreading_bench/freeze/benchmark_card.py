from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Literal

import orjson
from pydantic import Field, ValidationError

from spreading_bench.contracts import FrozenRecord


class BenchmarkCardIntegrityError(ValueError):
    """Raised when the card or one of its frozen manifest links does not verify."""


class ManifestReference(FrozenRecord):
    path: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class BenchmarkCardFreezeRecord(FrozenRecord):
    schema_version: Literal["sbbenchmark-card-freeze.v0"]
    benchmark_card_path: Literal["BENCHMARK_CARD.md"]
    benchmark_card_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    manifests: dict[str, ManifestReference]


REQUIRED_MANIFEST_ROLES = frozenset(
    {"split", "metric", "slice", "model_budget", "reward", "test_policy"}
)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _repository_path(root: Path, relative: str) -> Path:
    candidate = Path(relative)
    if candidate.is_absolute():
        raise BenchmarkCardIntegrityError(f"absolute manifest path is prohibited: {relative}")
    resolved = (root / candidate).resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise BenchmarkCardIntegrityError(f"manifest path escapes repository: {relative}")
    return resolved


def verify_frozen_benchmark_card(root: Path) -> BenchmarkCardFreezeRecord:
    commitment_path = root / "data/manifests/benchmark-card-freeze.json"
    try:
        payload = orjson.loads(commitment_path.read_bytes())
        record = BenchmarkCardFreezeRecord.model_validate(payload)
    except (OSError, orjson.JSONDecodeError, ValidationError) as error:
        raise BenchmarkCardIntegrityError(
            "benchmark-card freeze commitment does not verify"
        ) from error
    actual_roles = set(record.manifests)
    if actual_roles != REQUIRED_MANIFEST_ROLES:
        missing = sorted(REQUIRED_MANIFEST_ROLES - actual_roles)
        extra = sorted(actual_roles - REQUIRED_MANIFEST_ROLES)
        raise BenchmarkCardIntegrityError(
            f"benchmark-card manifest roles do not match; missing={missing}; extra={extra}"
        )
    card_path = _repository_path(root, record.benchmark_card_path)
    try:
        card_bytes = card_path.read_bytes()
    except OSError as error:
        raise BenchmarkCardIntegrityError("benchmark card is absent") from error
    if _sha256(card_bytes) != record.benchmark_card_sha256:
        raise BenchmarkCardIntegrityError("benchmark card hash mismatch")
    card_text = card_bytes.decode("utf-8", errors="strict")
    normalized_card = card_text.casefold()
    invalid_state = (
        "**freeze state:** `frozen`" not in normalized_card
        or "unfrozen" in normalized_card
        or "unresolved" in normalized_card
    )
    if invalid_state:
        raise BenchmarkCardIntegrityError("benchmark card does not declare a resolved frozen state")
    for role, reference in record.manifests.items():
        manifest_path = _repository_path(root, reference.path)
        try:
            manifest_bytes = manifest_path.read_bytes()
        except OSError as error:
            raise BenchmarkCardIntegrityError(f"manifest is absent for role {role}") from error
        if _sha256(manifest_bytes) != reference.sha256:
            raise BenchmarkCardIntegrityError(f"manifest hash mismatch for role {role}")
        if reference.path not in card_text or reference.sha256 not in card_text:
            raise BenchmarkCardIntegrityError(f"benchmark card omits the {role} manifest link")
    return record
