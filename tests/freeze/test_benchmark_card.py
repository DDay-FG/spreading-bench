import hashlib
from pathlib import Path

import orjson
import pytest

from spreading_bench.freeze.benchmark_card import (
    BenchmarkCardIntegrityError,
    verify_frozen_benchmark_card,
)

REQUIRED_ROLES = ("split", "metric", "slice", "model_budget", "reward", "test_policy")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write_frozen_card_fixture(root: Path) -> None:
    manifests_root = root / "data/manifests"
    manifests_root.mkdir(parents=True)
    references: dict[str, dict[str, str]] = {}
    rows: list[str] = []
    for role in REQUIRED_ROLES:
        relative = f"data/manifests/{role}.json"
        value = orjson.dumps(
            {"schema_version": f"sb{role.replace('_', '-')}.v0", "state": "frozen"},
            option=orjson.OPT_SORT_KEYS,
        ) + b"\n"
        (root / relative).write_bytes(value)
        value_hash = _sha256(value)
        references[role] = {"path": relative, "sha256": value_hash}
        rows.append(f"| {role} | `{relative}` | `{value_hash}` |")
    card_bytes = (
        "# Frozen Benchmark Card\n\n"
        "**Freeze state:** `frozen`\n\n"
        "**Content hash record:** `data/manifests/benchmark-card-freeze.json`\n\n"
        "| Role | Manifest | SHA-256 |\n"
        "| --- | --- | --- |\n"
        + "\n".join(rows)
        + "\n"
    ).encode()
    (root / "BENCHMARK_CARD.md").write_bytes(card_bytes)
    commitment = {
        "schema_version": "sbbenchmark-card-freeze.v0",
        "benchmark_card_path": "BENCHMARK_CARD.md",
        "benchmark_card_sha256": _sha256(card_bytes),
        "manifests": references,
    }
    (manifests_root / "benchmark-card-freeze.json").write_bytes(
        orjson.dumps(commitment, option=orjson.OPT_SORT_KEYS) + b"\n"
    )


def test_frozen_card_verifies_its_bytes_and_all_manifest_links(tmp_path: Path) -> None:
    write_frozen_card_fixture(tmp_path)

    record = verify_frozen_benchmark_card(tmp_path)

    assert set(record.manifests) == set(REQUIRED_ROLES)
    assert record.benchmark_card_path == "BENCHMARK_CARD.md"


def test_card_tampering_fails_after_commitment(tmp_path: Path) -> None:
    write_frozen_card_fixture(tmp_path)
    card = tmp_path / "BENCHMARK_CARD.md"
    card.write_bytes(card.read_bytes() + b"\n")

    with pytest.raises(BenchmarkCardIntegrityError, match="card hash mismatch"):
        verify_frozen_benchmark_card(tmp_path)


def test_manifest_tampering_fails_after_commitment(tmp_path: Path) -> None:
    write_frozen_card_fixture(tmp_path)
    manifest = tmp_path / "data/manifests/reward.json"
    manifest.write_bytes(manifest.read_bytes() + b"\n")

    with pytest.raises(BenchmarkCardIntegrityError, match="manifest hash mismatch"):
        verify_frozen_benchmark_card(tmp_path)


def test_missing_required_manifest_role_fails_closed(tmp_path: Path) -> None:
    write_frozen_card_fixture(tmp_path)
    path = tmp_path / "data/manifests/benchmark-card-freeze.json"
    payload = orjson.loads(path.read_bytes())
    del payload["manifests"]["test_policy"]
    path.write_bytes(orjson.dumps(payload, option=orjson.OPT_SORT_KEYS) + b"\n")

    with pytest.raises(BenchmarkCardIntegrityError, match="manifest roles"):
        verify_frozen_benchmark_card(tmp_path)
