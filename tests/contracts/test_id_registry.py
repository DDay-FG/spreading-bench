from pathlib import Path

import pytest

from spreading_bench.ids import (
    IdRegistry,
    IdReuseError,
    NonMonotonicIdError,
    TaxonomyDefinitionError,
)


def test_registry_rejects_identifier_reuse(tmp_path: Path) -> None:
    registry = IdRegistry(tmp_path / "ids.jsonl")
    registry.reserve("packet", "packet-00000001", "sbpacket.v0")
    with pytest.raises(IdReuseError):
        registry.reserve("packet", "packet-00000001", "sbpacket.v1")


def test_registry_rejects_gap_backfill(tmp_path: Path) -> None:
    registry = IdRegistry(tmp_path / "ids.jsonl")
    registry.reserve("packet", "packet-00000002", "sbpacket.v0")
    with pytest.raises(NonMonotonicIdError):
        registry.reserve("packet", "packet-00000001", "sbpacket.v0")


def test_registry_replays_before_each_reservation(tmp_path: Path) -> None:
    path = tmp_path / "ids.jsonl"
    first = IdRegistry(path)
    first.reserve("packet", "packet-00000001", "sbpacket.v0")
    second = IdRegistry(path)
    reservation = second.reserve("packet", "packet-00000002", "sbpacket.v0")
    assert reservation.sequence == 2
    assert IdRegistry(path).identifiers == ("packet-00000001", "packet-00000002")


def test_taxonomy_paths_require_stable_definition_hashes(tmp_path: Path) -> None:
    registry = IdRegistry(tmp_path / "ids.jsonl")
    reservation = registry.reserve(
        "taxonomy",
        "sb.bs.cash",
        "sbtax.v0",
        definition_hash="a" * 64,
    )
    assert reservation.identifier == "sb.bs.cash"
    with pytest.raises(IdReuseError):
        registry.reserve(
            "taxonomy",
            "sb.bs.cash",
            "sbtax.v0",
            definition_hash="b" * 64,
        )
    with pytest.raises(TaxonomyDefinitionError):
        registry.reserve("taxonomy", "cash", "sbtax.v0", definition_hash="a" * 64)
