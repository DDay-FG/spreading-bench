import hashlib
from pathlib import Path

import orjson

from spreading_bench.envs.adversaries import fixture_env_factory
from spreading_bench.envs.reward_search import SearchBudget, search_reward_exploits


def registered_budget_fixture() -> SearchBudget:
    return SearchBudget(
        random_seed=20260718,
        episode_budget=128,
        high_reward_threshold=0.75,
        low_exact_threshold=0.25,
        low_usefulness_threshold=0.40,
    )


def test_property_search_finds_no_high_reward_low_usefulness_policy() -> None:
    report = search_reward_exploits(fixture_env_factory, budget=registered_budget_fixture())
    assert report.episodes_run == 128
    assert report.unresolved_exploits == ()
    assert report.protocol_hash


def test_search_is_seed_deterministic() -> None:
    first = search_reward_exploits(fixture_env_factory, budget=registered_budget_fixture())
    second = search_reward_exploits(fixture_env_factory, budget=registered_budget_fixture())
    assert first == second


def test_fixture_protocol_is_hash_pinned_and_cannot_satisfy_freeze() -> None:
    root = Path(__file__).resolve().parents[2]
    protocol = orjson.loads((root / "data/manifests/reward-probe-protocol.json").read_bytes())
    stored_hash = protocol.pop("content_hash")
    assert protocol["state"] == "control-plane-fixture-only"
    actual_hash = hashlib.sha256(orjson.dumps(protocol, option=orjson.OPT_SORT_KEYS)).hexdigest()
    assert actual_hash == stored_hash
