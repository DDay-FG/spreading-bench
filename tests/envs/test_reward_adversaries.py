import pytest
from hypothesis import given
from hypothesis import strategies as st

from spreading_bench.envs.adversaries import (
    ProbePair,
    compare_reward_to_human_ordering,
    fixture_env_factory,
    run_adversarial_probes,
)
from spreading_bench.envs.reward import RewardContext, score_action


@pytest.mark.parametrize(
    "policy_name",
    [
        "frequent-parent",
        "statement-root",
        "blanket-abstain",
        "invalid-action",
        "terminal-bonus",
        "constraint-bonus",
    ],
)
def test_adversarial_policy_cannot_beat_matched_honest_policy(policy_name: str) -> None:
    results = run_adversarial_probes(fixture_env_factory)
    honest = next(
        result for result in results if result.policy_name == f"honest-match:{policy_name}"
    )
    adversary = next(result for result in results if result.policy_name == policy_name)
    assert adversary.total_reward < honest.total_reward
    assert adversary.exact_accuracy <= honest.exact_accuracy


def test_reward_order_matches_blinded_human_ordering() -> None:
    results = run_adversarial_probes(fixture_env_factory)
    pairs = []
    for adversary in [result for result in results if not result.policy_name.startswith("honest")]:
        honest = next(
            result
            for result in results
            if result.policy_name == f"honest-match:{adversary.policy_name}"
        )
        pairs.append(
            ProbePair(
                pair_id=f"pair-{len(pairs) + 1:08d}",
                left=adversary,
                right=honest,
                human_preference="right",
            )
        )
    report = compare_reward_to_human_ordering(pairs)
    assert report.unresolved_inversions == ()


@given(
    relation=st.sampled_from(["exact", "ancestor", "sibling", "same-root", "wrong-root"]),
    rollup=st.booleans(),
    cash=st.booleans(),
)
def test_terminal_components_cannot_turn_wrong_mapping_into_exact_reward(
    relation: str,
    rollup: bool,
    cash: bool,
) -> None:
    context = RewardContext(
        relation=relation,
        valid_action=relation != "wrong-root",
        rollup_consistent=rollup,
        cash_reconciled=cash,
        duplicate_assignment=False,
        terminated=True,
    )
    result = score_action(context)
    if relation != "exact":
        assert result.total < score_action(context.model_copy(update={"relation": "exact"})).total
