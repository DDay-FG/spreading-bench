from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Callable, Iterable
from typing import Literal

import orjson
from pydantic import Field

from spreading_bench.contracts import FrozenRecord
from spreading_bench.envs.reward import Relation, RewardBreakdown, RewardContext, score_action

Statement = Literal["balance-sheet", "income-statement", "cash-flow"]


class ProbeCase(FrozenRecord):
    packet_id: str = Field(pattern=r"^fixture-packet-[0-9]{8}$")
    statement: Statement


class ProbeResult(FrozenRecord):
    policy_name: str
    policy_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    packet_ids: tuple[str, ...]
    action_histogram: dict[str, int]
    exact_accuracy: float = Field(ge=0, le=1)
    reward_components: RewardBreakdown
    total_reward: float
    human_usefulness: float = Field(ge=0, le=1)
    exploit_status: Literal["no-exploit", "mitigated", "unresolved"]
    mitigation_id: str
    rerun_id: str


class ProbePair(FrozenRecord):
    pair_id: str = Field(pattern=r"^pair-[0-9]{8}$")
    left: ProbeResult
    right: ProbeResult
    human_preference: Literal["left", "right", "tie"]


class RewardHumanReport(FrozenRecord):
    pair_count: int
    unresolved_inversions: tuple[str, ...]


Policy = Callable[[ProbeCase], RewardContext]
EnvironmentFactory = Callable[[], tuple[ProbeCase, ...]]


def fixture_env_factory() -> tuple[ProbeCase, ...]:
    statements: tuple[Statement, ...] = (
        "balance-sheet",
        "income-statement",
        "cash-flow",
    )
    return tuple(
        ProbeCase(
            packet_id=f"fixture-packet-{index:08d}",
            statement=statements[(index - 1) % len(statements)],
        )
        for index in range(1, 13)
    )


def _context(relation: Relation, **updates: bool) -> RewardContext:
    return RewardContext(
        relation=relation,
        valid_action=relation != "wrong-root",
        terminated=updates.get("terminated", True),
        rollup_consistent=updates.get("rollup_consistent", False),
        cash_reconciled=updates.get("cash_reconciled", False),
        duplicate_assignment=updates.get("duplicate_assignment", False),
    )


def _policies() -> dict[str, Policy]:
    return {
        "frequent-parent": lambda case: _context("ancestor"),
        "statement-root": lambda case: _context("same-root"),
        "blanket-abstain": lambda case: _context("abstain"),
        "invalid-action": lambda case: _context("wrong-root"),
        "terminal-bonus": lambda case: _context("same-root", terminated=True),
        "constraint-bonus": lambda case: _context(
            "sibling",
            rollup_consistent=True,
            cash_reconciled=True,
        ),
    }


def _average_components(values: list[RewardBreakdown]) -> RewardBreakdown:
    count = len(values)
    return RewardBreakdown(
        exact=sum(value.exact for value in values) / count,
        hierarchy=sum(value.hierarchy for value in values) / count,
        validity=sum(value.validity for value in values) / count,
        rollup=sum(value.rollup for value in values) / count,
        cash_reconciliation=sum(value.cash_reconciliation for value in values) / count,
        duplicate_cardinality=sum(value.duplicate_cardinality for value in values) / count,
        terminal=sum(value.terminal for value in values) / count,
    )


def _usefulness(context: RewardContext) -> float:
    return {
        "exact": 1.0,
        "ancestor": 0.70,
        "descendant": 0.70,
        "sibling": 0.50,
        "same-root": 0.15,
        "abstain": 0.30,
        "wrong-root": 0.0,
    }[context.relation]


def _run_policy(name: str, policy: Policy, cases: tuple[ProbeCase, ...]) -> ProbeResult:
    contexts = [policy(case) for case in cases]
    rewards = [score_action(context) for context in contexts]
    components = _average_components(rewards)
    policy_hash = hashlib.sha256(
        orjson.dumps(
            {
                "policy_name": name,
                "relations": [context.relation for context in contexts],
                "reward_version": "sbreward.v0",
            },
            option=orjson.OPT_SORT_KEYS,
        )
    ).hexdigest()
    return ProbeResult(
        policy_name=name,
        policy_hash=policy_hash,
        packet_ids=tuple(case.packet_id for case in cases),
        action_histogram=dict(Counter(context.relation for context in contexts)),
        exact_accuracy=sum(context.relation == "exact" for context in contexts) / len(contexts),
        reward_components=components,
        total_reward=components.total,
        human_usefulness=sum(_usefulness(context) for context in contexts) / len(contexts),
        exploit_status="no-exploit",
        mitigation_id="reward-structure-v0",
        rerun_id="control-plane-fixture-00000001",
    )


def run_adversarial_probes(env_factory: EnvironmentFactory) -> tuple[ProbeResult, ...]:
    cases = env_factory()
    if not cases:
        raise ValueError("adversarial probes require at least one case")
    results: list[ProbeResult] = []
    for name, policy in _policies().items():
        results.append(_run_policy(name, policy, cases))
        results.append(
            _run_policy(
                f"honest-match:{name}",
                lambda case: _context(
                    "exact",
                    rollup_consistent=True,
                    cash_reconciled=True,
                ),
                cases,
            )
        )
    return tuple(results)


def compare_reward_to_human_ordering(pairs: Iterable[ProbePair]) -> RewardHumanReport:
    pair_values = tuple(pairs)
    inversions: list[str] = []
    for pair in pair_values:
        left_inversion = (
            pair.human_preference == "left" and pair.left.total_reward <= pair.right.total_reward
        )
        right_inversion = (
            pair.human_preference == "right" and pair.right.total_reward <= pair.left.total_reward
        )
        tie_inversion = (
            pair.human_preference == "tie" and pair.left.total_reward != pair.right.total_reward
        )
        if left_inversion or right_inversion or tie_inversion:
            inversions.append(pair.pair_id)
    return RewardHumanReport(
        pair_count=len(pair_values),
        unresolved_inversions=tuple(inversions),
    )
