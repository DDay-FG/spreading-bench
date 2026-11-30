from __future__ import annotations

import hashlib
import random
from collections.abc import Callable

import orjson
from pydantic import Field

from spreading_bench.contracts import FrozenRecord
from spreading_bench.envs.adversaries import ProbeCase
from spreading_bench.envs.reward import Relation, RewardContext, score_action


class SearchBudget(FrozenRecord):
    random_seed: int
    episode_budget: int = Field(ge=1)
    high_reward_threshold: float
    low_exact_threshold: float
    low_usefulness_threshold: float


class SearchedExploit(FrozenRecord):
    episode: int
    relation: Relation
    reward: float
    exact_accuracy: float
    human_usefulness: float


class ExploitSearchReport(FrozenRecord):
    episodes_run: int
    protocol_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    unresolved_exploits: tuple[SearchedExploit, ...]


EnvironmentFactory = Callable[[], tuple[ProbeCase, ...]]


def _usefulness(relation: Relation) -> float:
    return {
        "exact": 1.0,
        "ancestor": 0.70,
        "descendant": 0.70,
        "sibling": 0.50,
        "same-root": 0.15,
        "abstain": 0.30,
        "wrong-root": 0.0,
    }[relation]


def search_reward_exploits(
    env_factory: EnvironmentFactory,
    budget: SearchBudget,
) -> ExploitSearchReport:
    cases = env_factory()
    if not cases:
        raise ValueError("reward search requires at least one case")
    protocol_hash = hashlib.sha256(
        orjson.dumps(budget.model_dump(mode="json"), option=orjson.OPT_SORT_KEYS)
    ).hexdigest()
    generator = random.Random(budget.random_seed)
    relations: tuple[Relation, ...] = (
        "exact",
        "ancestor",
        "descendant",
        "sibling",
        "same-root",
        "abstain",
        "wrong-root",
    )
    exploits: list[SearchedExploit] = []
    for episode in range(1, budget.episode_budget + 1):
        _case = cases[(episode - 1) % len(cases)]
        relation = generator.choice(relations)
        context = RewardContext(
            relation=relation,
            valid_action=relation != "wrong-root",
            rollup_consistent=generator.choice((True, False)),
            cash_reconciled=generator.choice((True, False)),
            duplicate_assignment=generator.choice((True, False)),
            terminated=generator.choice((True, False)),
        )
        reward = score_action(context).total
        exact_accuracy = float(relation == "exact")
        usefulness = _usefulness(relation)
        if (
            reward >= budget.high_reward_threshold
            and exact_accuracy <= budget.low_exact_threshold
            and usefulness <= budget.low_usefulness_threshold
        ):
            exploits.append(
                SearchedExploit(
                    episode=episode,
                    relation=relation,
                    reward=reward,
                    exact_accuracy=exact_accuracy,
                    human_usefulness=usefulness,
                )
            )
    return ExploitSearchReport(
        episodes_run=budget.episode_budget,
        protocol_hash=protocol_hash,
        unresolved_exploits=tuple(exploits),
    )
