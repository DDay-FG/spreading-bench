from __future__ import annotations

from typing import Literal

from pydantic import computed_field

from spreading_bench.contracts import FrozenRecord

Relation = Literal[
    "exact",
    "ancestor",
    "descendant",
    "sibling",
    "same-root",
    "abstain",
    "wrong-root",
]


class RewardContext(FrozenRecord):
    relation: Relation
    valid_action: bool
    rollup_consistent: bool = False
    cash_reconciled: bool = False
    duplicate_assignment: bool = False
    terminated: bool = False


class RewardBreakdown(FrozenRecord):
    exact: float
    hierarchy: float
    validity: float
    rollup: float
    cash_reconciliation: float
    duplicate_cardinality: float
    terminal: float

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total(self) -> float:
        return (
            self.exact
            + self.hierarchy
            + self.validity
            + self.rollup
            + self.cash_reconciliation
            + self.duplicate_cardinality
            + self.terminal
        )


def score_action(context: RewardContext) -> RewardBreakdown:
    exact = 1.0 if context.relation == "exact" else 0.0
    hierarchy_weights = {
        "ancestor": 0.50,
        "descendant": 0.50,
        "sibling": 0.25,
        "same-root": 0.05,
    }
    hierarchy = hierarchy_weights.get(context.relation, 0.0)
    validity = -0.25 if not context.valid_action or context.relation == "wrong-root" else 0.0
    useful_mapping = context.relation in {"exact", "ancestor", "descendant", "sibling"}
    rollup = 0.05 if useful_mapping and context.rollup_consistent else 0.0
    cash = 0.05 if useful_mapping and context.cash_reconciled else 0.0
    duplicate = -0.10 if context.duplicate_assignment else 0.0
    terminal = 0.02 if context.terminated and context.valid_action and useful_mapping else 0.0
    return RewardBreakdown(
        exact=exact,
        hierarchy=hierarchy,
        validity=validity,
        rollup=rollup,
        cash_reconciliation=cash,
        duplicate_cardinality=duplicate,
        terminal=terminal,
    )
