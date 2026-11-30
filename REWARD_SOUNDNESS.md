# Reward Soundness

**Schema:** `sbreward-soundness.v0`

**State:** `control-plane-fixture-only`

## Protocol

`data/manifests/reward-probe-protocol.json` registers six deterministic gaming policies, matched honest policies, seeded search operators, thresholds, human-usefulness ordering, mitigation rules, and the freeze-blocking rule. Its current packet IDs are reduced fixtures. It does not satisfy the production reward gate.

## Search budget

The control-plane fixture uses seed `20260718` and 128 episodes. The production packet set, seed, episode budget, pair randomization, and reviewers remain unfrozen.

## Exploits

Unit tests confirm that frequent-parent prediction, statement-root farming, blanket abstention, invalid actions, terminal-bonus farming, and constraint-bonus harvesting score below matched honest behavior on the reduced fixture. Seeded search finds no high-reward, low-usefulness action under the registered fixture thresholds. These are code tests, not benchmark evidence.

## Mitigations

Reward components are separate. Roll-up, cash-reconciliation, and terminal credit require a useful mapping. Invalid actions and duplicate assignments carry penalties. Any production exploit increments the reward version.

## Reruns

No production probe has run. Every later mitigation must rerun the complete frozen suite under a new rerun ID.

## Unresolved disagreements

No human usefulness review has occurred. The production freeze gate remains blocked until blinded human pair ordering exists and every inversion is resolved.

## Claim boundary

The release may state only: “No known exploit under the registered probe suite and search budget.” The repository cannot make that claim from control-plane fixtures. Exact accuracy and environment reward remain separate results.
