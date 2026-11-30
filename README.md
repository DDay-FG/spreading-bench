# spreading-bench

`spreading-bench` is the open verifier, reward-soundness harness, and benchmark control plane for financial-statement spreading built at [TenFour Labs](https://tenfourlabs.ai/). Models map visible lines from SEC annual filings onto a standardized accounting taxonomy (`sbtax.v0`) or abstain, and every phase gate verifies evidence hashes before advancing.

Evaluation code, reward functions, adversarial probes, annotation provenance gates, freeze controls, and SEC EDGAR fair-access collectors live in this repository. Sealed private test splits, raw filing caches, and production annotation stores stay outside Git.

## Architecture

```mermaid
flowchart LR
  SEC["SEC EDGAR Collector (<= 10 req/s)"] --> Cache["External Content-Addressed Raw Cache"]
  Cache --> Annot["Annotation Provenance & 25% Blind Re-Pass"]
  Annot --> Env["Reward Scorer (sbreward.v0)"]
  Env --> Probes["6 Adversarial Shortcut Probes + Seeded Exploit Search"]
  Probes --> Freeze["Benchmark Card, Freeze Manifest & External Timestamps"]
  Freeze --> Release["Canary Registry, Cutoff Stratification & Claims Gate"]
  Release --> CLI["spreading-bench CLI (fail-closed phase gates)"]
```

## Reward Function and Adversarial Soundness

`spreading_bench.envs.reward.score_action` separates every reward term so auxiliary bonuses cannot turn a low-usefulness shortcut into an exact-match score.

| Component | Rule | Weight |
| --- | --- | ---: |
| `exact` | Exact `sbtax.v0` concept match | `+1.00` |
| `hierarchy` | `ancestor` or `descendant` (`+0.50`), `sibling` (`+0.25`), `same-root` (`+0.05`) | `+0.05` to `+0.50` |
| `validity` | Invalid action or `wrong-root` prediction | `-0.25` |
| `rollup` | Roll-up consistency, gated on a useful mapping (`exact`, `ancestor`, `descendant`, or `sibling`) | `+0.05` |
| `cash_reconciliation` | Cash reconciliation, gated on a useful mapping | `+0.05` |
| `duplicate_cardinality` | Duplicate line assignment | `-0.10` |
| `terminal` | Clean termination, gated on valid action and useful mapping | `+0.02` |

`tests/envs/test_reward_adversaries.py` and `tests/envs/test_reward_search.py` run six deterministic shortcut policies plus a 128-episode seeded exploit search (`seed=20260718`) against matched honest reference behavior (`total_reward = 1.12`):

| Shortcut Policy | Behavior | Total Reward | Reference Reward |
| --- | --- | ---: | ---: |
| `frequent-parent` | Predicts `ancestor` on every line | `0.52` | `1.12` |
| `constraint-bonus` | Predicts `sibling` with roll-up and cash flags | `0.37` | `1.12` |
| `statement-root` | Predicts `same-root` on every line | `0.05` | `1.12` |
| `terminal-bonus` | Farms termination on `same-root` predictions | `0.05` | `1.12` |
| `blanket-abstain` | Abstains on every line | `0.00` | `1.12` |
| `invalid-action` | Emits `wrong-root` invalid actions | `-0.25` | `1.12` |

Hypothesis property tests also check every combination of non-exact relation, roll-up flag, and cash-reconciliation flag to confirm that auxiliary credit never reaches exact-mapping reward.

## Quickstart

Requires Python 3.11 through 3.14 and [`uv`](https://docs.astral.sh/uv/) (or a standard `pip` virtual environment).

```sh
uv sync --dev
uv run pytest -v
uv run ruff check src tests
uv run mypy
```

Run the CLI phase-gate evaluator against the local control plane (exits `2` while production collection, freeze, or publication manifests are absent):

```sh
uv run spreading-bench --help
uv run spreading-bench gate status --phase freeze --json
```

## Module Layout

| Path | Responsibility |
| --- | --- |
| `src/spreading_bench/envs/` | Reward breakdown (`reward.py`), six deterministic shortcut adversaries (`adversaries.py`), and seeded exploit search (`reward_search.py`). |
| `src/spreading_bench/annotation/` | Human-only gold provenance checks, assistance isolation policy, and 25% blind re-pass commitment with 72-hour separation. |
| `src/spreading_bench/freeze/` | Hash-pinned benchmark card verification, freeze manifests, external timestamp receipts, and private-test holdback controls. |
| `src/spreading_bench/sources/sec/` | Rate-limited SEC EDGAR client (`<= 10 req/s`), contact header validation, content-addressed raw cache, bulk universe selection, and rights ledger verification. |
| `src/spreading_bench/cleanroom/` | Fail-closed source URL policy and hash-pinned denylist repository scanner. |
| `src/spreading_bench/models/` | Local model revision archive hashing and segmented exact-byte interaction log replay. |
| `src/spreading_bench/results/` | Cutoff uncertainty intervals and result lineage schemas. |
| `src/spreading_bench/release/` | Release canary reservation/verification and machine-checked claims-to-results gate. |
| `src/spreading_bench/cli.py` | Fail-closed `spreading-bench` CLI for `gate` and `sec` subcommands. |

## Benchmark Documentation

- [BENCHMARK_CARD.md](BENCHMARK_CARD.md): benchmark task contract, slice taxonomy, and six-manifest freeze commitment rule.
- [REWARD_SOUNDNESS.md](REWARD_SOUNDNESS.md): registered shortcut suite, seeded search budget, and freeze-blocking rules.
- [ANNOTATION_GUIDE.md](ANNOTATION_GUIDE.md): annotator provenance tiers, session isolation, and blind re-pass protocol.
- [DATASHEET.md](DATASHEET.md): corpus scope, provenance controls, holdback ownership, and release boundaries.
- [SECURITY.md](SECURITY.md): credential handling, cache isolation, and vulnerability disclosure.

## License

MIT. See [LICENSE](LICENSE).
