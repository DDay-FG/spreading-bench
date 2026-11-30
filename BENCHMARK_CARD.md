# Spreading Bench Benchmark Card

**Schema version:** `sbbenchmark-card.v0`

**Benchmark version:** `spreading-bench.v2`

**Control-plane implementation:** `open-verifier-v0.1.0`

**Freeze state:** `unfrozen`

**Content hash:** `unfrozen`

| Contract | Current value | Freeze evidence |
| --- | --- | --- |
| Task | Map visible financial-statement lines to one `sbtax.v0` concept or abstain | unresolved manifest hash |
| Corpus | Real SEC annual filings as the primary corpus; Companies House as a separate transfer suite | unresolved population hash |
| Primary metric | Packet-macro exact mapping accuracy on human gold test packets | unresolved metric manifest hash |
| Secondary metrics | Defined in the approved specification | unresolved metric manifest hash |
| Slices | Statement, sector band, filer status, period, extension state, complexity, scale, sign, and parser confidence | unresolved slice manifest hash |
| Model budgets | Unfrozen | unresolved model-budget hash |
| Reward policy | Unfrozen | unresolved reward-policy hash |
| Test protocol | Issuer-disjoint, time-forward, sealed test with human-only gold | unresolved test-policy hash |
| Private holdback | Private by default; Darrell owns any later release decision | unresolved partition hashes |

The freeze gate fails until every field is resolved, content-hashed, and consistent with the canonical split, metric, slice, model-budget, reward, and test-policy manifests.

## Freeze evidence contract

At freeze, `data/manifests/benchmark-card-freeze.json` must commit the exact bytes of this card and exactly six manifest roles: `split`, `metric`, `slice`, `model_budget`, `reward`, and `test_policy`. Every referenced path must remain inside the repository; every file hash must verify; and this card must cite each path and hash. A frozen text marker without that external commitment fails `benchmark-card-frozen`.

No benchmark-card commitment or production manifest exists in the control-plane phase. This card therefore remains intentionally unfrozen.
