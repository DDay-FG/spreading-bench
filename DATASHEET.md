# Spreading Bench Datasheet

**Schema:** `sbdatasheet.v0`

**State:** `control-plane-only`

## Dataset summary

No corpus has been collected. The approved design names SEC annual filings as the primary corpus and Companies House accounts as a separate transfer suite. Every source remains behind the collection gate.

## Collection and provenance

The implemented SEC adapter preserves complete response bytes, ordered duplicate headers, requested and final URLs, status, retrieval time, and content hashes. The production source manifest, population query, exclusions, amendment lineage, and overlap checks do not yet exist.

## Annotation

Development and test gold are human-only. Gold sessions cannot resolve assistance. The 25% re-pass controller, 72-hour separation, time and revision telemetry, casebook, and adjudication ledger are implemented as controls; no production annotation exists.

## Rights and redistribution

Source-specific rights snapshots, retrieved hashes, and publication decisions stay behind the collection and publication gates. No raw SEC payload, sealed test split, or derived label is bundled in this open-verifier repository.

## Known incident and claim boundary

Incident `CR-0001` records two prohibited pre-implementation metadata and README fetches. Independent-reproduction and independent-equivalence claims involving that external benchmark are permanently void for this lineage. No further prohibited-source access is permitted. Any release must preserve this disclosure and keep the former-employer clean-room boundary distinct.

## Coverage and limitations

Coverage, error rates, population statistics, demographic or issuer distributions, parser failures, model results, and transfer performance are unknown because no corpus or model run exists.

## Release and holdback

No release candidate exists. The private test partition remains private by default. Darrell owns any later publication decision. Canaries are reserved and embedded only after that gate opens.
