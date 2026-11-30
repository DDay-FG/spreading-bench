# Spreading Bench Annotation Guide

**Schema:** `sbannotation-guide.v0`

**State:** `control-plane-only`

## Permitted provenance

| Split | Layer | Permitted annotator | Assistance visibility |
| --- | --- | --- | --- |
| Train | Candidate | Human, agent-assisted, or model | Disclosed and hash-linked |
| Train | Gold | Human | Recorded in provenance |
| Development | Gold | Human only | None |
| Test | Gold | Human only | None |

Every label records the annotator type and identifier, pass number, timezone-aware timestamp, elapsed seconds, revision count, and any assistance record. Human records carry no assistance identifier. Agent-assisted and model records require one.

Gold development and test sessions mount source evidence plus blank annotation fields. They cannot resolve a candidate store, model endpoint, or network dependency. The provenance gate reports every bad record and field in one failure.

## Mapping contract

The visible source evidence supports one `sbtax.v0` target or abstention. Field definitions, rationale codes, evidence coordinates, normalization rules, and adjudication examples remain unfrozen until the sacrificial pilot is authorized and completed.

## Blind re-pass

The controller samples 25 of 100 gold development packets and 25 of 100 gold test packets with separate partition derivations. A second secret randomizes the combined re-pass order. The public commitment reveals counts, population hashes, algorithm version, secret commitments, ciphertext hash, seal time, and commitment hash. It reveals no packet ID or selected-set hash.

No production commitment, encrypted selection, or pass-one close event exists during control-plane implementation. Those paths are created once with exclusive-create semantics only after the real gold populations exist and the annotation gate authorizes sealing. Re-pass opens after 72 elapsed hours in a process with no first-pass store, candidate store, model endpoint, or network access. Development and test results are reported separately as `intra-annotator agreement`.
