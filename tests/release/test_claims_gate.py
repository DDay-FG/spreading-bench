from __future__ import annotations

import hashlib
from pathlib import Path

import orjson
import pytest
import yaml

from spreading_bench.release.claims_gate import (
    ClaimsEvidenceError,
    ProhibitedClaimError,
    check_claims_match_results,
)


def write_result(root: Path, result_id: str, value: float = 0.75) -> str:
    root.mkdir(parents=True, exist_ok=True)
    payload = {
        "result_id": result_id,
        "metric": "packet-macro-exact",
        "slice": "post-cutoff-gold-test",
        "commit_sha": "abcdef1",
        "cutoff_stratum": "post-cutoff",
        "label_layer": "gold",
        "value": value,
    }
    value_bytes = orjson.dumps(payload, option=orjson.OPT_SORT_KEYS) + b"\n"
    (root / f"{result_id}.json").write_bytes(value_bytes)
    return hashlib.sha256(value_bytes).hexdigest()


def write_claim_fixture(
    root: Path,
    *,
    result_id: str = "result-00000001",
    result_hash: str = "a" * 64,
    exact_prose: str = "The registered post-cutoff gold result is 75%.",
) -> Path:
    claims_dir = root / "claims"
    claims_dir.mkdir(parents=True, exist_ok=True)
    (root / "DATASHEET.md").write_text("Incident disclosure: CR-0001.\n")
    (root / "paper/sections").mkdir(parents=True, exist_ok=True)
    (root / "paper/sections/limitations.md").write_text("Incident disclosure: CR-0001.\n")
    payload = {
        "schema_version": "sbclaims.v0",
        "claims": [
            {
                "claim_id": "claim-00000001",
                "exact_prose": exact_prose,
                "result_ids": [result_id],
                "result_hashes": {result_id: result_hash},
                "metric": "packet-macro-exact",
                "slice": "post-cutoff-gold-test",
                "commit_sha": "abcdef1",
                "displayed_value": 0.75,
                "publication_state": "candidate",
            }
        ],
    }
    path = claims_dir / "claims.yaml"
    path.write_text(yaml.safe_dump(payload, sort_keys=True))
    return path


def test_claim_without_matching_result_fails(tmp_path: Path) -> None:
    claims = write_claim_fixture(tmp_path, result_id="missing-result")
    with pytest.raises(ClaimsEvidenceError):
        check_claims_match_results(claims, tmp_path / "results")


def test_claim_hash_and_displayed_value_are_recomputed(tmp_path: Path) -> None:
    result_hash = write_result(tmp_path / "results", "result-00000001")
    claims = write_claim_fixture(tmp_path, result_hash=result_hash)
    report = check_claims_match_results(claims, tmp_path / "results")
    assert report.status == "passed"
    assert report.claim_count == 1


@pytest.mark.parametrize(
    "claim_text",
    [
        "independent reproduction of sample-excluded-benchmark",
        "sample-excluded-benchmark clean-room reproduction",
        "independently sample-excluded-benchmark-equivalent annotations",
    ],
)
def test_voided_external_benchmark_claim_language_is_rejected(
    tmp_path: Path,
    claim_text: str,
) -> None:
    configs = tmp_path / "configs"
    configs.mkdir(parents=True, exist_ok=True)
    (configs / "cleanroom-denylist.yaml").write_text(
        yaml.safe_dump({"aliases": ["sample-excluded-benchmark"]}, sort_keys=True),
        encoding="utf-8",
    )
    result_hash = write_result(tmp_path / "results", "result-00000001")
    claims = write_claim_fixture(
        tmp_path,
        result_hash=result_hash,
        exact_prose=claim_text,
    )
    with pytest.raises(ProhibitedClaimError):
        check_claims_match_results(claims, tmp_path / "results")


@pytest.mark.parametrize(
    ("cutoff_stratum", "label_layer"),
    [("unknown", "gold"), ("overlap", "gold"), ("post-cutoff", "silver")],
)
def test_diagnostic_rows_cannot_support_publication_claims(
    tmp_path: Path,
    cutoff_stratum: str,
    label_layer: str,
) -> None:
    results = tmp_path / "results"
    results.mkdir()
    payload = {
        "result_id": "result-00000001",
        "metric": "packet-macro-exact",
        "slice": "post-cutoff-gold-test",
        "commit_sha": "abcdef1",
        "cutoff_stratum": cutoff_stratum,
        "label_layer": label_layer,
        "value": 0.75,
    }
    value = orjson.dumps(payload, option=orjson.OPT_SORT_KEYS) + b"\n"
    (results / "result-00000001.json").write_bytes(value)
    claims = write_claim_fixture(tmp_path, result_hash=hashlib.sha256(value).hexdigest())
    with pytest.raises(ClaimsEvidenceError):
        check_claims_match_results(claims, results)
