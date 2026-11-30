from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from spreading_bench.ledger import append_jsonl
from spreading_bench.sources.sec.raw_cache import RawCache
from spreading_bench.sources.sec.rights import (
    SEC_RIGHTS_REFERENCES,
    SecRightsEvidenceError,
    build_sec_rights_record,
    validate_sec_rights_evidence,
)


def _entry(tmp_path: Path, url: str, body: bytes):
    return RawCache(tmp_path / "raw").store_raw(
        requested_url=url,
        final_url=url,
        status_code=200,
        headers=(("content-type", "text/html"), ("x-evidence", "one")),
        body=body,
        retrieved_at=datetime(2026, 7, 20, 11, tzinfo=UTC),
    )


def test_rights_policy_contains_only_fixed_official_sec_urls() -> None:
    assert len(SEC_RIGHTS_REFERENCES) == 3
    assert {reference.purpose for reference in SEC_RIGHTS_REFERENCES} == {
        "edgar-api-contract",
        "fair-access",
        "public-filing-access-and-reuse",
    }
    for reference in SEC_RIGHTS_REFERENCES:
        assert reference.url.startswith("https://www.sec.gov/")


def test_complete_rights_ledger_verifies_exact_urls_hashes_and_license_quartet(
    tmp_path: Path,
) -> None:
    ledger = tmp_path / "data/manifests/sec-rights-references.jsonl"
    for index, reference in enumerate(SEC_RIGHTS_REFERENCES, start=1):
        record = build_sec_rights_record(
            rights_reference_id=f"sec-rights-{index:08d}",
            reference=reference,
            entry=_entry(tmp_path, reference.url, f"official page {index}".encode()),
        )
        append_jsonl(ledger, record)

    evidence = validate_sec_rights_evidence(tmp_path)

    assert len(evidence.records) == 3
    for record in evidence.records:
        assert record.data_license_ref == record.source_url
        assert record.data_license_ref_hash == record.body_hash
        assert record.raw_object_locator == f"sha256/{record.body_hash}"


def test_missing_or_offsite_rights_reference_fails_closed(tmp_path: Path) -> None:
    ledger = tmp_path / "data/manifests/sec-rights-references.jsonl"
    reference = SEC_RIGHTS_REFERENCES[0]
    append_jsonl(
        ledger,
        build_sec_rights_record(
            rights_reference_id="sec-rights-00000001",
            reference=reference,
            entry=_entry(tmp_path, reference.url, b"official page"),
        ),
    )

    with pytest.raises(SecRightsEvidenceError, match="complete fixed reference set"):
        validate_sec_rights_evidence(tmp_path)


def test_rights_record_rejects_non_sec_final_url(tmp_path: Path) -> None:
    reference = SEC_RIGHTS_REFERENCES[0]
    entry = RawCache(tmp_path / "raw").store_raw(
        requested_url=reference.url,
        final_url="https://example.com/redirected",
        status_code=200,
        headers=(("content-type", "text/html"),),
        body=b"offsite",
        retrieved_at=datetime(2026, 7, 20, 11, tzinfo=UTC),
    )

    with pytest.raises(ValueError, match="official SEC"):
        build_sec_rights_record(
            rights_reference_id="sec-rights-00000001",
            reference=reference,
            entry=entry,
        )
