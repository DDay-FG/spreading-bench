from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from spreading_bench.sources.sec.manifest import (
    FilingRawBundle,
    SourceRecord,
    SourceResource,
)
from spreading_bench.sources.sec.raw_cache import RawCache, RawCacheEntry


def raw_entry(root: Path, index: int) -> RawCacheEntry:
    url = f"https://www.sec.gov/Archives/resource-{index}.xml"
    request = httpx.Request("GET", url)
    response = httpx.Response(200, content=f"bytes-{index}".encode(), request=request)
    return RawCache(root).store(url, response, datetime(2026, 7, 18, tzinfo=UTC))


def test_filing_bundle_retains_each_complete_response(tmp_path: Path) -> None:
    raw_entries = tuple(raw_entry(tmp_path / "raw", index) for index in range(5))
    bundle = FilingRawBundle.from_entries(raw_entries)
    assert bundle.filing_index.body_hash == raw_entries[0].body_hash
    assert bundle.complete_submission.body_hash == raw_entries[1].body_hash
    assert bundle.primary_document.body_hash == raw_entries[2].body_hash
    assert bundle.xbrl_resources == raw_entries[3:]


def test_source_record_requires_complete_rights_quartet(tmp_path: Path) -> None:
    entries = tuple(raw_entry(tmp_path / "raw", index) for index in range(4))
    bundle = FilingRawBundle.from_entries(entries, xbrl_roles=("xbrl-instance",))
    roles = ("filing-index", "complete-submission", "primary-document", "xbrl-instance")
    resources = tuple(
        SourceResource.from_cache_entry(role=role, sequence=index, entry=entry)
        for index, (role, entry) in enumerate(zip(roles, entries, strict=True), start=1)
    )
    record = SourceRecord(
        schema_version="sbsec-source.v0",
        source_record_id="source-00000001",
        source_id="sec-edgar",
        packet_id="packet-00000001",
        packet_version="sbpacket.v0",
        taxonomy_version="sbtax.v0",
        benchmark_version="spreading-bench.v2",
        cik="0000320193",
        accession="0000320193-17-000070",
        form="10-K",
        filing_date=date(2017, 11, 3),
        fiscal_year=2017,
        sic=3571,
        source_url="https://www.sec.gov/Archives/example.htm",
        raw_bundle_hash=bundle.bundle_hash,
        cache_hashes=tuple(entry.body_hash for entry in entries),
        resources=resources,
        retrieved_at=datetime(2026, 7, 18, tzinfo=UTC),
        amendment_lineage=("0000320193-17-000070",),
        selection_rule_id="sec-pilot-2017-deterministic-v0",
        data_license_code="sec-public-filing-free-reuse",
        data_license_note="Public filing content; publication review remains required.",
        data_license_ref="https://www.sec.gov/about/webmaster-frequently-asked-questions",
        data_license_ref_hash="a" * 64,
    )
    assert record.data_license_ref_hash == "a" * 64
    assert record.release_split is None
    assert [resource.role for resource in record.resources] == list(roles)
    with pytest.raises(ValidationError):
        record.model_copy(update={"data_license_note": ""}).model_validate(
            record.model_copy(update={"data_license_note": ""}).model_dump()
        )


def test_filing_bundle_requires_submission_and_primary_document(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least"):
        FilingRawBundle.from_entries((raw_entry(tmp_path / "raw", 1),))


def test_source_record_rejects_missing_raw_resource_role(tmp_path: Path) -> None:
    entries = tuple(raw_entry(tmp_path / "raw", index) for index in range(4))
    bundle = FilingRawBundle.from_entries(entries)
    incomplete = tuple(
        SourceResource.from_cache_entry(role=role, sequence=index, entry=entry)
        for index, (role, entry) in enumerate(
            zip(
                ("filing-index", "complete-submission", "xbrl-instance"),
                entries[:3],
                strict=True,
            ),
            start=1,
        )
    )

    with pytest.raises(ValidationError, match="primary-document"):
        SourceRecord(
            schema_version="sbsec-source.v0",
            source_record_id="source-00000001",
            source_id="sec-edgar",
            packet_id="packet-00000001",
            packet_version="sbpacket.v0",
            taxonomy_version="sbtax.v0",
            benchmark_version="spreading-bench.v2",
            cik="0000320193",
            accession="0000320193-17-000070",
            form="10-K",
            filing_date=date(2017, 11, 3),
            fiscal_year=2017,
            sic=3571,
            source_url="https://www.sec.gov/Archives/example.htm",
            raw_bundle_hash=bundle.bundle_hash,
            cache_hashes=tuple(resource.body_hash for resource in incomplete),
            resources=incomplete,
            retrieved_at=datetime(2026, 7, 18, tzinfo=UTC),
            amendment_lineage=("0000320193-17-000070",),
            selection_rule_id="sec-pilot-2017-deterministic-v0",
            data_license_code="sec-public-filing-free-reuse",
            data_license_note="Public filing content; publication review remains required.",
            data_license_ref="https://www.sec.gov/about/webmaster-frequently-asked-questions",
            data_license_ref_hash="a" * 64,
        )
