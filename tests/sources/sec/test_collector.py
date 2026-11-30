from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import orjson
import pytest

from spreading_bench.ids import IdRegistry
from spreading_bench.ledger import replay_and_verify
from spreading_bench.pilot.blocklist import PilotBlocklist
from spreading_bench.sources.sec.collector import (
    FilingRightsBinding,
    SecPilotCollector,
    execute_pilot_smoke,
    parse_submission_metadata,
    reproduce_source_records,
)
from spreading_bench.sources.sec.raw_cache import RawCache, RawCacheEntry
from spreading_bench.sources.sec.selection import select_2017_pilot_candidates


def selected_candidate() -> object:
    selected = select_2017_pilot_candidates(
        [
            {
                "cik": "0000320193",
                "accession": "0000320193-17-000070",
                "form": "10-K",
                "filing_date": "2017-11-03",
                "fiscal_year": 2017,
                "sic": 3571,
            }
        ],
        limit=1,
    )
    return selected[0]


INDEX_BODY = orjson.dumps(
    {
        "directory": {
            "item": [
                {"name": "0000320193-17-000070.txt"},
                {"name": "primary.htm"},
                {"name": "instance.xml"},
                {"name": "schema.xsd"},
            ]
        }
    }
)
SUBMISSION_BODY = b"""<SEC-DOCUMENT>0000320193-17-000070.txt
<SEC-HEADER>
CONFORMED SUBMISSION TYPE: 10-K
CONFORMED PERIOD OF REPORT: 20170930
FILED AS OF DATE: 20171103
STANDARD INDUSTRIAL CLASSIFICATION: ELECTRONIC COMPUTERS [3571]
CENTRAL INDEX KEY: 0000320193
</SEC-HEADER>
<DOCUMENT>
<TYPE>10-K
<SEQUENCE>1
<FILENAME>primary.htm
<DESCRIPTION>FORM 10-K
<TEXT>primary body</TEXT>
</DOCUMENT>
<DOCUMENT>
<TYPE>EX-101.INS
<SEQUENCE>2
<FILENAME>instance.xml
<DESCRIPTION>XBRL INSTANCE
<TEXT>instance body</TEXT>
</DOCUMENT>
<DOCUMENT>
<TYPE>EX-101.SCH
<SEQUENCE>3
<FILENAME>schema.xsd
<DESCRIPTION>XBRL SCHEMA
<TEXT>schema body</TEXT>
</DOCUMENT>
"""

RIGHTS = FilingRightsBinding(
    data_license_code="sec-public-filing-free-reuse",
    data_license_note="Public filing content; publication review remains required.",
    data_license_ref="https://www.sec.gov/about/webmaster-frequently-asked-questions",
    data_license_ref_hash="a" * 64,
)


class RecordingClient:
    def __init__(
        self,
        cache: RawCache,
        *,
        before_first_fetch: Callable[[], None] | None = None,
        fail_first: bool = False,
    ) -> None:
        self.cache = cache
        self.before_first_fetch = before_first_fetch
        self.fail_first = fail_first
        self.calls: list[str] = []
        self.request_count = 0
        self.retry_count = 0
        self.started_at = datetime(2026, 7, 20, 12, 0, tzinfo=UTC)

    async def fetch(self, url: str) -> RawCacheEntry:
        if not self.calls and self.before_first_fetch is not None:
            self.before_first_fetch()
        self.calls.append(url)
        self.request_count += 1
        if self.fail_first:
            raise RuntimeError("synthetic transport failure")
        name = url.rsplit("/", 1)[-1]
        bodies = {
            "index.json": INDEX_BODY,
            "0000320193-17-000070.txt": SUBMISSION_BODY,
            "primary.htm": b"<html>primary exact bytes</html>",
            "instance.xml": b"<xbrl>instance exact bytes</xbrl>",
            "schema.xsd": b"<schema>schema exact bytes</schema>",
        }
        body = bodies[name]
        return self.cache.store_raw(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers=(("content-type", "application/octet-stream"),),
            body=body,
            retrieved_at=self.started_at + timedelta(seconds=len(self.calls)),
        )


@pytest.mark.asyncio
async def test_collector_reserves_packet_and_blocks_accession_before_first_request(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    manifests = root / "data/manifests"
    manifests.mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())

    def assert_preflight_ledgers() -> None:
        assert IdRegistry(manifests / "id-registry.jsonl").identifiers == (
            "packet-00000001",
        )
        blocked = replay_and_verify(manifests / "pilot-blocklist.jsonl").payloads
        assert blocked[0]["accession_display"] == "0000320193-17-000070"

    client = RecordingClient(cache, before_first_fetch=assert_preflight_ledgers)
    record = await SecPilotCollector(
        root=root, cache=cache, client=client, rights_binding=RIGHTS
    ).collect(
        selected_candidate()
    )

    assert record.packet_id == "packet-00000001"
    assert record.fiscal_year == 2017
    assert record.amendment_lineage == ("0000320193-17-000070",)
    assert [resource.role for resource in record.resources] == [
        "filing-index",
        "complete-submission",
        "primary-document",
        "xbrl-instance",
        "xbrl-schema",
    ]
    assert len(client.calls) == 5
    assert replay_and_verify(manifests / "sec-source-records.jsonl").record_count == 1


@pytest.mark.asyncio
async def test_failed_touched_accession_remains_reserved_and_blocked(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "data/manifests").mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())
    client = RecordingClient(cache, fail_first=True)

    with pytest.raises(RuntimeError, match="transport failure"):
        await SecPilotCollector(
            root=root, cache=cache, client=client, rights_binding=RIGHTS
        ).collect(
            selected_candidate()
        )

    assert IdRegistry(root / "data/manifests/id-registry.jsonl").identifiers == (
        "packet-00000001",
    )
    assert PilotBlocklist(root / "data/manifests/pilot-blocklist.jsonl")._payloads()[0][
        "accession"
    ] == "000032019317000070"
    assert replay_and_verify(root / "data/manifests/sec-source-records.jsonl").record_count == 0


@pytest.mark.asyncio
async def test_attempt_ledger_starts_after_block_and_persists_exact_failure_counts(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    manifests = root / "data/manifests"
    manifests.mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())

    def assert_pre_request_state() -> None:
        blocked = replay_and_verify(manifests / "pilot-blocklist.jsonl")
        attempts = replay_and_verify(manifests / "sec-pilot-attempts.jsonl")
        assert blocked.record_count == 1
        assert attempts.record_count == 1
        assert attempts.payloads[0]["state"] == "started"

    client = RecordingClient(
        cache,
        before_first_fetch=assert_pre_request_state,
        fail_first=True,
    )

    with pytest.raises(RuntimeError, match="transport failure"):
        await SecPilotCollector(
            root=root,
            cache=cache,
            client=client,
            rights_binding=RIGHTS,
        ).collect(selected_candidate())

    attempts = replay_and_verify(manifests / "sec-pilot-attempts.jsonl")
    assert attempts.record_count == 2
    started, failed = attempts.payloads
    assert started["attempt_id"] == failed["attempt_id"]
    assert [started["state"], failed["state"]] == ["started", "failed"]
    assert failed["request_count_delta"] == 1
    assert failed["retry_count_delta"] == 0
    assert failed["failure_type"] == "RuntimeError"
    assert len(failed["failure_fingerprint"]) == 64


@pytest.mark.asyncio
async def test_attempt_transport_failure_omits_raw_telemetry_and_local_paths(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    (root / "data/manifests").mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())

    class SensitiveTransportClient:
        request_count = 0
        retry_count = 0

        async def fetch(self, url: str) -> RawCacheEntry:
            self.request_count += 1
            message = (
                f"timeout url={url} cache={tmp_path}/raw/object/body.bin "
                "elapsed=37.50ms peer=198.51.100.4"
            )
            raise httpx.ReadTimeout(message, request=httpx.Request("GET", url))

    client = SensitiveTransportClient()
    with pytest.raises(httpx.ReadTimeout):
        await SecPilotCollector(
            root=root,
            cache=cache,
            client=client,
            rights_binding=RIGHTS,
        ).collect(selected_candidate())

    failed = replay_and_verify(
        root / "data/manifests/sec-pilot-attempts.jsonl"
    ).payloads[-1]
    assert failed["failure_type"] == "ReadTimeout"
    assert failed["failure_message"] == "SEC transport request failed"
    ledger_bytes = (root / "data/manifests/sec-pilot-attempts.jsonl").read_bytes()
    assert str(tmp_path).encode() not in ledger_bytes
    assert b"https://" not in ledger_bytes
    assert b"elapsed=" not in ledger_bytes
    assert b"peer=" not in ledger_bytes


@pytest.mark.asyncio
async def test_attempt_parser_failure_redacts_an_absolute_local_path(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "data/manifests").mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())

    class LocalPathFailureClient:
        request_count = 0
        retry_count = 0

        async def fetch(self, url: str) -> RawCacheEntry:
            self.request_count += 1
            raise ValueError(
                f"parser cache mismatch at /secret and {tmp_path}/raw/object/body.bin"
            )

    client = LocalPathFailureClient()
    with pytest.raises(ValueError, match="parser cache mismatch"):
        await SecPilotCollector(
            root=root,
            cache=cache,
            client=client,
            rights_binding=RIGHTS,
        ).collect(selected_candidate())

    failed = replay_and_verify(
        root / "data/manifests/sec-pilot-attempts.jsonl"
    ).payloads[-1]
    assert failed["failure_message"] == (
        "parser cache mismatch at <local-path> and <local-path>"
    )
    assert str(tmp_path) not in failed["failure_message"]
    assert "/secret" not in failed["failure_message"]


@pytest.mark.asyncio
async def test_source_manifest_reproduces_from_cache_without_transport(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "data/manifests").mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())
    client = RecordingClient(cache)
    collected = await SecPilotCollector(
        root=root, cache=cache, client=client, rights_binding=RIGHTS
    ).collect(
        selected_candidate()
    )

    reproduced = reproduce_source_records(root=root, cache=cache)

    assert reproduced == (collected,)
    assert len(client.calls) == 5


@pytest.mark.asyncio
async def test_blocked_gate_prevents_contact_resolution_client_and_cache_activity(
    tmp_path: Path,
) -> None:
    calls: list[str] = []

    def reject_gate() -> None:
        calls.append("gate")
        raise PermissionError("collection gate blocked")

    def resolve_contact() -> str:
        calls.append("contact")
        return "operator@acme-finance.net"

    def build_collector(contact: str) -> SecPilotCollector:
        calls.append(f"collector:{contact}")
        raise AssertionError("collector must not be built")

    with pytest.raises(PermissionError, match="gate blocked"):
        await execute_pilot_smoke(
            gate_check=reject_gate,
            contact_resolver=resolve_contact,
            collector_factory=build_collector,
            candidate=selected_candidate(),
        )

    assert calls == ["gate"]
    assert not (tmp_path / "raw").exists()


def test_submission_parser_accepts_indented_filer_header_fields(tmp_path: Path) -> None:
    body = SUBMISSION_BODY.replace(
        b"CENTRAL INDEX KEY:", b"\t\tCENTRAL INDEX KEY:"
    ).replace(
        b"STANDARD INDUSTRIAL CLASSIFICATION:",
        b"\t\tSTANDARD INDUSTRIAL CLASSIFICATION:",
    )
    cache = RawCache((tmp_path / "raw").resolve())
    entry = cache.store_raw(
        requested_url=(
            "https://www.sec.gov/Archives/edgar/data/320193/"
            "000032019317000070/0000320193-17-000070.txt"
        ),
        final_url=(
            "https://www.sec.gov/Archives/edgar/data/320193/"
            "000032019317000070/0000320193-17-000070.txt"
        ),
        status_code=200,
        headers=(("content-type", "text/plain"),),
        body=body,
        retrieved_at=datetime(2026, 7, 20, 12, 0, tzinfo=UTC),
    )

    metadata = parse_submission_metadata(entry)

    assert metadata.cik == "0000320193"
    assert metadata.sic == 3571


def test_submission_parser_selects_lowest_sequence_form_document(tmp_path: Path) -> None:
    pdf_copy = b"""<DOCUMENT>
<TYPE>10-K
<SEQUENCE>17
<FILENAME>primary-copy.pdf
<DESCRIPTION>FORM 10-K PDF COPY
<TEXT>pdf body</TEXT>
</DOCUMENT>
"""
    body = SUBMISSION_BODY + pdf_copy
    cache = RawCache((tmp_path / "raw").resolve())
    entry = cache.store_raw(
        requested_url=(
            "https://www.sec.gov/Archives/edgar/data/320193/"
            "000032019317000070/0000320193-17-000070.txt"
        ),
        final_url=(
            "https://www.sec.gov/Archives/edgar/data/320193/"
            "000032019317000070/0000320193-17-000070.txt"
        ),
        status_code=200,
        headers=(("content-type", "text/plain"),),
        body=body,
        retrieved_at=datetime(2026, 7, 20, 12, 0, tzinfo=UTC),
    )

    metadata = parse_submission_metadata(entry)

    assert metadata.primary_document.filename == "primary.htm"
    assert metadata.primary_document.sequence == 1


@pytest.mark.asyncio
async def test_collector_resumes_blocked_packet_from_verified_cache_without_id_reuse(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    manifests = root / "data/manifests"
    manifests.mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())
    registry = IdRegistry(manifests / "id-registry.jsonl")
    registry.reserve("packet", "packet-00000001", "sbpacket.v0")
    PilotBlocklist(manifests / "pilot-blocklist.jsonl").append(
        cik="0000320193",
        accession="0000320193-17-000070",
        packet_id="packet-00000001",
    )
    seeding_client = RecordingClient(cache)
    archive = "https://www.sec.gov/Archives/edgar/data/320193/000032019317000070"
    await seeding_client.fetch(f"{archive}/index.json")
    await seeding_client.fetch(f"{archive}/0000320193-17-000070.txt")
    resume_client = RecordingClient(cache)

    record = await SecPilotCollector(
        root=root,
        cache=cache,
        client=resume_client,
        rights_binding=RIGHTS,
    ).collect(selected_candidate())

    assert record.packet_id == "packet-00000001"
    assert IdRegistry(manifests / "id-registry.jsonl").identifiers == (
        "packet-00000001",
    )
    assert replay_and_verify(manifests / "pilot-blocklist.jsonl").record_count == 1
    assert [url.rsplit("/", 1)[-1] for url in resume_client.calls] == [
        "primary.htm",
        "instance.xml",
        "schema.xsd",
    ]


@pytest.mark.asyncio
async def test_collector_keys_archive_by_registrant_cik_and_submission_by_accession(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    (root / "data/manifests").mkdir(parents=True)
    cache = RawCache((tmp_path / "raw").resolve())
    candidate = select_2017_pilot_candidates(
        [
            {
                "cik": "0001563665",
                "accession": "0001144204-17-015232",
                "form": "10-K",
                "filing_date": "2018-03-17",
                "fiscal_year": 2017,
                "sic": 3841,
            }
        ],
        limit=1,
    )[0]
    index_body = orjson.dumps(
        {
            "directory": {
                "item": [
                    {"name": "0001144204-17-015232.txt"},
                    {"name": "primary.htm"},
                    {"name": "instance.xml"},
                ]
            }
        }
    )
    submission_body = b"""<SEC-DOCUMENT>0001144204-17-015232.txt
<SEC-HEADER>
CONFORMED SUBMISSION TYPE: 10-K
CONFORMED PERIOD OF REPORT: 20171231
FILED AS OF DATE: 20180317
STANDARD INDUSTRIAL CLASSIFICATION: SURGICAL AND MEDICAL INSTRUMENTS [3841]
CENTRAL INDEX KEY: 0001563665
</SEC-HEADER>
<DOCUMENT>
<TYPE>10-K
<SEQUENCE>1
<FILENAME>primary.htm
</DOCUMENT>
<DOCUMENT>
<TYPE>EX-101.INS
<SEQUENCE>2
<FILENAME>instance.xml
</DOCUMENT>
"""

    class PrefixMismatchClient:
        def __init__(self) -> None:
            self.calls: list[str] = []
            self.request_count = 0
            self.retry_count = 0

        async def fetch(self, url: str) -> RawCacheEntry:
            self.calls.append(url)
            self.request_count += 1
            name = url.rsplit("/", 1)[-1]
            bodies = {
                "index.json": index_body,
                "0001144204-17-015232.txt": submission_body,
                "primary.htm": b"<html>primary</html>",
                "instance.xml": b"<xbrl/>",
            }
            return cache.store_raw(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers=(("content-type", "application/octet-stream"),),
                body=bodies[name],
                retrieved_at=datetime(2026, 7, 20, 15, 0, tzinfo=UTC),
            )

    client = PrefixMismatchClient()

    record = await SecPilotCollector(
        root=root,
        cache=cache,
        client=client,
        rights_binding=RIGHTS,
    ).collect(candidate)

    archive = "https://www.sec.gov/Archives/edgar/data/1563665/000114420417015232"
    assert client.calls[:2] == [
        f"{archive}/index.json",
        f"{archive}/0001144204-17-015232.txt",
    ]
    assert record.cik == "0001563665"
    assert record.accession == "0001144204-17-015232"
