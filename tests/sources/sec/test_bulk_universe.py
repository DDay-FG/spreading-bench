from __future__ import annotations

import csv
import hashlib
import io
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from spreading_bench.ledger import replay_and_verify
from spreading_bench.sources.sec import bulk_universe
from spreading_bench.sources.sec.bulk_universe import (
    BULK_DATASET_PAGE_URL,
    QUARTERLY_ZIP_URLS,
    BulkSchemaError,
    BulkZipError,
    derive_pilot_population,
    fetch_official_bulk_universe,
    load_bulk_universe_from_manifest,
    parse_submissions_zip,
    write_or_verify_bulk_manifest,
)
from spreading_bench.sources.sec.raw_cache import CacheIntegrityError, RawCache, RawCacheEntry

SUBMISSION_FIELDS = ("adsh", "cik", "sic", "form", "period", "filed")


def submission(
    accession: str,
    cik: str,
    *,
    sic: str = "3571",
    form: str = "10-K",
    period: str = "20171231",
    filed: str = "20180215",
) -> dict[str, str]:
    return {
        "adsh": accession,
        "cik": cik,
        "sic": sic,
        "form": form,
        "period": period,
        "filed": filed,
    }


def quarterly_zip(
    rows: list[dict[str, str]],
    *,
    fields: tuple[str, ...] = SUBMISSION_FIELDS,
    sub_name: str = "sub.txt",
) -> bytes:
    text = io.StringIO(newline="")
    writer = csv.DictWriter(text, fieldnames=fields, delimiter="\t", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({field: row.get(field, "") for field in fields})
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(sub_name, text.getvalue().encode("utf-8"))
        archive.writestr("num.txt", b"adsh\ttag\n")
    return output.getvalue()


def cache_entry(tmp_path: Path, url: str, body: bytes) -> RawCacheEntry:
    return RawCache((tmp_path / "raw").resolve()).store_raw(
        requested_url=url,
        final_url=url,
        status_code=200,
        headers=(("content-type", "application/zip"), ("x-test", "one"), ("x-test", "two")),
        body=body,
        retrieved_at=datetime(2026, 7, 20, 15, 0, tzinfo=UTC),
    )


class RecordingBulkFetcher:
    def __init__(self, cache: RawCache, bodies: dict[str, bytes]) -> None:
        self.cache = cache
        self.bodies = bodies
        self.calls: list[str] = []

    async def fetch(self, url: str) -> RawCacheEntry:
        self.calls.append(url)
        content_type = "text/html" if url == BULK_DATASET_PAGE_URL else "application/zip"
        return self.cache.store_raw(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers=(("content-type", content_type), ("x-duplicate", "a"), ("x-duplicate", "b")),
            body=self.bodies[url],
            retrieved_at=datetime(2026, 7, 20, 15, 0, tzinfo=UTC),
        )


@pytest.mark.asyncio
async def test_official_quarterly_zip_bytes_bind_exact_raw_cache_metadata(tmp_path: Path) -> None:
    zip_bodies = {
        url: quarterly_zip(
            [
                submission(
                    f"{index:010d}-17-000001",
                    str(index),
                    form="10-Q",
                )
            ]
        )
        for index, url in enumerate(QUARTERLY_ZIP_URLS, start=1)
    }
    zip_bodies[QUARTERLY_ZIP_URLS[3]] = quarterly_zip(
        [submission("0000001000-17-000001", "1000", filed="20171220")]
    )
    page = "\n".join(QUARTERLY_ZIP_URLS).encode()
    bodies = {BULK_DATASET_PAGE_URL: page, **zip_bodies}
    cache = RawCache((tmp_path / "raw").resolve())
    fetcher = RecordingBulkFetcher(cache, bodies)

    universe = await fetch_official_bulk_universe(fetcher)

    assert fetcher.calls == [BULK_DATASET_PAGE_URL, *QUARTERLY_ZIP_URLS]
    assert [resource.requested_url for resource in universe.resources] == fetcher.calls
    for resource in universe.resources:
        expected = bodies[resource.requested_url]
        assert resource.body_hash == hashlib.sha256(expected).hexdigest()
        replayed = cache.load(resource.body_hash, resource.metadata_hash)
        assert replayed.body_path.read_bytes() == expected
        assert replayed.headers[-2:] == (("x-duplicate", "a"), ("x-duplicate", "b"))
    assert [candidate.accession for candidate in universe.population.candidates] == [
        "0000001000-17-000001"
    ]


@pytest.mark.asyncio
async def test_bulk_manifest_is_self_verifying_path_free_and_idempotent(tmp_path: Path) -> None:
    zip_bodies = {
        url: quarterly_zip(
            [submission(f"{index:010d}-17-000001", str(index), form="10-Q")]
        )
        for index, url in enumerate(QUARTERLY_ZIP_URLS, start=1)
    }
    zip_bodies[QUARTERLY_ZIP_URLS[3]] = quarterly_zip(
        [submission("0000001000-17-000001", "1000", filed="20171220")]
    )
    cache = RawCache((tmp_path / "external-raw").resolve())
    fetcher = RecordingBulkFetcher(
        cache,
        {
            BULK_DATASET_PAGE_URL: "\n".join(QUARTERLY_ZIP_URLS).encode(),
            **zip_bodies,
        },
    )
    universe = await fetch_official_bulk_universe(fetcher)
    root = tmp_path / "project"

    first = write_or_verify_bulk_manifest(root=root, universe=universe)
    second = write_or_verify_bulk_manifest(root=root, universe=universe)
    reproduced = load_bulk_universe_from_manifest(root=root, cache=cache)

    manifest_path = root / "data/manifests/sec-bulk-universes.jsonl"
    state = replay_and_verify(manifest_path)
    assert first == second
    assert state.record_count == 1
    assert first.population_hash == universe.population.population_hash
    assert first.population_count == universe.population.population_count
    assert first.selection_seed == universe.population.selection_seed
    assert first.release_split is None
    assert str(tmp_path).encode() not in manifest_path.read_bytes()
    assert reproduced == universe

    first_resource = universe.resources[0]
    cache.load(first_resource.body_hash, first_resource.metadata_hash).body_path.write_bytes(
        b"tampered"
    )
    with pytest.raises(CacheIntegrityError, match="hash"):
        load_bulk_universe_from_manifest(root=root, cache=cache)


def test_zip_parser_rejects_corrupt_unsafe_and_duplicate_submissions_members(
    tmp_path: Path,
) -> None:
    corrupt = cache_entry(tmp_path, QUARTERLY_ZIP_URLS[0], b"not-a-zip")
    with pytest.raises(BulkZipError, match="valid ZIP"):
        parse_submissions_zip(corrupt)

    unsafe = cache_entry(
        tmp_path,
        QUARTERLY_ZIP_URLS[1],
        quarterly_zip([], sub_name="../sub.txt"),
    )
    with pytest.raises(BulkZipError, match="unsafe member"):
        parse_submissions_zip(unsafe)

    duplicate_bytes = io.BytesIO()
    with (
        pytest.warns(UserWarning, match="Duplicate name"),
        zipfile.ZipFile(duplicate_bytes, "w") as archive,
    ):
        archive.writestr("sub.txt", "\t".join(SUBMISSION_FIELDS) + "\n")
        archive.writestr("sub.txt", "\t".join(SUBMISSION_FIELDS) + "\n")
    duplicate = cache_entry(tmp_path, QUARTERLY_ZIP_URLS[2], duplicate_bytes.getvalue())
    with pytest.raises(BulkZipError, match=r"exactly one sub\.txt"):
        parse_submissions_zip(duplicate)


def test_zip_parser_rejects_archives_over_the_member_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bulk_universe, "MAX_BULK_ZIP_MEMBERS", 1, raising=False)
    entry = cache_entry(
        tmp_path,
        QUARTERLY_ZIP_URLS[0],
        quarterly_zip([]),
    )

    with pytest.raises(BulkZipError, match="member limit"):
        parse_submissions_zip(entry)


def test_zip_parser_rejects_archives_over_the_total_uncompressed_size_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        bulk_universe,
        "MAX_BULK_ZIP_UNCOMPRESSED_BYTES",
        1,
        raising=False,
    )
    entry = cache_entry(
        tmp_path,
        QUARTERLY_ZIP_URLS[0],
        quarterly_zip([]),
    )

    with pytest.raises(BulkZipError, match="uncompressed size limit"):
        parse_submissions_zip(entry)


def test_zip_parser_rejects_an_oversized_uncompressed_submissions_member(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        bulk_universe,
        "MAX_BULK_SUBMISSIONS_BYTES",
        1,
        raising=False,
    )
    entry = cache_entry(
        tmp_path,
        QUARTERLY_ZIP_URLS[0],
        quarterly_zip([]),
    )

    with pytest.raises(BulkZipError, match=r"sub\.txt uncompressed size limit"):
        parse_submissions_zip(entry)


def test_submissions_parser_rejects_missing_required_schema(tmp_path: Path) -> None:
    missing_filed = tuple(field for field in SUBMISSION_FIELDS if field != "filed")
    entry = cache_entry(
        tmp_path,
        QUARTERLY_ZIP_URLS[0],
        quarterly_zip([], fields=missing_filed),
    )

    with pytest.raises(BulkSchemaError, match="required columns"):
        parse_submissions_zip(entry)


def test_population_hash_and_rank_are_independent_of_quarter_and_row_order(
    tmp_path: Path,
) -> None:
    first_rows = [
        submission("0000001000-17-000001", "1000", filed="20171220"),
        submission("0000002000-17-000001", "2000", sic="2834", filed="20170301"),
    ]
    second_rows = [submission("0000003000-17-000001", "3000", sic="7372")]
    first = parse_submissions_zip(
        cache_entry(tmp_path, QUARTERLY_ZIP_URLS[0], quarterly_zip(first_rows))
    )
    second = parse_submissions_zip(
        cache_entry(tmp_path, QUARTERLY_ZIP_URLS[1], quarterly_zip(second_rows))
    )
    reordered_first = parse_submissions_zip(
        cache_entry(tmp_path, QUARTERLY_ZIP_URLS[2], quarterly_zip(list(reversed(first_rows))))
    )

    forward = derive_pilot_population((*first, *second))
    reverse = derive_pilot_population((*second, *reversed(reordered_first)))

    assert forward.population_hash == reverse.population_hash
    assert forward.candidates == reverse.candidates
    assert forward.population_count == 3
    assert all(candidate.release_split is None for candidate in forward.candidates)


def test_population_keeps_only_eligible_fiscal_2017_operating_company_annuals(
    tmp_path: Path,
) -> None:
    rows = [
        submission("0000001000-17-000001", "1000"),
        submission("0000002000-17-000001", "2000", sic="6021"),
        submission("0000003000-17-000001", "3000", sic="4911"),
        submission("0000004000-17-000001", "4000", period="20161231"),
        submission("0000005000-17-000001", "5000", form="10-Q"),
    ]
    parsed = parse_submissions_zip(
        cache_entry(tmp_path, QUARTERLY_ZIP_URLS[0], quarterly_zip(rows))
    )

    population = derive_pilot_population(parsed)

    assert [candidate.accession for candidate in population.candidates] == [
        "0000001000-17-000001"
    ]


def test_population_preserves_filer_cik_when_accession_prefix_differs(
    tmp_path: Path,
) -> None:
    entry = cache_entry(
        tmp_path,
        QUARTERLY_ZIP_URLS[0],
        quarterly_zip(
            [
                submission(
                    "0001144204-17-015232",
                    "1563665",
                    period="20171231",
                    filed="20180317",
                )
            ]
        ),
    )

    population = derive_pilot_population(parse_submissions_zip(entry))

    assert population.population_count == 1
    assert population.candidates[0].cik == "0001563665"
    assert population.candidates[0].accession == "0001144204-17-015232"


def test_timely_2018q1_amendment_links_to_fiscal_2017_original(tmp_path: Path) -> None:
    original = parse_submissions_zip(
        cache_entry(
            tmp_path,
            QUARTERLY_ZIP_URLS[3],
            quarterly_zip(
                [submission("0000001000-17-000001", "1000", filed="20171220")]
            ),
        )
    )
    amendment = parse_submissions_zip(
        cache_entry(
            tmp_path,
            QUARTERLY_ZIP_URLS[4],
            quarterly_zip(
                [
                    submission(
                        "0000001000-18-000002",
                        "1000",
                        form="10-K/A",
                        filed="20180130",
                    )
                ]
            ),
        )
    )

    population = derive_pilot_population((*amendment, *original))

    assert population.population_count == 1
    selected = population.candidates[0]
    assert selected.accession == "0000001000-18-000002"
    assert selected.amendment_parent_accession == "0000001000-17-000001"
    assert selected.amendment_lineage == (
        "0000001000-17-000001",
        "0000001000-18-000002",
    )
