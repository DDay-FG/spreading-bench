from __future__ import annotations

import csv
import gzip
import hashlib
import io
import re
import zipfile
import zlib
from collections.abc import Iterable
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Final, Literal, Protocol
from urllib.parse import urlparse

import orjson
from pydantic import Field, model_validator

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import append_jsonl, replay_and_verify
from spreading_bench.sources.sec.raw_cache import CacheIntegrityError, RawCache, RawCacheEntry
from spreading_bench.sources.sec.selection import (
    SELECTION_RULE_ID,
    SELECTION_SEED,
    PilotCandidate,
    select_2017_pilot_candidates,
)

BULK_DATASET_PAGE_URL: Final = (
    "https://www.sec.gov/data-research/sec-markets-data/financial-statement-data-sets"
)
QUARTERLY_ZIP_URLS: Final = tuple(
    f"https://www.sec.gov/files/dera/data/financial-statement-data-sets/{quarter}.zip"
    for quarter in ("2017q1", "2017q2", "2017q3", "2017q4", "2018q1")
)
BULK_PARSER_VERSION: Final = "sbsec-bulk-submissions.v0"
MAX_BULK_ZIP_MEMBERS: Final = 8
MAX_BULK_ZIP_UNCOMPRESSED_BYTES: Final = 512 * 1024 * 1024
MAX_BULK_SUBMISSIONS_BYTES: Final = 8 * 1024 * 1024
REQUIRED_SUBMISSION_FIELDS: Final = frozenset(
    {"adsh", "cik", "sic", "form", "period", "filed"}
)


class BulkZipError(ValueError):
    """Raised when an official quarterly payload is not a safe, valid ZIP."""


class BulkSchemaError(ValueError):
    """Raised when a quarterly sub.txt contract does not verify."""


class BulkFetcher(Protocol):
    async def fetch(self, url: str) -> RawCacheEntry: ...


class BulkSubmission(FrozenRecord):
    accession: str = Field(pattern=r"^[0-9]{10}-[0-9]{2}-[0-9]{6}$")
    cik: str = Field(pattern=r"^[0-9]{10}$")
    sic: int | None = Field(default=None, ge=100, le=9999)
    form: Literal["10-K", "10-K/A"]
    period: date
    filed: date
    quarterly_zip_url: str = Field(pattern=r"^https://www\.sec\.gov/")


class BulkResource(FrozenRecord):
    role: Literal["bulk-dataset-page", "bulk-quarterly-zip"]
    sequence: int = Field(ge=1)
    requested_url: str = Field(pattern=r"^https://www\.sec\.gov/")
    final_url: str = Field(pattern=r"^https://www\.sec\.gov/")
    http_status: int = Field(ge=100, le=599)
    retrieved_at: datetime
    body_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    metadata_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    byte_count: int = Field(ge=0)
    header_count: int = Field(ge=0)
    client_policy_version: str

    @classmethod
    def from_entry(
        cls,
        *,
        role: Literal["bulk-dataset-page", "bulk-quarterly-zip"],
        sequence: int,
        expected_url: str,
        entry: RawCacheEntry,
    ) -> BulkResource:
        body = _verified_wire_body(entry)
        if entry.requested_url != expected_url:
            raise BulkSchemaError("bulk response does not bind the requested official URL")
        if entry.status_code != 200:
            raise BulkSchemaError("bulk response status is not HTTP 200")
        return cls(
            role=role,
            sequence=sequence,
            requested_url=entry.requested_url,
            final_url=entry.final_url,
            http_status=entry.status_code,
            retrieved_at=entry.retrieved_at,
            body_hash=entry.body_hash,
            metadata_hash=entry.metadata_hash,
            byte_count=len(body),
            header_count=len(entry.headers),
            client_policy_version=entry.client_policy_version,
        )


class PilotPopulation(FrozenRecord):
    parser_version: Literal["sbsec-bulk-submissions.v0"] = BULK_PARSER_VERSION
    selection_version: Literal["sec-pilot-2017-deterministic-v0"] = SELECTION_RULE_ID
    selection_seed: str = SELECTION_SEED
    population_count: int = Field(ge=0)
    population_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    release_split: None = None
    candidates: tuple[PilotCandidate, ...]

    @model_validator(mode="after")
    def count_matches_candidates(self) -> PilotPopulation:
        if self.population_count != len(self.candidates):
            raise ValueError("bulk population count does not match candidates")
        if self.population_hash != _population_hash(self.candidates):
            raise ValueError("bulk population hash does not match candidates")
        return self


class OfficialBulkUniverse(FrozenRecord):
    resources: tuple[BulkResource, ...]
    population: PilotPopulation


class BulkUniverseManifest(FrozenRecord):
    schema_version: Literal["sbsec-bulk-universe.v0"] = "sbsec-bulk-universe.v0"
    manifest_id: str = Field(pattern=r"^sec-bulk-universe-[0-9]{8}$")
    universe_id: Literal["sec-fiscal-2017-pilot-universe-v0"] = (
        "sec-fiscal-2017-pilot-universe-v0"
    )
    official_page_url: str = Field(pattern=r"^https://www\.sec\.gov/")
    quarterly_zip_urls: tuple[str, ...]
    resources: tuple[BulkResource, ...]
    parser_version: Literal["sbsec-bulk-submissions.v0"] = BULK_PARSER_VERSION
    selection_version: Literal["sec-pilot-2017-deterministic-v0"] = SELECTION_RULE_ID
    selection_seed: str = SELECTION_SEED
    population_count: int = Field(ge=0)
    population_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    release_split: None = None
    created_at: datetime

    @model_validator(mode="after")
    def fixed_contract_verifies(self) -> BulkUniverseManifest:
        if self.official_page_url != BULK_DATASET_PAGE_URL:
            raise ValueError("bulk manifest official page URL changed")
        if self.quarterly_zip_urls != QUARTERLY_ZIP_URLS:
            raise ValueError("bulk manifest quarterly URL set changed")
        if len(self.resources) != 1 + len(QUARTERLY_ZIP_URLS):
            raise ValueError("bulk manifest resource count changed")
        expected_urls = (BULK_DATASET_PAGE_URL, *QUARTERLY_ZIP_URLS)
        if tuple(resource.requested_url for resource in self.resources) != expected_urls:
            raise ValueError("bulk manifest resources are not in fixed official order")
        if self.selection_seed != SELECTION_SEED:
            raise ValueError("bulk manifest selection seed changed")
        return self


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _verified_wire_body(entry: RawCacheEntry) -> bytes:
    try:
        body = entry.body_path.read_bytes()
        metadata = entry.metadata_path.read_bytes()
    except OSError as error:
        raise CacheIntegrityError("bulk raw cache object is incomplete") from error
    if _sha256(body) != entry.body_hash:
        raise CacheIntegrityError("bulk raw cache body hash does not match")
    if _sha256(metadata) != entry.metadata_hash:
        raise CacheIntegrityError("bulk raw cache metadata hash does not match")
    return body


def _decoded_body(entry: RawCacheEntry) -> bytes:
    body = _verified_wire_body(entry)
    encodings: list[str] = []
    for key, value in entry.headers:
        if key.casefold() == "content-encoding":
            encodings.extend(item.strip().casefold() for item in value.split(",") if item.strip())
    for encoding in reversed(encodings):
        if encoding == "gzip":
            body = gzip.decompress(body)
        elif encoding == "deflate":
            try:
                body = zlib.decompress(body)
            except zlib.error:
                body = zlib.decompress(body, -zlib.MAX_WBITS)
        elif encoding != "identity":
            raise BulkSchemaError(f"unsupported bulk content encoding: {encoding}")
    return body


def _safe_zip_members(archive: zipfile.ZipFile) -> tuple[zipfile.ZipInfo, ...]:
    members = tuple(archive.infolist())
    if len(members) > MAX_BULK_ZIP_MEMBERS:
        raise BulkZipError("quarterly ZIP exceeds the member limit")
    if sum(member.file_size for member in members) > MAX_BULK_ZIP_UNCOMPRESSED_BYTES:
        raise BulkZipError("quarterly ZIP exceeds the uncompressed size limit")
    for member in members:
        name = member.filename
        path = PurePosixPath(name)
        if (
            not name
            or "\\" in name
            or path.is_absolute()
            or ".." in path.parts
            or any(part in {"", "."} for part in path.parts)
        ):
            raise BulkZipError("quarterly ZIP contains an unsafe member")
    if sum(member.filename == "sub.txt" for member in members) != 1:
        raise BulkZipError("quarterly ZIP must contain exactly one sub.txt")
    submissions = next(member for member in members if member.filename == "sub.txt")
    if submissions.file_size > MAX_BULK_SUBMISSIONS_BYTES:
        raise BulkZipError("quarterly ZIP exceeds the sub.txt uncompressed size limit")
    return members


def _parse_yyyymmdd(value: str, *, field: str, row_number: int) -> date:
    if not re.fullmatch(r"[0-9]{8}", value):
        raise BulkSchemaError(f"sub.txt {field} is malformed at row {row_number}")
    try:
        return datetime.strptime(value, "%Y%m%d").date()
    except ValueError as error:
        raise BulkSchemaError(f"sub.txt {field} is malformed at row {row_number}") from error


def parse_submissions_zip(entry: RawCacheEntry) -> tuple[BulkSubmission, ...]:
    body = _decoded_body(entry)
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            _safe_zip_members(archive)
            if archive.testzip() is not None:
                raise BulkZipError("quarterly ZIP member CRC does not verify")
            sub_bytes = archive.read("sub.txt")
    except BulkZipError:
        raise
    except (KeyError, OSError, RuntimeError, zipfile.BadZipFile) as error:
        raise BulkZipError("quarterly response is not a valid ZIP") from error

    try:
        text = sub_bytes.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as error:
        raise BulkSchemaError("sub.txt is not valid UTF-8") from error
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter="\t")
    fields = reader.fieldnames
    if fields is None or len(fields) != len(set(fields)) or not REQUIRED_SUBMISSION_FIELDS.issubset(
        fields
    ):
        raise BulkSchemaError("sub.txt does not contain the required columns")

    submissions: list[BulkSubmission] = []
    for row_number, row in enumerate(reader, start=2):
        if None in row:
            raise BulkSchemaError(f"sub.txt row {row_number} has extra fields")
        form = (row.get("form") or "").strip()
        if form not in {"10-K", "10-K/A"}:
            continue
        normalized_form: Literal["10-K", "10-K/A"] = (
            "10-K/A" if form == "10-K/A" else "10-K"
        )
        accession = (row.get("adsh") or "").strip()
        cik_value = (row.get("cik") or "").strip()
        sic_value = (row.get("sic") or "").strip()
        if not cik_value.isdigit() or len(cik_value) > 10:
            raise BulkSchemaError(f"sub.txt CIK is malformed at row {row_number}")
        cik = cik_value.zfill(10)
        sic: int | None
        if not sic_value:
            sic = None
        elif sic_value.isdigit():
            sic = int(sic_value)
        else:
            raise BulkSchemaError(f"sub.txt SIC is malformed at row {row_number}")
        try:
            submissions.append(
                BulkSubmission(
                    accession=accession,
                    cik=cik,
                    sic=sic,
                    form=normalized_form,
                    period=_parse_yyyymmdd(
                        (row.get("period") or "").strip(),
                        field="period",
                        row_number=row_number,
                    ),
                    filed=_parse_yyyymmdd(
                        (row.get("filed") or "").strip(),
                        field="filed",
                        row_number=row_number,
                    ),
                    quarterly_zip_url=entry.requested_url,
                )
            )
        except ValueError as error:
            raise BulkSchemaError(
                f"sub.txt annual filing is malformed at row {row_number}"
            ) from error
    return tuple(submissions)


def _population_hash(candidates: Iterable[PilotCandidate]) -> str:
    payload = [candidate.model_dump(mode="json") for candidate in candidates]
    return _sha256(orjson.dumps(payload, option=orjson.OPT_SORT_KEYS) + b"\n")


def derive_pilot_population(submissions: Iterable[BulkSubmission]) -> PilotPopulation:
    by_accession: dict[str, BulkSubmission] = {}
    for submission in submissions:
        prior = by_accession.get(submission.accession)
        if prior is not None and prior != submission:
            raise BulkSchemaError("quarterly submissions conflict for one accession")
        by_accession[submission.accession] = submission

    annuals = tuple(
        submission
        for submission in by_accession.values()
        if submission.period.year == 2017 and submission.sic is not None
    )
    originals_by_period: dict[tuple[str, date], list[BulkSubmission]] = {}
    for submission in annuals:
        if submission.form == "10-K":
            originals_by_period.setdefault((submission.cik, submission.period), []).append(
                submission
            )

    payloads: list[dict[str, object]] = []
    for submission in annuals:
        parent: str | None = None
        if submission.form == "10-K/A":
            possible_parents = sorted(
                (
                    original
                    for original in originals_by_period.get(
                        (submission.cik, submission.period), []
                    )
                    if 0 <= (submission.filed - original.filed).days <= 90
                ),
                key=lambda original: (original.filed, original.accession),
            )
            if not possible_parents:
                continue
            parent = possible_parents[-1].accession
        payloads.append(
            {
                "cik": submission.cik,
                "accession": submission.accession,
                "form": submission.form,
                "filing_date": submission.filed,
                "fiscal_year": submission.period.year,
                "sic": submission.sic,
                "amendment_parent_accession": parent,
            }
        )

    candidates = (
        select_2017_pilot_candidates(payloads, limit=len(payloads)) if payloads else ()
    )
    return PilotPopulation(
        population_count=len(candidates),
        population_hash=_population_hash(candidates),
        candidates=candidates,
    )


def _validate_dataset_page(entry: RawCacheEntry) -> None:
    body = _decoded_body(entry)
    missing = [
        url
        for url in QUARTERLY_ZIP_URLS
        if url.encode() not in body and urlparse(url).path.encode() not in body
    ]
    if missing:
        raise BulkSchemaError("official bulk dataset page omits a required quarterly ZIP link")


async def fetch_official_bulk_universe(fetcher: BulkFetcher) -> OfficialBulkUniverse:
    page_entry = await fetcher.fetch(BULK_DATASET_PAGE_URL)
    _validate_dataset_page(page_entry)
    resources = [
        BulkResource.from_entry(
            role="bulk-dataset-page",
            sequence=1,
            expected_url=BULK_DATASET_PAGE_URL,
            entry=page_entry,
        )
    ]
    submissions: list[BulkSubmission] = []
    for sequence, url in enumerate(QUARTERLY_ZIP_URLS, start=2):
        entry = await fetcher.fetch(url)
        resources.append(
            BulkResource.from_entry(
                role="bulk-quarterly-zip",
                sequence=sequence,
                expected_url=url,
                entry=entry,
            )
        )
        submissions.extend(parse_submissions_zip(entry))
    return OfficialBulkUniverse(
        resources=tuple(resources),
        population=derive_pilot_population(submissions),
    )


def _manifest_from_universe(
    universe: OfficialBulkUniverse,
    *,
    created_at: datetime,
) -> BulkUniverseManifest:
    population = universe.population
    return BulkUniverseManifest(
        manifest_id="sec-bulk-universe-00000001",
        official_page_url=BULK_DATASET_PAGE_URL,
        quarterly_zip_urls=QUARTERLY_ZIP_URLS,
        resources=universe.resources,
        population_count=population.population_count,
        population_hash=population.population_hash,
        created_at=created_at,
    )


def write_or_verify_bulk_manifest(
    *,
    root: Path,
    universe: OfficialBulkUniverse,
) -> BulkUniverseManifest:
    path = root / "data/manifests/sec-bulk-universes.jsonl"
    state = replay_and_verify(path)
    if state.record_count == 0:
        manifest = _manifest_from_universe(universe, created_at=datetime.now(UTC))
        append_jsonl(path, manifest)
        return manifest
    if state.record_count != 1:
        raise BulkSchemaError("bulk universe ledger must contain exactly one manifest")
    manifest = BulkUniverseManifest.model_validate(state.payloads[0])
    expected = _manifest_from_universe(universe, created_at=manifest.created_at)
    if expected != manifest:
        raise BulkSchemaError("bulk universe differs from the immutable manifest")
    return manifest


def load_bulk_universe_from_manifest(
    *,
    root: Path,
    cache: RawCache,
) -> OfficialBulkUniverse:
    state = replay_and_verify(root / "data/manifests/sec-bulk-universes.jsonl")
    if state.record_count != 1:
        raise BulkSchemaError("bulk universe manifest is absent or ambiguous")
    manifest = BulkUniverseManifest.model_validate(state.payloads[0])
    entries: list[RawCacheEntry] = []
    reproduced_resources: list[BulkResource] = []
    for resource in manifest.resources:
        entry = cache.load(resource.body_hash, resource.metadata_hash)
        reproduced = BulkResource.from_entry(
            role=resource.role,
            sequence=resource.sequence,
            expected_url=resource.requested_url,
            entry=entry,
        )
        if reproduced != resource:
            raise CacheIntegrityError("bulk manifest resource differs from the raw cache")
        entries.append(entry)
        reproduced_resources.append(reproduced)
    _validate_dataset_page(entries[0])
    submissions = [
        submission
        for entry in entries[1:]
        for submission in parse_submissions_zip(entry)
    ]
    population = derive_pilot_population(submissions)
    if (
        population.population_count != manifest.population_count
        or population.population_hash != manifest.population_hash
        or population.parser_version != manifest.parser_version
        or population.selection_version != manifest.selection_version
        or population.selection_seed != manifest.selection_seed
        or population.release_split is not None
    ):
        raise BulkSchemaError("bulk candidate population does not reproduce from raw bytes")
    return OfficialBulkUniverse(
        resources=tuple(reproduced_resources),
        population=population,
    )
