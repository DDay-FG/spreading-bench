from __future__ import annotations

import gzip
import hashlib
import re
import zlib
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol
from urllib.parse import quote

import httpx
import orjson
from pydantic import Field, model_validator

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ids import PACKET_PATTERN, IdRegistry
from spreading_bench.ledger import LedgerIntegrityError, append_jsonl, replay_and_verify
from spreading_bench.pilot.blocklist import PilotBlocklist
from spreading_bench.sources.sec.manifest import (
    FilingRawBundle,
    ResourceRole,
    SourceRecord,
    SourceResource,
)
from spreading_bench.sources.sec.raw_cache import CacheIntegrityError, RawCache, RawCacheEntry
from spreading_bench.sources.sec.rights import validate_sec_rights_evidence
from spreading_bench.sources.sec.selection import SELECTION_SEED, PilotCandidate


class SecFetcher(Protocol):
    async def fetch(self, url: str) -> RawCacheEntry: ...


class CollectorFactory(Protocol):
    def __call__(self, contact: str) -> SecPilotCollector: ...


class PilotCollector(Protocol):
    @property
    def request_count(self) -> int | None: ...

    @property
    def retry_count(self) -> int | None: ...

    async def collect(self, candidate: PilotCandidate) -> SourceRecord: ...


class FilingRightsBinding(FrozenRecord):
    data_license_code: str = Field(min_length=1)
    data_license_note: str = Field(min_length=1)
    data_license_ref: str = Field(pattern=r"^https://www\.sec\.gov/")
    data_license_ref_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class PilotAttemptEvent(FrozenRecord):
    schema_version: Literal["sbsec-pilot-attempt.v0"] = "sbsec-pilot-attempt.v0"
    event_id: str = Field(pattern=r"^pilot-attempt-event-[0-9]{8}$")
    attempt_id: str = Field(pattern=r"^pilot-attempt-[0-9]{8}$")
    state: Literal["started", "completed", "failed"]
    packet_id: str = Field(pattern=r"^packet-[0-9]{8}$")
    cik: str = Field(pattern=r"^[0-9]{10}$")
    accession: str = Field(pattern=r"^[0-9]{10}-[0-9]{2}-[0-9]{6}$")
    event_at: datetime
    request_count_total: int | None = Field(default=None, ge=0)
    retry_count_total: int | None = Field(default=None, ge=0)
    request_count_delta: int | None = Field(default=None, ge=0)
    retry_count_delta: int | None = Field(default=None, ge=0)
    failure_type: str | None = None
    failure_message: str | None = Field(default=None, max_length=500)
    failure_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def state_fields_verify(self) -> PilotAttemptEvent:
        failure_fields = (
            self.failure_type,
            self.failure_message,
            self.failure_fingerprint,
        )
        if self.state == "started" and (
            self.request_count_delta is not None
            or self.retry_count_delta is not None
            or any(value is not None for value in failure_fields)
        ):
            raise ValueError("started attempt events cannot contain terminal fields")
        if self.state == "completed" and any(value is not None for value in failure_fields):
            raise ValueError("completed attempt events cannot contain failure fields")
        if self.state == "failed" and any(value is None for value in failure_fields):
            raise ValueError("failed attempt events require complete failure evidence")
        return self


class PilotBatchPlan(FrozenRecord):
    target: int = Field(ge=1, le=100)
    batch_size: int = Field(ge=1, le=20)
    completed_count: int = Field(ge=0)
    candidates: tuple[PilotCandidate, ...]


class PilotBatchResult(FrozenRecord):
    target: int = Field(ge=1, le=100)
    batch_size: int = Field(ge=1, le=20)
    starting_completed: int = Field(ge=0)
    touched: int = Field(ge=0)
    completed: int = Field(ge=0)
    failed: int = Field(ge=0)
    requests: int | None = Field(default=None, ge=0)
    retries: int | None = Field(default=None, ge=0)
    completed_accessions: tuple[str, ...]
    failed_accessions: tuple[str, ...]


class PilotStopConditionError(RuntimeError):
    """Raised when the authorized pilot's explicit stop threshold is reached."""


class SubmissionDocument(FrozenRecord):
    document_type: str
    sequence: int = Field(ge=1)
    filename: str
    role: ResourceRole


class SubmissionMetadata(FrozenRecord):
    cik: str
    form: str
    filing_date: datetime
    fiscal_year: int
    sic: int
    primary_document: SubmissionDocument
    xbrl_documents: tuple[SubmissionDocument, ...]


_URL_TOKEN = re.compile(r"(?i)\b(?:https?|file)://[^\s<>'\"]+")
_POSIX_PATH_TOKEN = re.compile(r"(?<![A-Za-z0-9._-])/(?!/)[^\s<>'\"),;:]+")
_WINDOWS_PATH_TOKEN = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:[A-Z]:\\(?:[^\\\s<>'\"]+\\)*[^\\\s<>'\"]*)"
)


def _normalized_attempt_failure(error: Exception) -> tuple[str, str]:
    failure_type = type(error).__name__
    if isinstance(error, httpx.HTTPError):
        return failure_type, "SEC transport request failed"
    message = " ".join(str(error).split()) or "failure raised without a message"
    message = _URL_TOKEN.sub("<url>", message)
    message = _POSIX_PATH_TOKEN.sub("<local-path>", message)
    message = _WINDOWS_PATH_TOKEN.sub("<local-path>", message)
    return failure_type, message[:500]


def filing_rights_binding(root: Path) -> FilingRightsBinding:
    evidence = validate_sec_rights_evidence(root)
    records = [
        record
        for record in evidence.records
        if record.purpose == "public-filing-access-and-reuse"
    ]
    if len(records) != 1:
        raise ValueError("SEC filing rights evidence is not uniquely bound")
    record = records[0]
    return FilingRightsBinding(
        data_license_code=record.data_license_code,
        data_license_note=record.data_license_note,
        data_license_ref=record.data_license_ref,
        data_license_ref_hash=record.data_license_ref_hash,
    )


def _decode_raw_entry(entry: RawCacheEntry) -> bytes:
    body = entry.body_path.read_bytes()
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
            raise ValueError(f"unsupported SEC content encoding: {encoding}")
    return body


def _archive_root(candidate: PilotCandidate) -> str:
    accession_compact = candidate.accession.replace("-", "")
    return (
        "https://www.sec.gov/Archives/edgar/data/"
        f"{int(candidate.cik)}/{accession_compact}"
    )


def _safe_filename(value: str) -> str:
    filename = value.strip()
    if not filename or filename in {".", ".."} or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]*", filename
    ):
        raise ValueError("SEC submission contains an unsafe resource filename")
    return filename


def _resource_url(archive_root: str, filename: str) -> str:
    return f"{archive_root}/{quote(_safe_filename(filename), safe='._-')}"


def _required_header(body: bytes, label: bytes) -> str:
    pattern = re.compile(rb"(?im)^[ \t]*" + re.escape(label) + rb":\s*([^\r\n]+)")
    match = pattern.search(body)
    if match is None:
        raise ValueError(f"SEC submission omits {label.decode('ascii').casefold()}")
    return match.group(1).decode("ascii", errors="strict").strip()


def _xbrl_role(document_type: str) -> ResourceRole | None:
    suffix = document_type.casefold().removeprefix("ex-101.")
    roles: dict[str, ResourceRole] = {
        "ins": "xbrl-instance",
        "sch": "xbrl-schema",
        "cal": "xbrl-calculation",
        "def": "xbrl-definition",
        "lab": "xbrl-label",
        "pre": "xbrl-presentation",
    }
    if document_type.casefold().startswith("ex-101."):
        return roles.get(suffix, "xbrl-other")
    return None


def _parse_documents(
    body: bytes, form: str
) -> tuple[SubmissionDocument, tuple[SubmissionDocument, ...]]:
    documents: list[SubmissionDocument] = []
    for match in re.finditer(rb"(?is)<DOCUMENT>(.*?)</DOCUMENT>", body):
        block = match.group(1)
        type_match = re.search(rb"(?im)^[ \t]*<TYPE>\s*([^\r\n<]+)", block)
        sequence_match = re.search(rb"(?im)^[ \t]*<SEQUENCE>\s*([0-9]+)", block)
        filename_match = re.search(rb"(?im)^[ \t]*<FILENAME>\s*([^\r\n<]+)", block)
        if type_match is None or filename_match is None:
            continue
        document_type = type_match.group(1).decode("ascii", errors="strict").strip()
        filename = _safe_filename(
            filename_match.group(1).decode("ascii", errors="strict").strip()
        )
        role: ResourceRole | None = (
            "primary-document" if document_type == form else _xbrl_role(document_type)
        )
        if role is not None:
            if sequence_match is None:
                raise ValueError("selected SEC document omits its sequence")
            documents.append(
                SubmissionDocument(
                    document_type=document_type,
                    sequence=int(sequence_match.group(1)),
                    filename=filename,
                    role=role,
                )
            )
    primary = sorted(
        (document for document in documents if document.role == "primary-document"),
        key=lambda document: (document.sequence, document.filename),
    )
    xbrl = tuple(document for document in documents if document.role.startswith("xbrl-"))
    if not primary:
        raise ValueError("SEC submission must identify a primary document")
    if len(primary) > 1 and primary[0].sequence == primary[1].sequence:
        raise ValueError("SEC submission repeats the lowest primary document sequence")
    if not xbrl:
        raise ValueError("SEC submission has no referenced XBRL resources")
    filenames = [primary[0].filename, *(document.filename for document in xbrl)]
    if len(filenames) != len(set(filenames)):
        raise ValueError("SEC submission repeats a selected resource filename")
    return primary[0], xbrl


def parse_submission_metadata(entry: RawCacheEntry) -> SubmissionMetadata:
    body = _decode_raw_entry(entry)
    form = _required_header(body, b"CONFORMED SUBMISSION TYPE")
    period = _required_header(body, b"CONFORMED PERIOD OF REPORT")
    filing_date = _required_header(body, b"FILED AS OF DATE")
    cik = _required_header(body, b"CENTRAL INDEX KEY").zfill(10)
    sic_value = _required_header(body, b"STANDARD INDUSTRIAL CLASSIFICATION")
    sic_match = re.search(r"\[([0-9]{3,4})\]\s*$", sic_value)
    if sic_match is None:
        raise ValueError("SEC submission has no parseable SIC")
    if not re.fullmatch(r"[0-9]{8}", period) or not re.fullmatch(r"[0-9]{8}", filing_date):
        raise ValueError("SEC submission dates must use YYYYMMDD")
    primary, xbrl = _parse_documents(body, form)
    return SubmissionMetadata(
        cik=cik,
        form=form,
        filing_date=datetime.strptime(filing_date, "%Y%m%d"),
        fiscal_year=int(period[:4]),
        sic=int(sic_match.group(1)),
        primary_document=primary,
        xbrl_documents=xbrl,
    )


def _index_names(entry: RawCacheEntry) -> frozenset[str]:
    try:
        payload = orjson.loads(_decode_raw_entry(entry))
        items = payload["directory"]["item"]
        names = frozenset(_safe_filename(str(item["name"])) for item in items)
    except (KeyError, TypeError, orjson.JSONDecodeError) as error:
        raise ValueError("SEC filing index JSON does not verify") from error
    if not names:
        raise ValueError("SEC filing index is empty")
    return names


def _next_packet_id(path: Path) -> str:
    ordinals = []
    for identifier in IdRegistry(path).identifiers:
        match = PACKET_PATTERN.fullmatch(identifier)
        if match is not None:
            ordinals.append(int(match.group(1)))
    return f"packet-{(max(ordinals, default=0) + 1):08d}"


def _client_counter(client: object, name: str) -> int | None:
    value = getattr(client, name, None)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _append_attempt_start(
    *,
    path: Path,
    client: SecFetcher,
    candidate: PilotCandidate,
    packet_id: str,
) -> PilotAttemptEvent:
    state = replay_and_verify(path)
    attempt_number = (
        sum(payload.get("state") == "started" for payload in state.payloads) + 1
    )
    event = PilotAttemptEvent(
        event_id=f"pilot-attempt-event-{state.record_count + 1:08d}",
        attempt_id=f"pilot-attempt-{attempt_number:08d}",
        state="started",
        packet_id=packet_id,
        cik=candidate.cik,
        accession=candidate.accession,
        event_at=datetime.now(UTC),
        request_count_total=_client_counter(client, "request_count"),
        retry_count_total=_client_counter(client, "retry_count"),
    )
    append_jsonl(path, event)
    return event


def _append_attempt_terminal(
    *,
    path: Path,
    client: SecFetcher,
    started: PilotAttemptEvent,
    state_value: Literal["completed", "failed"],
    error: Exception | None = None,
) -> PilotAttemptEvent:
    state = replay_and_verify(path)
    request_total = _client_counter(client, "request_count")
    retry_total = _client_counter(client, "retry_count")
    request_delta = (
        request_total - started.request_count_total
        if request_total is not None and started.request_count_total is not None
        else None
    )
    retry_delta = (
        retry_total - started.retry_count_total
        if retry_total is not None and started.retry_count_total is not None
        else None
    )
    failure_type: str | None = None
    failure_message: str | None = None
    if error is not None:
        failure_type, failure_message = _normalized_attempt_failure(error)
    failure_fingerprint = (
        hashlib.sha256(f"{failure_type}:{failure_message}".encode()).hexdigest()
        if error is not None
        else None
    )
    event = PilotAttemptEvent(
        event_id=f"pilot-attempt-event-{state.record_count + 1:08d}",
        attempt_id=started.attempt_id,
        state=state_value,
        packet_id=started.packet_id,
        cik=started.cik,
        accession=started.accession,
        event_at=datetime.now(UTC),
        request_count_total=request_total,
        retry_count_total=retry_total,
        request_count_delta=request_delta,
        retry_count_delta=retry_delta,
        failure_type=failure_type,
        failure_message=failure_message,
        failure_fingerprint=failure_fingerprint,
    )
    append_jsonl(path, event)
    return event


def _candidate_rank(candidate: PilotCandidate) -> tuple[str, str, str]:
    digest = hashlib.sha256(
        f"{SELECTION_SEED}:{candidate.cik}:{candidate.accession}".encode()
    ).hexdigest()
    return digest, candidate.cik, candidate.accession


def plan_pilot_batch(
    *,
    root: Path,
    candidates: Iterable[PilotCandidate],
    target: int,
    batch_size: int,
) -> PilotBatchPlan:
    if not 1 <= target <= 100:
        raise ValueError("pilot target must be between 1 and 100")
    if not 1 <= batch_size <= 20:
        raise ValueError("pilot batch size must be between 1 and 20")
    manifests = root.resolve() / "data/manifests"
    source_state = replay_and_verify(manifests / "sec-source-records.jsonl")
    source_records = tuple(
        SourceRecord.model_validate(payload) for payload in source_state.payloads
    )
    source_accessions = {record.accession for record in source_records}
    source_ciks = {record.cik for record in source_records}
    if len(source_accessions) != len(source_records):
        raise ValueError("pilot source ledger repeats an accession")
    blocked = replay_and_verify(manifests / "pilot-blocklist.jsonl").payloads
    blocked_accessions = {str(payload["accession_display"]) for payload in blocked}
    blocked_ciks = {str(payload["cik"]) for payload in blocked}

    normalized = tuple(PilotCandidate.model_validate(candidate) for candidate in candidates)
    by_accession = {candidate.accession: candidate for candidate in normalized}
    if len(by_accession) != len(normalized):
        raise ValueError("pilot population repeats an accession")
    ordered = sorted(by_accession.values(), key=_candidate_rank)
    remaining = [
        candidate
        for candidate in ordered
        if candidate.accession not in blocked_accessions
        and candidate.cik not in blocked_ciks
        and candidate.accession not in source_accessions
        and candidate.cik not in source_ciks
    ]
    capacity = min(batch_size, max(0, target - len(source_records)))
    selected = tuple(remaining[:capacity])
    if len({candidate.cik for candidate in selected}) != len(selected):
        raise ValueError("pilot batch is not issuer-deduplicated")
    return PilotBatchPlan(
        target=target,
        batch_size=batch_size,
        completed_count=len(source_records),
        candidates=selected,
    )


def assert_pilot_stop_conditions(root: Path) -> None:
    state = replay_and_verify(
        root.resolve() / "data/manifests/sec-pilot-attempts.jsonl"
    )
    events = tuple(PilotAttemptEvent.model_validate(payload) for payload in state.payloads)
    order: list[str] = []
    histories: dict[str, list[PilotAttemptEvent]] = {}
    for event in events:
        history = histories.get(event.attempt_id)
        if history is None:
            if event.state != "started":
                raise LedgerIntegrityError("pilot attempt terminal event has no start")
            order.append(event.attempt_id)
            histories[event.attempt_id] = [event]
            continue
        first = history[0]
        if (
            event.packet_id,
            event.cik,
            event.accession,
        ) != (
            first.packet_id,
            first.cik,
            first.accession,
        ):
            raise LedgerIntegrityError("pilot attempt identity changed between events")
        if len(history) != 1 or event.state == "started":
            raise LedgerIntegrityError("pilot attempt has duplicate or reordered events")
        history.append(event)

    latest = [histories[attempt_id][-1] for attempt_id in order]
    if len(latest) >= 5:
        recent = latest[-5:]
        fingerprints = {event.failure_fingerprint for event in recent}
        if (
            all(event.state == "failed" for event in recent)
            and None not in fingerprints
            and len(fingerprints) == 1
        ):
            raise PilotStopConditionError(
                "five consecutive candidates failed the same systemic source contract"
            )
    if len(latest) >= 20:
        first_twenty = latest[:20]
        failures = sum(event.state != "completed" for event in first_twenty)
        if failures > 5:
            raise PilotStopConditionError(
                "more than 25 percent of the first 20 touched candidates failed"
            )


async def run_pilot_batch(
    *,
    root: Path,
    plan: PilotBatchPlan,
    collector: PilotCollector,
) -> PilotBatchResult:
    assert_pilot_stop_conditions(root)
    request_start = _client_counter(collector, "request_count")
    retry_start = _client_counter(collector, "retry_count")
    completed_accessions: list[str] = []
    failed_accessions: list[str] = []
    for candidate in plan.candidates:
        try:
            await collector.collect(candidate)
        except (CacheIntegrityError, LedgerIntegrityError):
            raise
        except (httpx.HTTPError, RuntimeError, ValueError):
            failed_accessions.append(candidate.accession)
        else:
            completed_accessions.append(candidate.accession)
        assert_pilot_stop_conditions(root)
    request_end = _client_counter(collector, "request_count")
    retry_end = _client_counter(collector, "retry_count")
    requests = (
        request_end - request_start
        if request_end is not None and request_start is not None
        else None
    )
    retries = (
        retry_end - retry_start
        if retry_end is not None and retry_start is not None
        else None
    )
    return PilotBatchResult(
        target=plan.target,
        batch_size=plan.batch_size,
        starting_completed=plan.completed_count,
        touched=len(completed_accessions) + len(failed_accessions),
        completed=len(completed_accessions),
        failed=len(failed_accessions),
        requests=requests,
        retries=retries,
        completed_accessions=tuple(completed_accessions),
        failed_accessions=tuple(failed_accessions),
    )


class SecPilotCollector:
    def __init__(
        self,
        *,
        root: Path,
        cache: RawCache,
        client: SecFetcher,
        rights_binding: FilingRightsBinding | None = None,
    ) -> None:
        self.root = root.resolve()
        self.cache = cache
        self.client = client
        self.rights_binding = rights_binding or filing_rights_binding(self.root)

    @property
    def request_count(self) -> int | None:
        return _client_counter(self.client, "request_count")

    @property
    def retry_count(self) -> int | None:
        return _client_counter(self.client, "retry_count")

    def _packet_for_candidate(self, candidate: PilotCandidate) -> str:
        manifests = self.root / "data/manifests"
        registry_path = manifests / "id-registry.jsonl"
        blocklist_path = manifests / "pilot-blocklist.jsonl"
        blocked = replay_and_verify(blocklist_path).payloads
        collisions = [
            payload
            for payload in blocked
            if payload["cik"] == candidate.cik
            or payload["accession_display"] == candidate.accession
        ]
        if collisions:
            if len(collisions) != 1 or not (
                collisions[0]["cik"] == candidate.cik
                and collisions[0]["accession_display"] == candidate.accession
            ):
                raise ValueError("pilot candidate collides with an existing exclusion")
            packet_id = str(collisions[0]["packet_id"])
            if packet_id not in IdRegistry(registry_path).identifiers:
                raise ValueError("pilot exclusion references an unreserved packet ID")
            return packet_id

        packet_id = _next_packet_id(registry_path)
        IdRegistry(registry_path).reserve("packet", packet_id, "sbpacket.v0")
        PilotBlocklist(blocklist_path).append(
            cik=candidate.cik,
            accession=candidate.accession,
            packet_id=packet_id,
        )
        return packet_id

    async def _fetch_or_replay(self, url: str) -> RawCacheEntry:
        cached = self.cache.find_by_requested_url(url)
        return cached if cached is not None else await self.client.fetch(url)

    async def collect(self, candidate: PilotCandidate) -> SourceRecord:
        manifests = self.root / "data/manifests"
        manifests.mkdir(parents=True, exist_ok=True)
        source_path = manifests / "sec-source-records.jsonl"
        existing_source = replay_and_verify(source_path)
        existing_matches = [
            SourceRecord.model_validate(payload)
            for payload in existing_source.payloads
            if payload.get("accession") == candidate.accession
        ]
        if existing_matches:
            if len(existing_matches) != 1:
                raise ValueError("pilot source ledger repeats an accession")
            reproduced = reproduce_source_records(root=self.root, cache=self.cache)
            return next(record for record in reproduced if record.accession == candidate.accession)
        packet_id = self._packet_for_candidate(candidate)

        attempt_path = manifests / "sec-pilot-attempts.jsonl"
        started = _append_attempt_start(
            path=attempt_path,
            client=self.client,
            candidate=candidate,
            packet_id=packet_id,
        )
        try:
            record = await self._collect_reserved(
                candidate=candidate,
                packet_id=packet_id,
                source_path=source_path,
            )
        except Exception as error:
            _append_attempt_terminal(
                path=attempt_path,
                client=self.client,
                started=started,
                state_value="failed",
                error=error,
            )
            raise
        _append_attempt_terminal(
            path=attempt_path,
            client=self.client,
            started=started,
            state_value="completed",
        )
        return record

    async def _collect_reserved(
        self,
        *,
        candidate: PilotCandidate,
        packet_id: str,
        source_path: Path,
    ) -> SourceRecord:
        archive_root = _archive_root(candidate)
        index_url = f"{archive_root}/index.json"
        complete_filename = f"{candidate.accession}.txt"
        index_entry = await self._fetch_or_replay(index_url)
        index_names = _index_names(index_entry)
        if complete_filename not in index_names:
            raise ValueError("SEC filing index omits the complete submission file")
        complete_entry = await self._fetch_or_replay(
            _resource_url(archive_root, complete_filename)
        )
        metadata = parse_submission_metadata(complete_entry)
        expected = (
            candidate.cik,
            candidate.form,
            candidate.filing_date,
            candidate.fiscal_year,
            candidate.sic,
        )
        observed = (
            metadata.cik,
            metadata.form,
            metadata.filing_date.date(),
            metadata.fiscal_year,
            metadata.sic,
        )
        if observed != expected:
            raise ValueError("official SEC filing metadata does not match the selected candidate")

        documents = (metadata.primary_document, *metadata.xbrl_documents)
        missing = [
            document.filename
            for document in documents
            if document.filename not in index_names
        ]
        if missing:
            raise ValueError(f"SEC filing index omits selected resources: {', '.join(missing)}")
        document_entries = tuple(
            [
                await self._fetch_or_replay(_resource_url(archive_root, document.filename))
                for document in documents
            ]
        )
        xbrl_roles = tuple(document.role for document in metadata.xbrl_documents)
        all_entries = (index_entry, complete_entry, *document_entries)
        bundle = FilingRawBundle.from_entries(all_entries, xbrl_roles=xbrl_roles)
        roles: tuple[ResourceRole, ...] = (
            "filing-index",
            "complete-submission",
            "primary-document",
            *xbrl_roles,
        )
        resources = tuple(
            SourceResource.from_cache_entry(role=role, sequence=sequence, entry=entry)
            for sequence, (role, entry) in enumerate(
                zip(roles, all_entries, strict=True), start=1
            )
        )

        source_state = replay_and_verify(source_path)
        rights = self.rights_binding
        record = SourceRecord(
            schema_version="sbsec-source.v0",
            source_record_id=f"source-{source_state.record_count + 1:08d}",
            source_id="sec-edgar",
            packet_id=packet_id,
            packet_version="sbpacket.v0",
            taxonomy_version="sbtax.v0",
            benchmark_version="spreading-bench.v2",
            cik=candidate.cik,
            accession=candidate.accession,
            form=candidate.form,
            filing_date=candidate.filing_date,
            fiscal_year=candidate.fiscal_year,
            sic=candidate.sic,
            source_url=index_url,
            raw_bundle_hash=bundle.bundle_hash,
            cache_hashes=tuple(resource.body_hash for resource in resources),
            resources=resources,
            retrieved_at=max(resource.retrieved_at for resource in resources),
            amendment_parent_accession=candidate.amendment_parent_accession,
            amendment_lineage=candidate.amendment_lineage,
            selection_rule_id=candidate.selection_rule_id,
            data_license_code=rights.data_license_code,
            data_license_note=rights.data_license_note,
            data_license_ref=rights.data_license_ref,
            data_license_ref_hash=rights.data_license_ref_hash,
        )
        append_jsonl(source_path, record)
        return record


def reproduce_source_records(*, root: Path, cache: RawCache) -> tuple[SourceRecord, ...]:
    state = replay_and_verify(root / "data/manifests/sec-source-records.jsonl")
    records = tuple(SourceRecord.model_validate(payload) for payload in state.payloads)
    for record in records:
        for resource in record.resources:
            entry = cache.load(resource.body_hash, resource.metadata_hash)
            reproduced = SourceResource.from_cache_entry(
                role=resource.role,
                sequence=resource.sequence,
                entry=entry,
            )
            if reproduced != resource:
                raise ValueError("checked-in source resource does not match the raw cache")
    return records


async def execute_pilot_smoke(
    *,
    gate_check: Callable[[], None],
    contact_resolver: Callable[[], str],
    collector_factory: CollectorFactory,
    candidate: PilotCandidate,
) -> SourceRecord:
    gate_check()
    contact = contact_resolver()
    collector = collector_factory(contact)
    return await collector.collect(candidate)
