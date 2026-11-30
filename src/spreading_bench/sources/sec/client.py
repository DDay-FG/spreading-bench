from __future__ import annotations

import re
import sqlite3
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import urlparse

import anyio
import httpx

from spreading_bench.authorization import (
    CollectionAuthorizationEvidenceError,
    validate_collection_authorization,
)
from spreading_bench.cleanroom.guard import CleanroomGuard
from spreading_bench.sources.sec.raw_cache import RawCache, RawCacheEntry

MAXIMUM_REQUESTS_PER_SECOND = 10.0
MAXIMUM_REQUEST_TIMEOUT_SECONDS = 60.0
RETRY_STATUSES = {429, 500, 502, 503, 504}


class RequestGuard(Protocol):
    def authorize_url(self, source_id: str, url: str, material_type: str) -> None: ...


class RateLimiter(Protocol):
    async def acquire(self, origin: str) -> None: ...


class CollectionAuthorizer(Protocol):
    def authorize_collection(self) -> None: ...


class CollectionAuthorizationError(PermissionError):
    """Raised before collection when the project remains control-plane-only."""


class ProjectCollectionAuthorizer:
    def __init__(self, project_config: Path) -> None:
        self.project_config = project_config

    def authorize_collection(self) -> None:
        try:
            validate_collection_authorization(self.project_config.parent.parent)
        except CollectionAuthorizationEvidenceError as error:
            raise CollectionAuthorizationError(
                "collection is not separately approved: durable authorization and narrow "
                "execution policy are required"
            ) from error


class SecHttpError(RuntimeError):
    def __init__(self, entry: RawCacheEntry) -> None:
        super().__init__(f"SEC request failed with status {entry.status_code}")
        self.entry = entry


class SqliteRateLimiter:
    def __init__(
        self,
        path: Path,
        requests_per_second: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = anyio.sleep,
    ) -> None:
        if requests_per_second <= 0 or requests_per_second > MAXIMUM_REQUESTS_PER_SECOND:
            raise ValueError("shared SEC rate must be above zero and no greater than 10 rps")
        self.path = path
        self.interval = 1.0 / requests_per_second
        self.clock = clock
        self.sleeper = sleeper
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS budgets "
                "(origin TEXT PRIMARY KEY, next_allowed REAL NOT NULL)"
            )

    async def acquire(self, origin: str) -> None:
        now = self.clock()
        with sqlite3.connect(self.path, isolation_level=None, timeout=30) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT next_allowed FROM budgets WHERE origin = ?", (origin,)
            ).fetchone()
            slot = max(now, float(row[0])) if row is not None else now
            connection.execute(
                "INSERT INTO budgets(origin, next_allowed) VALUES(?, ?) "
                "ON CONFLICT(origin) DO UPDATE SET next_allowed = excluded.next_allowed",
                (origin, slot + self.interval),
            )
            connection.commit()
        delay = slot - now
        if delay > 0:
            await self.sleeper(delay)


def _default_guard() -> CleanroomGuard:
    root = Path(__file__).resolve().parents[4]
    return CleanroomGuard(status_ledger=root / "data/manifests/cleanroom-status.jsonl")


def _default_collection_authorizer() -> ProjectCollectionAuthorizer:
    root = Path(__file__).resolve().parents[4]
    return ProjectCollectionAuthorizer(root / "configs/project.yaml")


def _validate_contact_email(value: str) -> None:
    normalized = value.strip().casefold()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized):
        raise ValueError("SEC contact email is malformed")
    domain = normalized.rsplit("@", 1)[1]
    if (
        "change-me" in normalized
        or domain in {"example.com", "example.org", "example.net", "localhost"}
        or domain.endswith(".invalid")
    ):
        raise ValueError("SEC contact email must identify a real operator")


def validate_sec_contact_environment(environ: Mapping[str, str]) -> None:
    value = environ.get("SPREADING_BENCH_SEC_CONTACT", "")
    _validate_contact_email(value)


def _retry_after_seconds(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            target = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return 0.0
        if target.tzinfo is None:
            target = target.replace(tzinfo=UTC)
        return max(0.0, (target - datetime.now(UTC)).total_seconds())


class SecClient:
    def __init__(
        self,
        cache: RawCache,
        contact_email: str,
        *,
        requests_per_second: float = 8.0,
        collection_authorizer: CollectionAuthorizer | None = None,
        guard: RequestGuard | None = None,
        limiter: RateLimiter | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 3,
        request_timeout_seconds: float = 30.0,
    ) -> None:
        _validate_contact_email(contact_email)
        if requests_per_second <= 0 or requests_per_second > MAXIMUM_REQUESTS_PER_SECOND:
            raise ValueError("SEC request rate must be above zero and no greater than 10 rps")
        if max_retries < 0:
            raise ValueError("max_retries cannot be negative")
        if (
            request_timeout_seconds <= 0
            or request_timeout_seconds > MAXIMUM_REQUEST_TIMEOUT_SECONDS
        ):
            raise ValueError(
                "SEC request timeout must be above zero and no greater than 60 seconds"
            )
        self.cache = cache
        self.contact_email = contact_email
        self.collection_authorizer = collection_authorizer or _default_collection_authorizer()
        self.guard = guard or _default_guard()
        self.limiter = limiter or SqliteRateLimiter(
            cache.root / ".state/sec-rate-limit.sqlite", requests_per_second
        )
        self.transport = transport
        self.max_retries = max_retries
        self.request_timeout_seconds = request_timeout_seconds
        self.request_count = 0
        self.retry_count = 0

    async def fetch(self, url: str) -> RawCacheEntry:
        self.collection_authorizer.authorize_collection()
        headers = {
            "User-Agent": f"SpreadingBench/2 {self.contact_email}",
            "Accept-Encoding": "gzip, deflate",
        }

        async def authorize_request(request: httpx.Request) -> None:
            request_url = str(request.url)
            self.guard.authorize_url(
                "sec-edgar", request_url, material_type="filing-resource"
            )
            parsed = urlparse(request_url)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError("SEC URLs must be absolute HTTPS URLs")
            await self.limiter.acquire(f"{parsed.scheme}://{parsed.netloc}")
            self.request_count += 1

        async with httpx.AsyncClient(
            transport=self.transport,
            follow_redirects=True,
            headers=headers,
            timeout=self.request_timeout_seconds,
            event_hooks={"request": [authorize_request]},
        ) as client:
            for attempt in range(self.max_retries + 1):
                async with client.stream("GET", url) as response:
                    body = (
                        response.content
                        if response.is_stream_consumed
                        else b"".join([chunk async for chunk in response.aiter_raw()])
                    )
                    status_code = response.status_code
                    final_url = str(response.url)
                    response_headers = tuple(response.headers.multi_items())
                    retry_after = response.headers.get("retry-after")
                if status_code not in RETRY_STATUSES or attempt == self.max_retries:
                    break
                self.retry_count += 1
                await anyio.sleep(_retry_after_seconds(retry_after))
        entry = self.cache.store_raw(
            requested_url=url,
            final_url=final_url,
            status_code=status_code,
            headers=response_headers,
            body=body,
            retrieved_at=datetime.now(UTC),
        )
        if status_code >= 400:
            raise SecHttpError(entry)
        return entry
