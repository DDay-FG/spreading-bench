from __future__ import annotations

import gzip
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from spreading_bench.sources.sec.client import (
    CollectionAuthorizationError,
    ProjectCollectionAuthorizer,
    SecClient,
    SqliteRateLimiter,
)
from spreading_bench.sources.sec.raw_cache import RawCache


class AllowCollection:
    def authorize_collection(self) -> None:
        return None


def test_project_authorizer_rejects_policy_without_durable_approval(tmp_path: Path) -> None:
    config = tmp_path / "configs/project.yaml"
    config.parent.mkdir(parents=True)
    config.write_text(
        "execution_gate: collection-approved\n"
        "external_actions:\n"
        "  collection: approved\n"
        "  remote_creation: blocked\n"
        "  push: blocked\n"
        "  model_execution: blocked\n"
        "  freeze_timestamp_submission: blocked\n"
        "  publication: blocked\n",
        encoding="utf-8",
    )

    with pytest.raises(CollectionAuthorizationError, match="durable authorization"):
        ProjectCollectionAuthorizer(config).authorize_collection()


@pytest.mark.asyncio
async def test_fetch_preserves_bytes_headers_identity_and_timestamp(tmp_path: Path) -> None:
    body = b"<html>complete filing bytes</html>\x00"
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            headers=[("ETag", "abc"), ("Set-Cookie", "one"), ("Set-Cookie", "two")],
            content=body,
            request=request,
        )

    client = SecClient(
        cache=RawCache(tmp_path),
        contact_email="operator@acme-finance.net",
        collection_authorizer=AllowCollection(),
        transport=httpx.MockTransport(handler),
    )
    entry = await client.fetch("https://www.sec.gov/Archives/example.htm")
    assert entry.body_path.read_bytes() == body
    assert entry.headers[:3] == (
        ("etag", "abc"),
        ("set-cookie", "one"),
        ("set-cookie", "two"),
    )
    assert ("content-length", str(len(body))) in entry.headers
    assert entry.retrieved_at.tzinfo is not None
    assert entry.requested_url == "https://www.sec.gov/Archives/example.htm"
    assert captured[0].headers["user-agent"] == "SpreadingBench/2 operator@acme-finance.net"
    assert captured[0].headers["host"] == "www.sec.gov"


@pytest.mark.asyncio
async def test_fetch_preserves_compressed_wire_bytes_before_decoding(tmp_path: Path) -> None:
    decoded = b"official SEC response bytes" * 20
    wire_body = gzip.compress(decoded, mtime=0)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("Content-Encoding", "gzip"),
                ("X-Evidence", "one"),
                ("X-Evidence", "two"),
            ],
            stream=httpx.ByteStream(wire_body),
            request=request,
        )

    client = SecClient(
        cache=RawCache(tmp_path),
        contact_email="operator@acme-finance.net",
        collection_authorizer=AllowCollection(),
        transport=httpx.MockTransport(handler),
    )

    entry = await client.fetch("https://www.sec.gov/Archives/compressed.htm")

    assert entry.body_path.read_bytes() == wire_body
    assert entry.body_path.read_bytes() != decoded
    assert ("content-encoding", "gzip") in entry.headers
    assert [(key, value) for key, value in entry.headers if key == "x-evidence"] == [
        ("x-evidence", "one"),
        ("x-evidence", "two"),
    ]


def test_contact_and_rate_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        SecClient(
            cache=RawCache(tmp_path),
            contact_email="change-me@example.com",
            requests_per_second=8,
        )
    with pytest.raises(ValueError):
        SecClient(
            cache=RawCache(tmp_path),
            contact_email="operator@acme-finance.net",
            requests_per_second=10.01,
        )


def test_request_timeout_is_positive_bounded_and_long_enough_for_filing_resources(
    tmp_path: Path,
) -> None:
    client = SecClient(
        cache=RawCache(tmp_path),
        contact_email="operator@acme-finance.net",
    )
    assert client.request_timeout_seconds == 30.0

    for timeout in (0.0, 60.01):
        with pytest.raises(ValueError, match="timeout"):
            SecClient(
                cache=RawCache(tmp_path),
                contact_email="operator@acme-finance.net",
                request_timeout_seconds=timeout,
            )


@pytest.mark.asyncio
async def test_guard_runs_before_limiter_or_transport(tmp_path: Path) -> None:
    calls: list[str] = []

    class RejectingGuard:
        def authorize_url(self, source_id: str, url: str, material_type: str) -> None:
            calls.append(f"guard:{source_id}:{material_type}:{url}")
            raise PermissionError("blocked")

    class FailingLimiter:
        async def acquire(self, origin: str) -> None:
            calls.append(f"limiter:{origin}")

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append("transport")
        return httpx.Response(200, request=request)

    client = SecClient(
        cache=RawCache(tmp_path),
        contact_email="operator@acme-finance.net",
        collection_authorizer=AllowCollection(),
        guard=RejectingGuard(),
        limiter=FailingLimiter(),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(PermissionError, match="blocked"):
        await client.fetch("https://www.sec.gov/Archives/example.htm")
    assert calls == ["guard:sec-edgar:filing-resource:https://www.sec.gov/Archives/example.htm"]


@pytest.mark.asyncio
async def test_redirect_target_is_guarded_before_followup_transport(tmp_path: Path) -> None:
    calls: list[str] = []

    class OfficialSecOnlyGuard:
        def authorize_url(self, source_id: str, url: str, material_type: str) -> None:
            calls.append(f"guard:{url}")
            if not url.startswith("https://www.sec.gov/"):
                raise PermissionError("redirect left official SEC")

    class RecordingLimiter:
        async def acquire(self, origin: str) -> None:
            calls.append(f"limiter:{origin}")

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"transport:{request.url}")
        if request.url.host == "www.sec.gov":
            return httpx.Response(
                302,
                headers={"Location": "https://outside.invalid/copied"},
                request=request,
            )
        return httpx.Response(200, content=b"must not be reached", request=request)

    client = SecClient(
        cache=RawCache(tmp_path),
        contact_email="operator@acme-finance.net",
        collection_authorizer=AllowCollection(),
        guard=OfficialSecOnlyGuard(),
        limiter=RecordingLimiter(),
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(PermissionError, match="left official SEC"):
        await client.fetch("https://www.sec.gov/Archives/example.htm")

    assert calls == [
        "guard:https://www.sec.gov/Archives/example.htm",
        "limiter:https://www.sec.gov",
        "transport:https://www.sec.gov/Archives/example.htm",
        "guard:https://outside.invalid/copied",
    ]
    assert client.request_count == 1


@pytest.mark.asyncio
async def test_invalid_project_authorization_blocks_before_guard_limiter_or_transport(
    tmp_path: Path,
) -> None:
    calls: list[str] = []

    class RecordingGuard:
        def authorize_url(self, source_id: str, url: str, material_type: str) -> None:
            calls.append("guard")

    class RecordingLimiter:
        async def acquire(self, origin: str) -> None:
            calls.append("limiter")

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append("transport")
        return httpx.Response(200, request=request)

    config = tmp_path / "project/configs/project.yaml"
    config.parent.mkdir(parents=True)
    config.write_text(
        "execution_gate: control-plane-only\nexternal_actions:\n  collection: blocked\n",
        encoding="utf-8",
    )
    client = SecClient(
        cache=RawCache(tmp_path),
        contact_email="operator@acme-finance.net",
        collection_authorizer=ProjectCollectionAuthorizer(config),
        guard=RecordingGuard(),
        limiter=RecordingLimiter(),
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(CollectionAuthorizationError, match="not separately approved"):
        await client.fetch("https://www.sec.gov/Archives/example.htm")

    assert calls == []


@pytest.mark.asyncio
async def test_retry_after_consumes_limiter_budget(tmp_path: Path) -> None:
    limiter_calls: list[str] = []
    responses = iter([429, 200])

    class RecordingLimiter:
        async def acquire(self, origin: str) -> None:
            limiter_calls.append(origin)

    def handler(request: httpx.Request) -> httpx.Response:
        status = next(responses)
        headers = {"Retry-After": "0"} if status == 429 else {}
        return httpx.Response(status, headers=headers, content=b"complete", request=request)

    client = SecClient(
        cache=RawCache(tmp_path),
        contact_email="operator@acme-finance.net",
        collection_authorizer=AllowCollection(),
        limiter=RecordingLimiter(),
        transport=httpx.MockTransport(handler),
        max_retries=1,
    )
    entry = await client.fetch("https://www.sec.gov/Archives/example.htm")
    assert entry.status_code == 200
    assert limiter_calls == ["https://www.sec.gov", "https://www.sec.gov"]
    assert client.request_count == 2
    assert client.retry_count == 1


def test_retrieved_at_fixture_is_timezone_aware() -> None:
    assert datetime(2026, 7, 18, tzinfo=UTC).tzinfo is UTC


@pytest.mark.asyncio
async def test_sqlite_limiter_coordinates_independent_clients(tmp_path: Path) -> None:
    now = [100.0]
    delays: list[float] = []

    async def sleeper(delay: float) -> None:
        delays.append(delay)
        now[0] += delay

    path = tmp_path / "shared.sqlite"
    first = SqliteRateLimiter(path, 8.0, clock=lambda: now[0], sleeper=sleeper)
    second = SqliteRateLimiter(path, 8.0, clock=lambda: now[0], sleeper=sleeper)
    await first.acquire("https://www.sec.gov")
    await second.acquire("https://www.sec.gov")
    assert delays == [pytest.approx(0.125)]
