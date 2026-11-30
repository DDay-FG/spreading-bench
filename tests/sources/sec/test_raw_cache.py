from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from spreading_bench.sources.sec.raw_cache import CacheIntegrityError, RawCache


def response(url: str, body: bytes = b"raw\x00bytes") -> httpx.Response:
    request = httpx.Request("GET", url)
    return httpx.Response(
        200,
        headers=[("X-Test", "one"), ("X-Test", "two")],
        content=body,
        request=request,
    )


def test_store_uses_complete_content_addressed_response(tmp_path: Path) -> None:
    cache = RawCache(tmp_path / "raw")
    retrieved_at = datetime(2026, 7, 18, tzinfo=UTC)
    entry = cache.store(
        "https://www.sec.gov/Archives/example.htm",
        response("https://www.sec.gov/Archives/example.htm"),
        retrieved_at,
    )
    assert entry.body_path.read_bytes() == b"raw\x00bytes"
    assert entry.headers[:2] == (("x-test", "one"), ("x-test", "two"))
    assert ("content-length", "9") in entry.headers
    assert entry.metadata_path.parent == entry.body_path.parent
    assert entry.body_path.name == "body.bin"
    assert entry.metadata_path.name == "response.json"


def test_existing_hash_path_is_verified_before_reuse(tmp_path: Path) -> None:
    cache = RawCache(tmp_path / "raw")
    retrieved_at = datetime(2026, 7, 18, tzinfo=UTC)
    original = response("https://www.sec.gov/Archives/example.htm")
    entry = cache.store(original.request.url, original, retrieved_at)
    assert cache.store(original.request.url, original, retrieved_at).body_hash == entry.body_hash
    entry.body_path.write_bytes(b"tampered")
    with pytest.raises(CacheIntegrityError):
        cache.store(original.request.url, original, retrieved_at)


def test_store_raw_accepts_wire_bytes_and_ordered_duplicate_headers(tmp_path: Path) -> None:
    cache = RawCache(tmp_path / "raw")
    wire_body = b"\x1f\x8braw-wire-body"
    headers = (
        ("content-encoding", "gzip"),
        ("set-cookie", "one"),
        ("set-cookie", "two"),
    )

    entry = cache.store_raw(
        requested_url="https://www.sec.gov/Archives/requested",
        final_url="https://www.sec.gov/Archives/final",
        status_code=200,
        headers=headers,
        body=wire_body,
        retrieved_at=datetime(2026, 7, 20, tzinfo=UTC),
    )

    assert entry.body_path.read_bytes() == wire_body
    assert entry.headers == headers
    assert entry.requested_url.endswith("/requested")
    assert entry.final_url.endswith("/final")


def test_raw_cache_rejects_relative_or_derived_roots(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="raw cache root"):
        RawCache(Path("relative/raw"))
    with pytest.raises(ValueError, match="derived"):
        RawCache(tmp_path / "derived" / "raw")


def test_load_replays_exact_body_and_response_metadata(tmp_path: Path) -> None:
    cache = RawCache((tmp_path / "raw").resolve())
    stored = cache.store(
        "https://www.sec.gov/Archives/example.htm",
        response("https://www.sec.gov/Archives/example.htm"),
        datetime(2026, 7, 20, tzinfo=UTC),
    )

    loaded = cache.load(stored.body_hash, stored.metadata_hash)

    assert loaded == stored
    stored.metadata_path.write_bytes(b"{}\n")
    with pytest.raises(CacheIntegrityError, match="metadata"):
        cache.load(stored.body_hash, stored.metadata_hash)


def test_find_by_requested_url_replays_verified_cache_object(tmp_path: Path) -> None:
    cache = RawCache((tmp_path / "raw").resolve())
    stored = cache.store(
        "https://www.sec.gov/Archives/example.htm",
        response("https://www.sec.gov/Archives/example.htm"),
        datetime(2026, 7, 20, tzinfo=UTC),
    )

    assert cache.find_by_requested_url(stored.requested_url) == stored
    assert cache.find_by_requested_url("https://www.sec.gov/Archives/missing.htm") is None
