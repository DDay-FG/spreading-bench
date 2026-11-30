from __future__ import annotations

import hashlib
from datetime import date, datetime
from typing import Literal
from urllib.parse import urlparse

import orjson
from pydantic import Field, field_validator, model_validator

from spreading_bench.contracts import FrozenRecord
from spreading_bench.sources.sec.raw_cache import RawCacheEntry

ResourceRole = Literal[
    "filing-index",
    "complete-submission",
    "primary-document",
    "xbrl-instance",
    "xbrl-schema",
    "xbrl-calculation",
    "xbrl-definition",
    "xbrl-label",
    "xbrl-presentation",
    "xbrl-other",
]


def _bundle_hash(resources: tuple[tuple[str, str, str], ...]) -> str:
    return hashlib.sha256(
        orjson.dumps(
            [
                {"body_hash": body_hash, "metadata_hash": metadata_hash, "role": role}
                for role, body_hash, metadata_hash in resources
            ],
            option=orjson.OPT_SORT_KEYS,
        )
    ).hexdigest()


class SourceResource(FrozenRecord):
    role: ResourceRole
    sequence: int = Field(ge=1)
    requested_url: str
    final_url: str
    http_status: Literal[200]
    retrieved_at: datetime
    body_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    metadata_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    raw_object_locator: str = Field(pattern=r"^sha256/[0-9a-f]{64}$")
    byte_count: int = Field(ge=0)
    header_count: int = Field(ge=1)
    client_policy_version: str

    @classmethod
    def from_cache_entry(
        cls,
        *,
        role: ResourceRole,
        sequence: int,
        entry: RawCacheEntry,
    ) -> SourceResource:
        if entry.status_code != 200:
            raise ValueError("source resources require a successful exact response")
        return cls(
            role=role,
            sequence=sequence,
            requested_url=entry.requested_url,
            final_url=entry.final_url,
            http_status=200,
            retrieved_at=entry.retrieved_at,
            body_hash=entry.body_hash,
            metadata_hash=entry.metadata_hash,
            raw_object_locator=f"sha256/{entry.body_hash}",
            byte_count=entry.body_path.stat().st_size,
            header_count=len(entry.headers),
            client_policy_version=entry.client_policy_version,
        )

    @model_validator(mode="after")
    def exact_raw_locator_and_official_url(self) -> SourceResource:
        if self.raw_object_locator != f"sha256/{self.body_hash}":
            raise ValueError("raw-object locator must match the exact body hash")
        for value in (self.requested_url, self.final_url):
            parsed = urlparse(value)
            hostname = (parsed.hostname or "").casefold()
            if parsed.scheme != "https" or not (
                hostname == "sec.gov" or hostname.endswith(".sec.gov")
            ):
                raise ValueError("source resources must remain on official SEC HTTPS URLs")
        return self


class FilingRawBundle(FrozenRecord):
    filing_index: RawCacheEntry
    complete_submission: RawCacheEntry
    primary_document: RawCacheEntry
    xbrl_resources: tuple[RawCacheEntry, ...]
    bundle_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @classmethod
    def from_entries(
        cls,
        entries: tuple[RawCacheEntry, ...],
        *,
        xbrl_roles: tuple[ResourceRole, ...] | None = None,
    ) -> FilingRawBundle:
        if len(entries) < 4:
            raise ValueError(
                "a filing bundle requires at least index, submission, primary document, and XBRL"
            )
        resolved_xbrl_roles = xbrl_roles or tuple("xbrl-other" for _ in entries[3:])
        if len(resolved_xbrl_roles) != len(entries[3:]) or any(
            not role.startswith("xbrl-") for role in resolved_xbrl_roles
        ):
            raise ValueError("XBRL roles must cover every retrieved XBRL resource")
        roles = (
            "filing-index",
            "complete-submission",
            "primary-document",
            *resolved_xbrl_roles,
        )
        bundle_hash = _bundle_hash(
            tuple(
                (role, entry.body_hash, entry.metadata_hash)
                for role, entry in zip(roles, entries, strict=True)
            )
        )
        return cls(
            filing_index=entries[0],
            complete_submission=entries[1],
            primary_document=entries[2],
            xbrl_resources=entries[3:],
            bundle_hash=bundle_hash,
        )


class SourceRecord(FrozenRecord):
    schema_version: Literal["sbsec-source.v0"]
    source_record_id: str = Field(pattern=r"^source-[0-9]{8}$")
    source_id: Literal["sec-edgar"]
    packet_id: str = Field(pattern=r"^packet-[0-9]{8}$")
    packet_version: str = Field(pattern=r"^sbpacket\.v[0-9]+$")
    taxonomy_version: str = Field(pattern=r"^sbtax\.v[0-9]+$")
    benchmark_version: str = Field(min_length=1)
    cik: str = Field(pattern=r"^[0-9]{10}$")
    accession: str = Field(pattern=r"^[0-9]{10}-[0-9]{2}-[0-9]{6}$")
    form: Literal["10-K", "10-K/A"]
    filing_date: date
    fiscal_year: int = Field(ge=1900, le=2200)
    sic: int = Field(ge=100, le=9999)
    source_url: str
    raw_bundle_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    cache_hashes: tuple[str, ...]
    resources: tuple[SourceResource, ...]
    retrieved_at: datetime
    amendment_parent_accession: str | None = None
    amendment_lineage: tuple[str, ...]
    selection_rule_id: str = Field(min_length=1)
    release_split: None = None
    data_license_code: str = Field(min_length=1)
    data_license_note: str = Field(min_length=1)
    data_license_ref: str = Field(pattern=r"^https://")
    data_license_ref_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("cache_hashes")
    @classmethod
    def cache_hashes_are_complete(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) < 2:
            raise ValueError("source records require submission and primary-document hashes")
        if any(len(value) != 64 or set(value) - set("0123456789abcdef") for value in values):
            raise ValueError("cache hashes must be lowercase SHA-256 values")
        return values

    @field_validator("retrieved_at")
    @classmethod
    def retrieved_at_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("retrieved_at must be timezone-aware")
        return value

    @model_validator(mode="after")
    def complete_raw_contract_and_lineage(self) -> SourceRecord:
        roles = [resource.role for resource in self.resources]
        for required in ("filing-index", "complete-submission", "primary-document"):
            if roles.count(required) != 1:
                raise ValueError(f"source record requires exactly one {required} resource")
        if not any(role.startswith("xbrl-") for role in roles):
            raise ValueError("source record requires at least one retrieved XBRL resource")
        expected_sequences = tuple(range(1, len(self.resources) + 1))
        if tuple(resource.sequence for resource in self.resources) != expected_sequences:
            raise ValueError("source resource sequence must be complete and ordered")
        resource_hashes = tuple(resource.body_hash for resource in self.resources)
        if self.cache_hashes != resource_hashes:
            raise ValueError("cache hashes must match the ordered source resources")
        computed_bundle = _bundle_hash(
            tuple(
                (resource.role, resource.body_hash, resource.metadata_hash)
                for resource in self.resources
            )
        )
        if self.raw_bundle_hash != computed_bundle:
            raise ValueError("raw bundle hash must bind every ordered source resource")
        if not self.amendment_lineage or self.amendment_lineage[-1] != self.accession:
            raise ValueError("amendment lineage must terminate at the source accession")
        if self.form == "10-K/A":
            if self.amendment_parent_accession is None:
                raise ValueError("10-K/A records require an amendment parent accession")
            if self.amendment_lineage[0] != self.amendment_parent_accession:
                raise ValueError("amendment lineage must begin with the parent accession")
        elif self.amendment_parent_accession is not None:
            raise ValueError("unamended 10-K records cannot declare an amendment parent")
        return self
