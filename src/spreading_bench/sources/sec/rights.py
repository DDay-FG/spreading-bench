from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, ValidationError, model_validator

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import LedgerIntegrityError, replay_and_verify
from spreading_bench.sources.sec.raw_cache import RawCacheEntry


class SecRightsEvidenceError(ValueError):
    """Raised when official SEC rights references do not verify."""


class SecRightsPolicy(FrozenRecord):
    policy_id: str
    purpose: Literal[
        "edgar-api-contract",
        "fair-access",
        "public-filing-access-and-reuse",
    ]
    url: str
    data_license_code: str
    data_license_note: str

    @model_validator(mode="after")
    def official_sec_url_only(self) -> SecRightsPolicy:
        parsed = urlparse(self.url)
        if parsed.scheme != "https" or parsed.hostname != "www.sec.gov":
            raise ValueError("SEC rights policy must use an official SEC HTTPS URL")
        return self


SEC_RIGHTS_REFERENCES = (
    SecRightsPolicy(
        policy_id="sec-edgar-api",
        purpose="edgar-api-contract",
        url="https://www.sec.gov/search-filings/edgar-application-programming-interfaces",
        data_license_code="sec-edgar-api-access",
        data_license_note="Official EDGAR API access and source-interface reference.",
    ),
    SecRightsPolicy(
        policy_id="sec-fair-access",
        purpose="fair-access",
        url="https://www.sec.gov/about/developer-resources",
        data_license_code="sec-fair-access",
        data_license_note="Official automated-access identity and request-rate guidance.",
    ),
    SecRightsPolicy(
        policy_id="sec-public-filing-reuse",
        purpose="public-filing-access-and-reuse",
        url="https://www.sec.gov/about/webmaster-frequently-asked-questions",
        data_license_code="sec-public-filing-free-reuse",
        data_license_note=(
            "Official access and reuse guidance; publication still requires source-specific review."
        ),
    ),
)


class SecRightsRecord(FrozenRecord):
    schema_version: Literal["sbsec-rights-reference.v0"]
    rights_reference_id: str = Field(pattern=r"^sec-rights-[0-9]{8}$")
    source_id: Literal["sec-edgar"]
    policy_id: str
    purpose: str
    source_url: str
    final_url: str
    retrieved_at: datetime
    http_status: Literal[200]
    header_count: int = Field(ge=1)
    body_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    metadata_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    raw_object_locator: str = Field(pattern=r"^sha256/[0-9a-f]{64}$")
    data_license_code: str
    data_license_note: str
    data_license_ref: str
    data_license_ref_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    publication_state: Literal["review-required"]

    @model_validator(mode="after")
    def quartet_and_locator_match_raw_evidence(self) -> SecRightsRecord:
        if self.source_url != self.data_license_ref:
            raise ValueError("SEC rights license reference does not match the source URL")
        if self.body_hash != self.data_license_ref_hash:
            raise ValueError("SEC rights license reference hash does not match the raw body")
        if self.raw_object_locator != f"sha256/{self.body_hash}":
            raise ValueError("SEC rights raw-object locator does not match the body hash")
        return self


class SecRightsEvidence(FrozenRecord):
    path: Path
    ledger_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    records: tuple[SecRightsRecord, ...]


def build_sec_rights_record(
    *,
    rights_reference_id: str,
    reference: SecRightsPolicy,
    entry: RawCacheEntry,
) -> SecRightsRecord:
    expected = urlparse(reference.url)
    final = urlparse(entry.final_url)
    if (
        entry.requested_url != reference.url
        or final.scheme != "https"
        or final.hostname != "www.sec.gov"
    ):
        raise ValueError("SEC rights retrieval did not remain on an official SEC URL")
    if entry.status_code != 200:
        raise ValueError("SEC rights retrieval did not return HTTP 200")
    if expected.hostname != final.hostname:
        raise ValueError("SEC rights retrieval host changed")
    return SecRightsRecord(
        schema_version="sbsec-rights-reference.v0",
        rights_reference_id=rights_reference_id,
        source_id="sec-edgar",
        policy_id=reference.policy_id,
        purpose=reference.purpose,
        source_url=reference.url,
        final_url=entry.final_url,
        retrieved_at=entry.retrieved_at,
        http_status=200,
        header_count=len(entry.headers),
        body_hash=entry.body_hash,
        metadata_hash=entry.metadata_hash,
        raw_object_locator=f"sha256/{entry.body_hash}",
        data_license_code=reference.data_license_code,
        data_license_note=reference.data_license_note,
        data_license_ref=reference.url,
        data_license_ref_hash=entry.body_hash,
        publication_state="review-required",
    )


def validate_sec_rights_evidence(root: Path) -> SecRightsEvidence:
    path = root / "data/manifests/sec-rights-references.jsonl"
    try:
        state = replay_and_verify(path)
    except (OSError, LedgerIntegrityError, ValueError) as error:
        raise SecRightsEvidenceError("SEC rights evidence ledger does not verify") from error
    try:
        records = tuple(SecRightsRecord.model_validate(payload) for payload in state.payloads)
    except ValidationError as error:
        raise SecRightsEvidenceError("SEC rights evidence schema does not verify") from error
    expected = {reference.url for reference in SEC_RIGHTS_REFERENCES}
    observed = {record.source_url for record in records}
    if len(records) != len(SEC_RIGHTS_REFERENCES) or observed != expected:
        raise SecRightsEvidenceError("SEC rights ledger lacks the complete fixed reference set")
    if len({record.policy_id for record in records}) != len(records):
        raise SecRightsEvidenceError("SEC rights ledger repeats a policy ID")
    return SecRightsEvidence(path=path, ledger_hash=state.last_hash, records=records)
