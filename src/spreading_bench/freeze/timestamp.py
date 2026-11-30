from __future__ import annotations

import hashlib
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

from pydantic import Field

from spreading_bench.contracts import FrozenRecord
from spreading_bench.freeze.manifest import FreezeArtifact, verify_freeze_artifact


class ExternalTimestampGateError(PermissionError):
    """Raised when a timestamp action lacks a separate external-write gate."""


class TimestampIntegrityError(ValueError):
    """Raised when timestamp evidence does not match frozen bytes."""


class TimestampReceipt(FrozenRecord):
    receipt_id: str = Field(pattern=r"^timestamp-receipt-[0-9]{8}$")
    external_state: Literal["submitted", "anchored"]
    submitted_at: datetime
    manifest_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    commitment_file_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    client_revision: str
    argument_vector: tuple[str, ...]
    stdout_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    stderr_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    exit_status: int
    proof_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    calendar_ids: tuple[str, ...]


class TimestampVerification(FrozenRecord):
    verification_id: str = Field(pattern=r"^timestamp-verification-[0-9]{8}$")
    verified: bool
    manifest_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    commitment_file_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    proof_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    verified_at: datetime
    transcript_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class ParsedVerification(FrozenRecord):
    verified: bool
    bitcoin_block: int | None


class TimestampAdapter(Protocol):
    def verify(
        self,
        commitment_path: Path,
        receipt: TimestampReceipt,
    ) -> TimestampVerification: ...


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _manifest_hash_from_commitment(path: Path) -> str:
    value = path.read_text(encoding="utf-8")
    match = re.fullmatch(r"sha256:([0-9a-f]{64})\n", value)
    if match is None:
        raise TimestampIntegrityError("invalid freeze commitment format")
    return match.group(1)


class OtsCliAdapter:
    def __init__(
        self,
        binary: Path,
        client_revision: str,
        binary_hash: str,
        *,
        external_submission_authorized: bool = False,
    ) -> None:
        if not binary.is_absolute():
            raise ValueError("OpenTimestamps binary path must be absolute")
        self.binary = binary
        self.client_revision = client_revision
        self.binary_hash = binary_hash
        self.external_submission_authorized = external_submission_authorized

    def _verify_binary(self) -> None:
        if _sha256(self.binary.read_bytes()) != self.binary_hash:
            raise TimestampIntegrityError("OpenTimestamps binary hash mismatch")

    def submit(self, commitment_path: Path) -> TimestampReceipt:
        if not self.external_submission_authorized:
            raise ExternalTimestampGateError("external timestamp submission is not authorized")
        self._verify_binary()
        arguments = (str(self.binary), "stamp", str(commitment_path))
        completed = subprocess.run(arguments, check=False, capture_output=True)
        proof_path = Path(f"{commitment_path}.ots")
        if completed.returncode != 0 or not proof_path.is_file():
            raise RuntimeError("OpenTimestamps submission failed")
        proof = proof_path.read_bytes()
        calendar_ids = tuple(
            sorted(set(re.findall(rb"https?://[^\s]+", completed.stdout + completed.stderr)))
        )
        return TimestampReceipt(
            receipt_id="timestamp-receipt-00000001",
            external_state="submitted",
            submitted_at=datetime.now(UTC),
            manifest_hash=_manifest_hash_from_commitment(commitment_path),
            commitment_file_hash=_sha256(commitment_path.read_bytes()),
            client_revision=self.client_revision,
            argument_vector=arguments,
            stdout_hash=_sha256(completed.stdout),
            stderr_hash=_sha256(completed.stderr),
            exit_status=completed.returncode,
            proof_hash=_sha256(proof),
            calendar_ids=tuple(value.decode() for value in calendar_ids),
        )

    def upgrade(self, receipt: TimestampReceipt, commitment_path: Path) -> TimestampReceipt:
        if not self.external_submission_authorized:
            raise ExternalTimestampGateError("external timestamp upgrade is not authorized")
        self._verify_binary()
        proof_path = Path(f"{commitment_path}.ots")
        completed = subprocess.run(
            (str(self.binary), "upgrade", str(proof_path)),
            check=False,
            capture_output=True,
        )
        if completed.returncode != 0:
            raise RuntimeError("OpenTimestamps proof upgrade failed")
        return receipt.model_copy(
            update={
                "external_state": "anchored",
                "proof_hash": _sha256(proof_path.read_bytes()),
                "stdout_hash": _sha256(completed.stdout),
                "stderr_hash": _sha256(completed.stderr),
                "exit_status": completed.returncode,
            }
        )

    def verify(
        self,
        commitment_path: Path,
        receipt: TimestampReceipt,
    ) -> TimestampVerification:
        self._verify_binary()
        proof_path = Path(f"{commitment_path}.ots")
        if _sha256(proof_path.read_bytes()) != receipt.proof_hash:
            raise TimestampIntegrityError("OpenTimestamps proof hash mismatch")
        arguments = (
            str(self.binary),
            "verify",
            "-f",
            str(commitment_path),
            str(proof_path),
        )
        completed = subprocess.run(arguments, check=False, capture_output=True)
        transcript = completed.stdout + completed.stderr
        parsed = self.parse_verification_transcript(transcript)
        return TimestampVerification(
            verification_id="timestamp-verification-00000001",
            verified=completed.returncode == 0 and parsed.verified,
            manifest_hash=_manifest_hash_from_commitment(commitment_path),
            commitment_file_hash=_sha256(commitment_path.read_bytes()),
            proof_hash=receipt.proof_hash,
            verified_at=datetime.now(UTC),
            transcript_hash=_sha256(transcript),
        )

    @staticmethod
    def parse_verification_transcript(transcript: bytes) -> ParsedVerification:
        block_match = re.search(rb"Bitcoin block\s+([0-9]+)", transcript, re.IGNORECASE)
        verified = b"success" in transcript.lower() and block_match is not None
        return ParsedVerification(
            verified=verified,
            bitcoin_block=int(block_match.group(1)) if block_match else None,
        )


def verify_freeze(
    artifact: FreezeArtifact,
    receipt: TimestampReceipt,
    adapter: TimestampAdapter,
) -> TimestampVerification:
    verify_freeze_artifact(artifact)
    if receipt.external_state not in {"submitted", "anchored"}:
        raise TimestampIntegrityError("freeze lacks submitted external timestamp evidence")
    if receipt.manifest_hash != artifact.manifest_hash:
        raise TimestampIntegrityError("timestamp receipt names a different manifest")
    if receipt.commitment_file_hash != artifact.commitment_file_hash:
        raise TimestampIntegrityError("timestamp receipt names a different commitment file")
    verification = adapter.verify(artifact.commitment_path, receipt)
    if not verification.verified:
        raise TimestampIntegrityError("external timestamp verification failed")
    if verification.manifest_hash != artifact.manifest_hash:
        raise TimestampIntegrityError("verification names a different manifest")
    return verification
