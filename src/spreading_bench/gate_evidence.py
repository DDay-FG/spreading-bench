from __future__ import annotations

import hashlib
import re
from datetime import datetime
from pathlib import Path
from typing import Literal, TypeVar

import orjson
from pydantic import BaseModel, Field, ValidationError, model_validator

from spreading_bench.annotation.models import LineAnnotation
from spreading_bench.annotation.provenance_gate import GoldProvenanceError, assert_gold_provenance
from spreading_bench.annotation.repass import (
    PassOneClosedEvent,
    RepassCommitment,
    RepassIntegrityError,
    verify_repass_commitment,
)
from spreading_bench.contracts import FrozenRecord
from spreading_bench.envs.adversaries import (
    ProbePair,
    ProbeResult,
    compare_reward_to_human_ordering,
)
from spreading_bench.envs.reward_search import ExploitSearchReport
from spreading_bench.freeze.holdback import HoldbackDecision
from spreading_bench.freeze.manifest import (
    FreezeArtifact,
    FreezeIntegrityError,
    verify_freeze_artifact,
)
from spreading_bench.freeze.timestamp import TimestampReceipt, TimestampVerification
from spreading_bench.ledger import LedgerIntegrityError, replay_and_verify
from spreading_bench.models.archive import (
    ModelArchiveIntegrityError,
    ModelRevisionManifest,
    verify_model_archive,
)
from spreading_bench.models.interactions import InteractionArchive, InteractionIntegrityError
from spreading_bench.pilot.blocklist import BlockedFiling
from spreading_bench.release.canary import (
    CanaryFormatError,
    CanaryRecord,
    CanaryReservation,
    verify_canaries,
)
from spreading_bench.release.claims_gate import ClaimsEvidenceError, check_claims_match_results
from spreading_bench.results.cutoffs import CutoffInterval


class GateEvidenceError(ValueError):
    """Raised when a phase artifact exists but does not prove its gate."""


class EvidenceSet(FrozenRecord):
    paths: tuple[Path, ...]
    explanation: str


class ModelCutoffEvidence(FrozenRecord):
    cutoff_id: str = Field(pattern=r"^model-cutoff-[0-9]{8}$")
    model_revision_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    interval: CutoffInterval | None
    interval_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    unknown_rationale: str | None = None
    recorded_at: datetime

    @model_validator(mode="after")
    def interval_commitment_matches(self) -> ModelCutoffEvidence:
        if self.interval is None and not self.unknown_rationale:
            raise ValueError("unknown model cutoff requires a rationale")
        payload = (
            self.interval.model_dump(mode="json")
            if self.interval is not None
            else {"state": "unknown", "rationale": self.unknown_rationale}
        )
        if _canonical_hash(payload) != self.interval_hash:
            raise ValueError("model cutoff interval hash mismatch")
        return self


class InteractionArchiveEvidence(FrozenRecord):
    archive_evidence_id: str = Field(pattern=r"^interaction-archive-[0-9]{8}$")
    archive_root: Path
    max_records_per_segment: int = Field(ge=1)
    record_count: int = Field(ge=1)
    checkpoint_count: int = Field(ge=0)
    last_record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    tree_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    recorded_at: datetime


class HoldbackDecisionEvidence(FrozenRecord):
    decision_id: str = Field(pattern=r"^holdback-decision-[0-9]{8}$")
    decision: HoldbackDecision
    statement_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    decided_at: datetime


class RewardProbeEvidence(FrozenRecord):
    probe_id: str = Field(pattern=r"^reward-probe-[0-9]{8}$")
    result: ProbeResult
    recorded_at: datetime


class RewardPairEvidence(FrozenRecord):
    pair_evidence_id: str = Field(pattern=r"^reward-pair-[0-9]{8}$")
    pair: ProbePair
    recorded_at: datetime


class ReleaseFilesManifest(FrozenRecord):
    schema_version: Literal["sbrelease-files.v0"]
    release_id: str = Field(min_length=1)
    release_root: Path
    files: tuple[str, ...]


ModelT = TypeVar("ModelT", bound=BaseModel)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical_hash(value: object) -> str:
    return _sha256(orjson.dumps(value, option=orjson.OPT_SORT_KEYS))


def _read_model(path: Path, model: type[ModelT]) -> ModelT:
    try:
        return model.model_validate(orjson.loads(path.read_bytes()))
    except (OSError, orjson.JSONDecodeError, ValidationError) as error:
        raise GateEvidenceError(f"invalid evidence: {path}") from error


def _ledger_models(path: Path, model: type[ModelT]) -> tuple[ModelT, ...]:
    try:
        state = replay_and_verify(path)
    except (OSError, LedgerIntegrityError, ValueError) as error:
        raise GateEvidenceError(f"append-only evidence does not verify: {path}") from error
    if state.record_count == 0:
        raise GateEvidenceError(f"append-only evidence is empty: {path}")
    try:
        return tuple(model.model_validate(payload) for payload in state.payloads)
    except ValidationError as error:
        raise GateEvidenceError(f"evidence payload schema does not verify: {path}") from error


def validate_repass_evidence(root: Path) -> EvidenceSet:
    public_path = root / "data/manifests/repass-commitment.json"
    encrypted_path = root / "data/manifests/repass-selection.age"
    commitment = _read_model(public_path, RepassCommitment)
    try:
        verify_repass_commitment(commitment, encrypted_path)
    except RepassIntegrityError as error:
        raise GateEvidenceError(str(error)) from error
    return EvidenceSet(
        paths=(public_path, encrypted_path),
        explanation="partition-specific public commitment and encrypted selection verify",
    )


def validate_pass_one_evidence(root: Path) -> EvidenceSet:
    commitment_set = validate_repass_evidence(root)
    public_path = commitment_set.paths[0]
    commitment = _read_model(public_path, RepassCommitment)
    events_path = root / "data/manifests/pass-one-events.jsonl"
    events = _ledger_models(events_path, PassOneClosedEvent)
    latest = events[-1]
    if latest.population_hashes != commitment.population_hashes:
        raise GateEvidenceError("pass-one population hashes do not match the sealed commitment")
    if latest.closed_at < commitment.sealed_at:
        raise GateEvidenceError("pass-one closure precedes re-pass preregistration")
    return EvidenceSet(
        paths=(*commitment_set.paths, events_path),
        explanation="pass-one closure follows and matches the sealed partition commitment",
    )


def validate_annotation_evidence(root: Path) -> EvidenceSet:
    path = root / "data/manifests/annotation-events.jsonl"
    records = _ledger_models(path, LineAnnotation)
    try:
        assert_gold_provenance(records)
    except GoldProvenanceError as error:
        raise GateEvidenceError(str(error)) from error
    gold_splits = {record.split for record in records if record.layer == "gold"}
    if gold_splits != {"development", "test"}:
        raise GateEvidenceError("annotation evidence lacks both development and test gold")
    return EvidenceSet(
        paths=(path,),
        explanation="human-only development and test gold provenance and telemetry verify",
    )


def validate_timestamp_evidence(root: Path) -> EvidenceSet:
    ledger_path = root / "data/manifests/freeze-timestamps.jsonl"
    try:
        state = replay_and_verify(ledger_path)
    except (OSError, LedgerIntegrityError, ValueError) as error:
        raise GateEvidenceError("timestamp evidence ledger does not verify") from error
    receipts: list[TimestampReceipt] = []
    verifications: list[TimestampVerification] = []
    try:
        for payload in state.payloads:
            if "receipt_id" in payload:
                receipts.append(TimestampReceipt.model_validate(payload))
            elif "verification_id" in payload:
                verifications.append(TimestampVerification.model_validate(payload))
            else:
                raise GateEvidenceError("timestamp ledger contains an unknown record type")
    except ValidationError as error:
        raise GateEvidenceError("timestamp evidence payload does not verify") from error
    if not receipts:
        raise GateEvidenceError("no external timestamp receipt exists")
    receipt = receipts[-1]
    if receipt.exit_status != 0 or not receipt.calendar_ids:
        raise GateEvidenceError("timestamp submission lacks successful external calendar evidence")
    manifest_path = root / "data/manifests/freeze-manifest.json"
    commitment_path = root / "data/manifests/freeze-commitment.txt"
    proof_path = Path(f"{commitment_path}.ots")
    artifact = FreezeArtifact(
        manifest_path=manifest_path,
        commitment_path=commitment_path,
        manifest_hash=receipt.manifest_hash,
        commitment_file_hash=receipt.commitment_file_hash,
    )
    try:
        verify_freeze_artifact(artifact)
        if _sha256(proof_path.read_bytes()) != receipt.proof_hash:
            raise GateEvidenceError("external timestamp proof hash mismatch")
    except (OSError, FreezeIntegrityError) as error:
        raise GateEvidenceError("frozen bytes do not match timestamp evidence") from error
    if verifications:
        latest = verifications[-1]
        if (
            not latest.verified
            or latest.manifest_hash != receipt.manifest_hash
            or latest.proof_hash != receipt.proof_hash
        ):
            raise GateEvidenceError("latest timestamp verification does not match the receipt")
    return EvidenceSet(
        paths=(ledger_path, manifest_path, commitment_path, proof_path),
        explanation="external timestamp receipt, proof, and frozen bytes verify",
    )


def validate_pilot_blocklist(root: Path) -> EvidenceSet:
    path = root / "data/manifests/pilot-blocklist.jsonl"
    records = _ledger_models(path, BlockedFiling)
    ciks = [record.cik for record in records]
    accessions = [record.accession for record in records]
    if len(ciks) != len(set(ciks)) or len(accessions) != len(set(accessions)):
        raise GateEvidenceError("pilot blocklist reuses a CIK or accession")
    return EvidenceSet(
        paths=(path,),
        explanation=f"{len(records)} append-only pilot exclusions verify",
    )


def validate_model_archives(root: Path) -> EvidenceSet:
    path = root / "data/manifests/model-revisions.jsonl"
    manifests = _ledger_models(path, ModelRevisionManifest)
    try:
        for manifest in manifests:
            verify_model_archive(manifest)
    except ModelArchiveIntegrityError as error:
        raise GateEvidenceError(str(error)) from error
    return EvidenceSet(
        paths=(path,),
        explanation=f"{len(manifests)} exact local model archives verify",
    )


def _tree_hash(root: Path) -> str:
    entries = []
    for path in sorted(candidate for candidate in root.rglob("*") if candidate.is_file()):
        value = path.read_bytes()
        entries.append(
            {
                "path": path.relative_to(root).as_posix(),
                "byte_length": len(value),
                "sha256": _sha256(value),
            }
        )
    return _canonical_hash(entries)


def validate_interaction_archives(root: Path) -> EvidenceSet:
    path = root / "data/manifests/interaction-checkpoints.jsonl"
    evidence_records = _ledger_models(path, InteractionArchiveEvidence)
    try:
        for evidence in evidence_records:
            if not evidence.archive_root.is_dir():
                raise GateEvidenceError("raw interaction archive root is absent")
            archive = InteractionArchive(
                evidence.archive_root,
                max_records_per_segment=evidence.max_records_per_segment,
            )
            state = archive.full_replay()
            if (
                state.record_count != evidence.record_count
                or state.checkpoint_count != evidence.checkpoint_count
                or state.last_record_hash != evidence.last_record_hash
                or _tree_hash(evidence.archive_root) != evidence.tree_hash
            ):
                raise GateEvidenceError("raw interaction archive evidence does not match replay")
    except (OSError, InteractionIntegrityError) as error:
        raise GateEvidenceError("raw interaction archive replay failed") from error
    return EvidenceSet(
        paths=(path,),
        explanation=f"{len(evidence_records)} exact-byte interaction archives fully replay",
    )


def validate_model_cutoffs(root: Path) -> EvidenceSet:
    cutoff_path = root / "data/manifests/model-cutoffs.jsonl"
    cutoffs = _ledger_models(cutoff_path, ModelCutoffEvidence)
    model_path = root / "data/manifests/model-revisions.jsonl"
    models = _ledger_models(model_path, ModelRevisionManifest)
    expected = {model.local_archive_root_hash for model in models}
    actual = {cutoff.model_revision_hash for cutoff in cutoffs}
    if actual != expected:
        raise GateEvidenceError("model cutoff records do not cover the exact model revision set")
    return EvidenceSet(
        paths=(cutoff_path, model_path),
        explanation="every exact model revision has a committed cutoff uncertainty record",
    )


def _ledger_envelopes(path: Path) -> tuple[dict[str, object], ...]:
    try:
        replay_and_verify(path)
        return tuple(orjson.loads(line) for line in path.read_bytes().splitlines())
    except (OSError, orjson.JSONDecodeError, LedgerIntegrityError, ValueError) as error:
        raise GateEvidenceError(f"append-only evidence does not verify: {path}") from error


def validate_release_canaries(root: Path) -> EvidenceSet:
    registry_path = root / "data/manifests/canary-registry.jsonl"
    envelopes = _ledger_envelopes(registry_path)
    reservations: dict[str, tuple[CanaryReservation, str]] = {}
    embeddings: list[CanaryRecord] = []
    try:
        for envelope in envelopes:
            payload = envelope["payload"]
            if not isinstance(payload, dict):
                raise GateEvidenceError("canary registry payload is not an object")
            if "reservation_id" in payload:
                reservation = CanaryReservation.model_validate(payload)
                reservations[reservation.canary_guid] = (
                    reservation,
                    str(envelope["record_hash"]),
                )
            elif "record_id" in payload:
                embeddings.append(CanaryRecord.model_validate(payload))
            else:
                raise GateEvidenceError("canary registry contains an unknown record type")
    except (KeyError, ValidationError) as error:
        raise GateEvidenceError("canary registry payload does not verify") from error
    if not embeddings:
        raise GateEvidenceError("release has no embedded canary records")
    for record in embeddings:
        reserved = reservations.get(record.canary_guid)
        if reserved is None or reserved[1] != record.registry_record_hash:
            raise GateEvidenceError("canary embedding lacks its exact prior reservation")
        if (
            reserved[0].release_id != record.release_id
            or reserved[0].relative_path != record.relative_path
        ):
            raise GateEvidenceError("canary reservation and embedding disagree")
    try:
        verify_canaries(embeddings)
    except CanaryFormatError as error:
        raise GateEvidenceError(str(error)) from error
    release_manifest_path = root / "data/manifests/release-files.json"
    release_manifest = _read_model(release_manifest_path, ReleaseFilesManifest)
    expected_files = set(release_manifest.files)
    actual_files = {
        record.relative_path
        for record in embeddings
        if record.release_id == release_manifest.release_id
    }
    if not expected_files or expected_files != actual_files:
        raise GateEvidenceError("release file manifest and canary embeddings do not match")
    if any(
        "private" in value.casefold() and "test" in value.casefold()
        for value in expected_files
    ):
        raise GateEvidenceError("private-test material appears in the release file manifest")
    release_root = release_manifest.release_root.resolve()
    for record in embeddings:
        try:
            relative = record.path.resolve().relative_to(release_root).as_posix()
        except ValueError as error:
            raise GateEvidenceError("canary record escapes the release root") from error
        if relative != record.relative_path:
            raise GateEvidenceError("canary record path does not match its release-relative path")
    return EvidenceSet(
        paths=(registry_path, release_manifest_path),
        explanation=f"{len(actual_files)} release files have unique verified canaries",
    )


def validate_holdback_decision(root: Path) -> EvidenceSet:
    path = root / "data/manifests/holdback-decisions.jsonl"
    decisions = _ledger_models(path, HoldbackDecisionEvidence)
    latest = decisions[-1]
    if latest.decision.owner != "Darrell":
        raise GateEvidenceError("private-test holdback owner is not Darrell")
    return EvidenceSet(
        paths=(path,),
        explanation=(
            f"Darrell explicitly recorded the private-test state as {latest.decision.state}"
        ),
    )


def validate_tool_use_document(root: Path) -> EvidenceSet:
    path = root / "docs/methodology/tool-use-v2.1.md"
    try:
        value = path.read_text(encoding="utf-8").casefold()
    except OSError as error:
        raise GateEvidenceError("tool-use v2.1 specification is absent") from error
    required = (
        "specification only",
        "implementation is deferred",
        "excluded from v2 headline results",
        "retrieve_span",
        "retrieve_cell",
        "action budget",
        "gold targets",
        "raw interaction record",
    )
    missing = [term for term in required if term not in value]
    if missing:
        raise GateEvidenceError(f"tool-use v2.1 specification is incomplete: {missing}")
    return EvidenceSet(
        paths=(path,),
        explanation="deferred v2.1 retrieval action contract verifies",
    )


def validate_reward_soundness(root: Path) -> EvidenceSet:
    protocol_path = root / "data/manifests/reward-probe-protocol.json"
    try:
        protocol = orjson.loads(protocol_path.read_bytes())
    except (OSError, orjson.JSONDecodeError) as error:
        raise GateEvidenceError("reward probe protocol is absent or invalid") from error
    if not isinstance(protocol, dict):
        raise GateEvidenceError("reward probe protocol is not an object")
    stored_hash = protocol.get("content_hash")
    unhashed = {key: value for key, value in protocol.items() if key != "content_hash"}
    required_policies = {
        "frequent-parent",
        "statement-root",
        "blanket-abstain",
        "invalid-action",
        "terminal-bonus",
        "constraint-bonus",
    }
    if (
        protocol.get("state") != "production-frozen"
        or stored_hash != _canonical_hash(unhashed)
        or set(protocol.get("registered_policies", ())) != required_policies
        or not protocol.get("packet_ids")
        or any(str(value).startswith("fixture-") for value in protocol.get("packet_ids", ()))
    ):
        raise GateEvidenceError("production reward probe protocol does not verify")
    probe_path = root / "data/manifests/reward-probe-results.jsonl"
    pair_path = root / "data/manifests/reward-human-ordering.jsonl"
    search_path = root / "data/manifests/reward-search-report.json"
    probes = _ledger_models(probe_path, RewardProbeEvidence)
    pairs = _ledger_models(pair_path, RewardPairEvidence)
    search = _read_model(search_path, ExploitSearchReport)
    adversary_names = {
        record.result.policy_name
        for record in probes
        if not record.result.policy_name.startswith("honest-match:")
    }
    if adversary_names != required_policies:
        raise GateEvidenceError("reward probe results do not cover every registered adversary")
    if any(record.result.exploit_status == "unresolved" for record in probes):
        raise GateEvidenceError("reward probe results contain an unresolved exploit")
    if search.unresolved_exploits:
        raise GateEvidenceError("property search contains an unresolved exploit")
    if search.protocol_hash != protocol.get("search_budget_hash"):
        raise GateEvidenceError("reward search report does not match the registered budget")
    human_report = compare_reward_to_human_ordering(record.pair for record in pairs)
    if human_report.unresolved_inversions:
        raise GateEvidenceError("reward-versus-human ordering contains an unresolved inversion")
    soundness_path = root / "REWARD_SOUNDNESS.md"
    try:
        soundness = soundness_path.read_text(encoding="utf-8").casefold()
    except OSError as error:
        raise GateEvidenceError("reward soundness report is absent") from error
    if "control-plane-only" in soundness or "pending" in soundness:
        raise GateEvidenceError("reward soundness report is not production evidence")
    return EvidenceSet(
        paths=(protocol_path, probe_path, pair_path, search_path, soundness_path),
        explanation="registered probes, search, mitigations, and human ordering all verify",
    )


def validate_claims(root: Path) -> EvidenceSet:
    claims_path = root / "claims/claims.yaml"
    try:
        report = check_claims_match_results(claims_path, root / "results")
    except (OSError, ClaimsEvidenceError, ValueError) as error:
        raise GateEvidenceError(str(error)) from error
    return EvidenceSet(
        paths=(claims_path,),
        explanation=(
            f"{report.claim_count} publication claims recompute from {report.result_count} results"
        ),
    )


def validate_release_documents(root: Path) -> EvidenceSet:
    paths = (
        root / "DATASHEET.md",
        root / "PILOT_REPORT.md",
        root / "paper/sections/methods.md",
        root / "paper/sections/results.md",
        root / "paper/sections/limitations.md",
    )
    try:
        values = {path: path.read_text(encoding="utf-8") for path in paths}
    except OSError as error:
        raise GateEvidenceError("required release document is absent") from error
    prohibited_states = ("placeholder", "pending", "not-started", "control-plane-only")
    if any(term in value.casefold() for value in values.values() for term in prohibited_states):
        raise GateEvidenceError("release documents still contain placeholder state")
    if "CR-0001" not in values[paths[0]] or "CR-0001" not in values[paths[-1]]:
        raise GateEvidenceError("release documents omit the required incident disclosure")
    pilot = values[paths[1]].casefold()
    if "failure" not in pilot or "dead end" not in pilot:
        raise GateEvidenceError("pilot report omits failures or dead ends")
    if not re.search(r"claim-[0-9]{8}", values[paths[3]]):
        raise GateEvidenceError("paper results do not link a machine-readable claim ID")
    return EvidenceSet(
        paths=paths,
        explanation="release documents are evidence-linked and complete",
    )
