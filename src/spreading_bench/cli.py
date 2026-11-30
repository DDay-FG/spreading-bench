from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

import anyio
import orjson
import typer
import yaml

from spreading_bench.authorization import (
    CollectionAuthorizationEvidenceError,
    validate_collection_authorization,
)
from spreading_bench.cleanroom.guard import ProhibitedReferenceError, scan_repository
from spreading_bench.contracts import FrozenRecord, GateRecord
from spreading_bench.freeze.benchmark_card import (
    BenchmarkCardIntegrityError,
    verify_frozen_benchmark_card,
)
from spreading_bench.gate_evidence import (
    EvidenceSet,
    GateEvidenceError,
    validate_annotation_evidence,
    validate_claims,
    validate_holdback_decision,
    validate_interaction_archives,
    validate_model_archives,
    validate_model_cutoffs,
    validate_pass_one_evidence,
    validate_pilot_blocklist,
    validate_release_canaries,
    validate_release_documents,
    validate_repass_evidence,
    validate_reward_soundness,
    validate_timestamp_evidence,
    validate_tool_use_document,
)
from spreading_bench.ledger import append_jsonl, replay_and_verify
from spreading_bench.local_identity import (
    LocalIdentityEvidenceError,
    validate_chronicle_project_root,
    validate_token_dashboard_project,
)
from spreading_bench.sources.sec.bulk_universe import (
    BulkFetcher,
    BulkSchemaError,
    fetch_official_bulk_universe,
    load_bulk_universe_from_manifest,
    write_or_verify_bulk_manifest,
)
from spreading_bench.sources.sec.client import SecClient, validate_sec_contact_environment
from spreading_bench.sources.sec.collector import (
    PilotBatchResult,
    SecPilotCollector,
    execute_pilot_smoke,
    plan_pilot_batch,
    run_pilot_batch,
)
from spreading_bench.sources.sec.manifest import SourceRecord
from spreading_bench.sources.sec.raw_cache import RawCache, RawCacheEntry
from spreading_bench.sources.sec.rights import SecRightsEvidenceError, validate_sec_rights_evidence
from spreading_bench.sources.sec.selection import sacrificial_smoke_candidate
from spreading_bench.telemetry import BuildTelemetryEvidenceError, validate_build_telemetry


class Phase(StrEnum):
    collection = "collection"
    annotation = "annotation"
    freeze = "freeze"
    model_runs = "model-runs"
    publication = "publication"


class GateCheck(FrozenRecord):
    key: str
    status: Literal["passed", "blocked"]
    evidence_paths: tuple[str, ...]
    evidence_hashes: tuple[str, ...]
    explanation: str


class PhaseGateReport(FrozenRecord):
    phase: str
    status: Literal["passed", "blocked"]
    checks: tuple[GateCheck, ...]
    missing: tuple[str, ...]
    permanent_claim_status: Literal["void", "unknown"]
    decision_owner: str | None = None
    decision_warning: str | None = None


CheckFunction = Callable[[Path, str], GateCheck]
EvidenceValidator = Callable[[Path], EvidenceSet]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _passed(key: str, paths: tuple[Path, ...], explanation: str) -> GateCheck:
    return GateCheck(
        key=key,
        status="passed",
        evidence_paths=tuple(path.as_posix() for path in paths),
        evidence_hashes=tuple(_sha256(path) for path in paths if path.is_file()),
        explanation=explanation,
    )


def _blocked(key: str, explanation: str, paths: tuple[Path, ...] = ()) -> GateCheck:
    existing = tuple(path for path in paths if path.is_file())
    return GateCheck(
        key=key,
        status="blocked",
        evidence_paths=tuple(path.as_posix() for path in existing),
        evidence_hashes=tuple(_sha256(path) for path in existing),
        explanation=explanation,
    )


def _required_files(root: Path, key: str, relative_paths: tuple[str, ...]) -> GateCheck:
    paths = tuple(root / relative for relative in relative_paths)
    if all(path.is_file() for path in paths):
        return _passed(key, paths, "required local control artifacts exist")
    missing = [
        relative for relative, path in zip(relative_paths, paths, strict=True) if not path.is_file()
    ]
    return _blocked(key, f"missing local artifacts: {', '.join(missing)}", paths)


def _check_ratification(root: Path, key: str) -> GateCheck:
    path = root / "data/manifests/spec-plan-ratification.jsonl"
    if not path.is_file():
        return _blocked(key, "specification and plan ratification record is absent")
    try:
        record = orjson.loads(path.read_bytes())
        stored_hash = record.pop("record_hash")
        canonical = orjson.dumps(record, option=orjson.OPT_SORT_KEYS) + b"\n"
        valid = (
            hashlib.sha256(canonical).hexdigest() == stored_hash
            and str(record["approved_commit_sha"]).startswith("15255f7")
            and record["status"] == "passed"
        )
    except (KeyError, TypeError, orjson.JSONDecodeError):
        valid = False
    if not valid:
        return _blocked(key, "ratification record does not verify", (path,))
    return _passed(key, (path,), "ratification binds to the Task 0 tree at 15255f7")


def _claim_status(root: Path) -> Literal["void", "unknown"]:
    path = root / "data/manifests/cleanroom-status.jsonl"
    try:
        state = replay_and_verify(path)
    except (OSError, ValueError):
        return "unknown"
    is_void = any(
        payload.get("independent_reproduction_status") == "void" for payload in state.payloads
    )
    return "void" if is_void else "unknown"


def _check_cleanroom(root: Path, key: str) -> GateCheck:
    path = root / "CLEANROOM.md"
    if path.is_file() and "CR-0001" in path.read_text(encoding="utf-8"):
        return _passed(key, (path,), "incident and claim boundaries are recorded")
    return _blocked(key, "clean-room incident record is absent", (path,))


def _check_cleanroom_guard(root: Path, key: str) -> GateCheck:
    required = _required_files(
        root,
        key,
        (
            "configs/cleanroom-denylist.yaml",
            "data/manifests/cleanroom-status.jsonl",
            "src/spreading_bench/cleanroom/guard.py",
            "tests/cleanroom/test_cleanroom_guard.py",
        ),
    )
    if required.status == "blocked":
        return required
    try:
        report = scan_repository(root)
    except ProhibitedReferenceError as error:
        return _blocked(key, str(error), tuple(root / path for path in required.evidence_paths))
    return _passed(
        key,
        tuple(root / path for path in required.evidence_paths),
        f"runtime guard and repository scan pass across {report.files_scanned} files",
    )


def _check_data_license(root: Path, key: str) -> GateCheck:
    documents = (root / "DATA_LICENSE.md", root / "SOURCE_REGISTER.md")
    if not all(path.is_file() for path in documents):
        return _required_files(root, key, ("DATA_LICENSE.md", "SOURCE_REGISTER.md"))
    ledger = root / "data/manifests/sec-rights-references.jsonl"
    try:
        evidence = validate_sec_rights_evidence(root)
    except SecRightsEvidenceError as error:
        return _blocked(key, str(error), (*documents, ledger))
    return _passed(
        key,
        (*documents, evidence.path),
        "official SEC source-rights references and license records verify",
    )


def _check_id_registry(root: Path, key: str) -> GateCheck:
    return _required_files(
        root,
        key,
        (
            "src/spreading_bench/ids.py",
            "data/manifests/id-registry.jsonl",
            "tests/contracts/test_id_registry.py",
        ),
    )


def _check_sec_policy(root: Path, key: str) -> GateCheck:
    config = root / "configs/sources/sec.yaml"
    client = root / "src/spreading_bench/sources/sec/client.py"
    if not config.is_file() or not client.is_file():
        return _blocked(key, "SEC client policy or implementation is absent", (config, client))
    try:
        payload = yaml.safe_load(config.read_text(encoding="utf-8"))
        valid = (
            0 < float(payload["requests_per_second"]) <= 10
            and float(payload["maximum_allowed_requests_per_second"]) == 10
            and payload["contact_email_env"] == "SPREADING_BENCH_SEC_CONTACT"
        )
    except (KeyError, TypeError, ValueError, yaml.YAMLError):
        valid = False
    if not valid:
        return _blocked(key, "SEC identity or rate policy does not verify", (config, client))
    return _passed(key, (config, client), "SEC identity and maximum rate are code-enforced")


def _check_raw_cache_tests(root: Path, key: str) -> GateCheck:
    return _required_files(
        root,
        key,
        (
            "src/spreading_bench/sources/sec/raw_cache.py",
            "tests/sources/sec/test_raw_cache.py",
        ),
    )


def _check_registered_project(root: Path, key: str) -> GateCheck:
    path = root / "data/manifests/token-dashboard-project.json"
    if not path.is_file():
        return _blocked(key, "live token-dashboard project registration is absent")
    try:
        evidence = validate_token_dashboard_project(root)
    except LocalIdentityEvidenceError as error:
        return _blocked(key, str(error), (path,))
    return _passed(
        key,
        (path,),
        f"live token-dashboard project {evidence.project_id} is verified",
    )


def _check_chronicle_root(root: Path, key: str) -> GateCheck:
    path = root / "data/manifests/chronicle-project-root.json"
    if not path.is_file():
        return _blocked(key, "Chronicle project-root reconciliation is absent")
    try:
        evidence = validate_chronicle_project_root(root)
    except LocalIdentityEvidenceError as error:
        return _blocked(key, str(error), (path,))
    return _passed(
        key,
        (path,),
        f"Chronicle packet {evidence.packet_id} resolves to the canonical repository root",
    )


def _check_build_telemetry(root: Path, key: str) -> GateCheck:
    path = root / "telemetry/build-events.jsonl"
    if not path.is_file():
        return _blocked(key, "build telemetry ledger is absent")
    try:
        evidence = validate_build_telemetry(root)
    except BuildTelemetryEvidenceError as error:
        return _blocked(key, str(error), (path,))
    terminal = evidence.terminal_event
    return _passed(
        key,
        (path, evidence.config_path),
        f"paired measured build telemetry ends at {terminal.event_id}",
    )


def _check_collection_authorization(root: Path, key: str) -> GateCheck:
    ledger_path = root / "data/manifests/collection-authorizations.jsonl"
    policy_path = root / "configs/project.yaml"
    try:
        evidence = validate_collection_authorization(root)
    except CollectionAuthorizationEvidenceError as error:
        return _blocked(key, str(error), (ledger_path, policy_path))
    return _passed(
        key,
        evidence.paths,
        "durable collection approval and narrow execution policy verify",
    )


def _external_action_authorization(action: str, approved_gate: str) -> CheckFunction:
    def check(root: Path, key: str) -> GateCheck:
        path = root / "configs/project.yaml"
        if not path.is_file():
            return _blocked(key, "project execution policy is absent")
        try:
            payload = yaml.safe_load(path.read_text(encoding="utf-8"))
            valid = (
                payload["execution_gate"] in {approved_gate, "full-execution-approved"}
                and payload["external_actions"][action] == "approved"
            )
        except (KeyError, TypeError, yaml.YAMLError):
            valid = False
        if not valid:
            return _blocked(
                key,
                f"{action.replace('_', ' ')} remains outside the control-plane-only approval",
                (path,),
            )
        return _passed(key, (path,), f"{action.replace('_', ' ')} is separately approved")

    return check


def _check_benchmark_card(root: Path, key: str) -> GateCheck:
    card_path = root / "BENCHMARK_CARD.md"
    commitment_path = root / "data/manifests/benchmark-card-freeze.json"
    try:
        record = verify_frozen_benchmark_card(root)
    except BenchmarkCardIntegrityError as error:
        return _blocked(key, str(error), (card_path, commitment_path))
    manifest_paths = tuple(root / reference.path for reference in record.manifests.values())
    return _passed(
        key,
        (card_path, commitment_path, *manifest_paths),
        "benchmark card bytes and all six canonical manifest links verify",
    )


def _validated_evidence(validator: EvidenceValidator) -> CheckFunction:
    def check(root: Path, key: str) -> GateCheck:
        try:
            evidence = validator(root)
        except GateEvidenceError as error:
            return _blocked(key, str(error))
        return _passed(key, evidence.paths, evidence.explanation)

    return check


CHECKS: dict[str, CheckFunction] = {
    "spec-plan-ratified": _check_ratification,
    "cleanroom": _check_cleanroom,
    "cleanroom-guard": _check_cleanroom_guard,
    "data-license": _check_data_license,
    "id-registry": _check_id_registry,
    "sec-client-policy": _check_sec_policy,
    "raw-cache-tests": _check_raw_cache_tests,
    "token-dashboard-project": _check_registered_project,
    "chronicle-project-root": _check_chronicle_root,
    "build-telemetry": _check_build_telemetry,
    "collection-execution-authorization": _check_collection_authorization,
    "freeze-timestamp-authorization": _external_action_authorization(
        "freeze_timestamp_submission", "freeze-timestamp-approved"
    ),
    "model-execution-authorization": _external_action_authorization(
        "model_execution", "model-execution-approved"
    ),
    "publication-authorization": _external_action_authorization(
        "publication", "publication-approved"
    ),
    "gold-provenance": lambda root, key: _required_files(
        root, key, ("src/spreading_bench/annotation/provenance_gate.py",)
    ),
    "gold-assistance-isolation": lambda root, key: _required_files(
        root, key, ("src/spreading_bench/annotation/session_policy.py",)
    ),
    "repass-sealed": _validated_evidence(validate_repass_evidence),
    "repass-blind": _validated_evidence(validate_pass_one_evidence),
    "annotation-telemetry": _validated_evidence(validate_annotation_evidence),
    "benchmark-card-frozen": _check_benchmark_card,
    "external-freeze-proof": _validated_evidence(validate_timestamp_evidence),
    "pilot-blocklist": _validated_evidence(validate_pilot_blocklist),
    "reward-soundness": _validated_evidence(validate_reward_soundness),
    "tool-use-v2.1-doc": _validated_evidence(validate_tool_use_document),
    "model-revision-archive": _validated_evidence(validate_model_archives),
    "raw-interactions": _validated_evidence(validate_interaction_archives),
    "cutoff-stratification": _validated_evidence(validate_model_cutoffs),
    "release-canaries": _validated_evidence(validate_release_canaries),
    "private-test-holdback": _validated_evidence(validate_holdback_decision),
    "claims-match-results": _validated_evidence(validate_claims),
    "release-docs": _validated_evidence(validate_release_documents),
}


PHASE_KEYS: dict[Phase, tuple[str, ...]] = {
    Phase.collection: (
        "spec-plan-ratified",
        "cleanroom",
        "cleanroom-guard",
        "data-license",
        "id-registry",
        "sec-client-policy",
        "raw-cache-tests",
        "collection-execution-authorization",
        "token-dashboard-project",
        "chronicle-project-root",
        "build-telemetry",
    ),
    Phase.annotation: (
        "spec-plan-ratified",
        "gold-provenance",
        "gold-assistance-isolation",
        "repass-sealed",
    ),
    Phase.freeze: (
        "spec-plan-ratified",
        "freeze-timestamp-authorization",
        "benchmark-card-frozen",
        "external-freeze-proof",
        "pilot-blocklist",
        "repass-blind",
        "annotation-telemetry",
        "reward-soundness",
        "tool-use-v2.1-doc",
    ),
    Phase.model_runs: (
        "spec-plan-ratified",
        "model-execution-authorization",
        "benchmark-card-frozen",
        "model-revision-archive",
        "raw-interactions",
        "cutoff-stratification",
    ),
    Phase.publication: (
        "spec-plan-ratified",
        "publication-authorization",
        "external-freeze-proof",
        "release-canaries",
        "private-test-holdback",
        "claims-match-results",
        "release-docs",
    ),
}


def evaluate_phase(root: Path, phase: Phase) -> PhaseGateReport:
    checks = tuple(CHECKS[key](root, key) for key in PHASE_KEYS[phase])
    missing = tuple(check.key for check in checks if check.status == "blocked")
    publication = phase is Phase.publication
    return PhaseGateReport(
        phase=phase.value,
        status="blocked" if missing else "passed",
        checks=checks,
        missing=missing,
        permanent_claim_status=_claim_status(root),
        decision_owner="Darrell" if publication else None,
        decision_warning=(
            "Publishing private test data is irreversible and requires Darrell's explicit decision."
            if publication
            else None
        ),
    )


app = typer.Typer(no_args_is_help=True, add_completion=False)
gate_app = typer.Typer(no_args_is_help=True, add_completion=False)
sec_app = typer.Typer(no_args_is_help=True, add_completion=False)
app.add_typer(gate_app, name="gate")
app.add_typer(sec_app, name="sec")


class RecordedCollectionGateError(PermissionError):
    """Raised before contact or transport construction when the recorded gate is stale."""


class _CacheFirstSecFetcher(BulkFetcher):
    def __init__(self, *, cache: RawCache, client: SecClient) -> None:
        self.cache = cache
        self.client = client

    async def fetch(self, url: str) -> RawCacheEntry:
        cached = self.cache.find_by_requested_url(url)
        return cached if cached is not None else await self.client.fetch(url)


def _require_recorded_collection_gate(root: Path) -> GateRecord:
    report = evaluate_phase(root, Phase.collection)
    if report.status != "passed":
        raise RecordedCollectionGateError(
            f"live collection gate is blocked: {', '.join(report.missing)}"
        )
    state = replay_and_verify(root / "data/manifests/gate-events.jsonl")
    records = tuple(
        GateRecord.model_validate(payload)
        for payload in state.payloads
        if payload.get("phase") == Phase.collection.value
    )
    if not records or records[-1].status != "passed":
        raise RecordedCollectionGateError("no passed collection gate record exists")
    expected_hashes = tuple(
        evidence_hash
        for check in report.checks
        for evidence_hash in check.evidence_hashes
    )
    latest = records[-1]
    if latest.evidence_hashes != expected_hashes:
        raise RecordedCollectionGateError(
            "latest collection gate record does not bind the current live evidence"
        )
    return latest


def _resolve_sec_contact() -> str:
    if os.environ.get("SPREADING_BENCH_SEC_CONTACT"):
        validate_sec_contact_environment(os.environ)
        return os.environ["SPREADING_BENCH_SEC_CONTACT"]
    completed = subprocess.run(
        [
            "security",
            "find-generic-password",
            "-s",
            "spreading-bench-sec-contact",
            "-a",
            "SPREADING_BENCH_SEC_CONTACT",
            "-w",
        ],
        check=False,
        capture_output=True,
    )
    if completed.returncode != 0:
        raise ValueError("SEC contact is unavailable from the protected local source")
    contact = completed.stdout.decode("utf-8", errors="strict").strip()
    os.environ["SPREADING_BENCH_SEC_CONTACT"] = contact
    validate_sec_contact_environment(os.environ)
    return contact


@sec_app.command("contact-check")
def sec_contact_check() -> None:
    try:
        validate_sec_contact_environment(os.environ)
    except ValueError:
        typer.echo("invalid")
        raise typer.Exit(code=2) from None
    typer.echo("valid")


@sec_app.command("pilot-smoke")
def sec_pilot_smoke(
    root: Annotated[
        Path | None,
        typer.Option("--root", exists=True, file_okay=False),
    ] = None,
    cache_root: Annotated[
        Path | None,
        typer.Option("--cache-root", file_okay=False),
    ] = None,
) -> None:
    resolved_root = (root or Path.cwd()).resolve()
    resolved_cache_root = (
        cache_root or Path.home() / "Library/Caches/spreading-bench/raw"
    ).resolve()
    if resolved_cache_root == resolved_root or resolved_cache_root.is_relative_to(resolved_root):
        typer.echo("blocked: raw cache must remain outside the repository")
        raise typer.Exit(code=2)

    client_holder: list[SecClient] = []
    gate_holder: list[GateRecord] = []

    def gate_check() -> None:
        gate_holder.append(_require_recorded_collection_gate(resolved_root))

    def collector_factory(contact: str) -> SecPilotCollector:
        cache = RawCache(resolved_cache_root)
        client = SecClient(cache=cache, contact_email=contact)
        client_holder.append(client)
        return SecPilotCollector(root=resolved_root, cache=cache, client=client)

    async def run() -> SourceRecord:
        return await execute_pilot_smoke(
            gate_check=gate_check,
            contact_resolver=_resolve_sec_contact,
            collector_factory=collector_factory,
            candidate=sacrificial_smoke_candidate(),
        )

    try:
        record = anyio.run(run)
    except (OSError, PermissionError, RuntimeError, ValueError) as error:
        typer.echo(f"blocked: {error}")
        raise typer.Exit(code=2) from None
    client = client_holder[0]
    source_state = replay_and_verify(
        resolved_root / "data/manifests/sec-source-records.jsonl"
    )
    gate_record = gate_holder[0]
    payload = {
        "accession": record.accession,
        "cache_bytes": sum(resource.byte_count for resource in record.resources),
        "collection_gate_id": gate_record.gate_id,
        "filings": 1,
        "manifest_ledger_hash": source_state.last_hash,
        "manifest_records": source_state.record_count,
        "packet_id": record.packet_id,
        "raw_objects": len({resource.body_hash for resource in record.resources}),
        "requests": client.request_count,
        "retries": client.retry_count,
        "source_record_id": record.source_record_id,
    }
    typer.echo(orjson.dumps(payload, option=orjson.OPT_SORT_KEYS).decode())


@sec_app.command("pilot-universe")
def sec_pilot_universe(
    root: Annotated[
        Path | None,
        typer.Option("--root", exists=True, file_okay=False),
    ] = None,
    cache_root: Annotated[
        Path | None,
        typer.Option("--cache-root", file_okay=False),
    ] = None,
) -> None:
    resolved_root = (root or Path.cwd()).resolve()
    resolved_cache_root = (
        cache_root or Path.home() / "Library/Caches/spreading-bench/raw"
    ).resolve()
    if resolved_cache_root == resolved_root or resolved_cache_root.is_relative_to(resolved_root):
        typer.echo("blocked: raw cache must remain outside the repository")
        raise typer.Exit(code=2)
    try:
        gate_record = _require_recorded_collection_gate(resolved_root)
        contact = _resolve_sec_contact()
        cache = RawCache(resolved_cache_root)
        client = SecClient(cache=cache, contact_email=contact)
        fetcher = _CacheFirstSecFetcher(cache=cache, client=client)
        universe = anyio.run(fetch_official_bulk_universe, fetcher)
        manifest = write_or_verify_bulk_manifest(root=resolved_root, universe=universe)
        state = replay_and_verify(
            resolved_root / "data/manifests/sec-bulk-universes.jsonl"
        )
    except (OSError, PermissionError, RuntimeError, ValueError) as error:
        typer.echo(f"blocked: {error}")
        raise typer.Exit(code=2) from None
    payload = {
        "collection_gate_id": gate_record.gate_id,
        "manifest_id": manifest.manifest_id,
        "manifest_ledger_hash": state.last_hash,
        "population_count": manifest.population_count,
        "population_hash": manifest.population_hash,
        "raw_objects": len({resource.body_hash for resource in manifest.resources}),
        "requests": client.request_count,
        "retries": client.retry_count,
        "universe_id": manifest.universe_id,
    }
    typer.echo(orjson.dumps(payload, option=orjson.OPT_SORT_KEYS).decode())


@sec_app.command("pilot-batch")
def sec_pilot_batch(
    target: Annotated[int, typer.Option("--target", min=1, max=100)],
    batch_size: Annotated[int, typer.Option("--batch-size", min=1, max=20)],
    root: Annotated[
        Path | None,
        typer.Option("--root", exists=True, file_okay=False),
    ] = None,
    cache_root: Annotated[
        Path | None,
        typer.Option("--cache-root", file_okay=False),
    ] = None,
) -> None:
    resolved_root = (root or Path.cwd()).resolve()
    resolved_cache_root = (
        cache_root or Path.home() / "Library/Caches/spreading-bench/raw"
    ).resolve()
    if resolved_cache_root == resolved_root or resolved_cache_root.is_relative_to(resolved_root):
        typer.echo("blocked: raw cache must remain outside the repository")
        raise typer.Exit(code=2)
    try:
        gate_record = _require_recorded_collection_gate(resolved_root)
        contact = _resolve_sec_contact()
        cache = RawCache(resolved_cache_root)
        universe = load_bulk_universe_from_manifest(root=resolved_root, cache=cache)
        plan = plan_pilot_batch(
            root=resolved_root,
            candidates=universe.population.candidates,
            target=target,
            batch_size=batch_size,
        )
        if plan.completed_count < target and not plan.candidates:
            raise BulkSchemaError("verified bulk universe has no untouched pilot candidates")
        client = SecClient(cache=cache, contact_email=contact)
        collector = SecPilotCollector(root=resolved_root, cache=cache, client=client)

        async def run() -> PilotBatchResult:
            return await run_pilot_batch(
                root=resolved_root,
                plan=plan,
                collector=collector,
            )

        result = anyio.run(run)
        source_state = replay_and_verify(
            resolved_root / "data/manifests/sec-source-records.jsonl"
        )
        attempt_state = replay_and_verify(
            resolved_root / "data/manifests/sec-pilot-attempts.jsonl"
        )
        if source_state.record_count != plan.completed_count + result.completed:
            raise ValueError("pilot source ledger count does not match batch completions")
    except (OSError, PermissionError, RuntimeError, ValueError) as error:
        typer.echo(f"blocked: {error}")
        raise typer.Exit(code=2) from None
    payload = {
        **result.model_dump(mode="json"),
        "collection_gate_id": gate_record.gate_id,
        "completed_total": source_state.record_count,
        "source_ledger_hash": source_state.last_hash,
        "attempt_ledger_hash": attempt_state.last_hash,
        "attempt_records": attempt_state.record_count,
        "population_hash": universe.population.population_hash,
    }
    typer.echo(orjson.dumps(payload, option=orjson.OPT_SORT_KEYS).decode())


@gate_app.command("status")
def gate_status(
    phase: Annotated[Phase, typer.Option("--phase")],
    root: Annotated[
        Path | None,
        typer.Option("--root", exists=True, file_okay=False),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
    record: Annotated[bool, typer.Option("--record")] = False,
) -> None:
    resolved_root = (root or Path.cwd()).resolve()
    report = evaluate_phase(resolved_root, phase)
    if record:
        ledger_path = resolved_root / "data/manifests/gate-events.jsonl"
        state = replay_and_verify(ledger_path)
        evidence_hashes = tuple(value for check in report.checks for value in check.evidence_hashes)
        gate_record = GateRecord(
            gate_id=f"gate-{phase.value}-{state.record_count + 1:08d}",
            phase=phase.value,
            status=report.status,
            evidence_hashes=evidence_hashes,
            recorded_at=datetime.now(UTC).isoformat(),
        )
        append_jsonl(ledger_path, gate_record)
    if as_json:
        value = orjson.dumps(
            report.model_dump(mode="json"),
            option=orjson.OPT_SORT_KEYS,
        ).decode()
        typer.echo(value)
    else:
        typer.echo(f"{report.phase}: {report.status}")
        for check in report.checks:
            typer.echo(f"{check.status:7} {check.key}: {check.explanation}")
    raise typer.Exit(code=0 if report.status == "passed" else 2)
