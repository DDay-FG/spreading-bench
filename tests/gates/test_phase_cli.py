import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from spreading_bench.cli import app
from spreading_bench.ledger import append_jsonl, replay_and_verify
from spreading_bench.telemetry import (
    CODEX_SESSION_PROVIDER,
    CODEX_SESSION_TOKEN_SOURCE,
    BuildEvent,
    normalize_token_usage,
    raw_usage_hash,
)


def test_collection_gate_lists_all_missing_evidence(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["gate", "status", "--phase", "collection", "--root", str(tmp_path), "--json"],
    )
    payload = json.loads(result.stdout)
    assert result.exit_code == 2
    assert payload["status"] == "blocked"
    assert set(payload["missing"]) == {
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
    }


def test_freeze_gate_requires_frozen_benchmark_card(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["gate", "status", "--phase", "freeze", "--root", str(tmp_path), "--json"],
    )
    payload = json.loads(result.stdout)
    assert result.exit_code == 2
    assert "benchmark-card-frozen" in payload["missing"]


def test_freeze_marker_without_hash_commitment_stays_blocked(tmp_path: Path) -> None:
    (tmp_path / "BENCHMARK_CARD.md").write_text(
        "# Benchmark Card\n\n**Freeze state:** `frozen`\n"
    )
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["gate", "status", "--phase", "freeze", "--root", str(tmp_path), "--json"],
    )
    payload = json.loads(result.stdout)

    assert result.exit_code == 2
    assert "benchmark-card-frozen" in payload["missing"]


def test_current_repository_collection_gate_is_fail_closed_by_default() -> None:
    runner = CliRunner()
    root = Path(__file__).resolve().parents[2]
    result = runner.invoke(
        app,
        ["gate", "status", "--phase", "collection", "--root", str(root), "--json"],
    )
    payload = json.loads(result.stdout)
    checks = {check["key"]: check for check in payload["checks"]}
    assert result.exit_code == 2
    assert payload["status"] == "blocked"
    assert checks["cleanroom-guard"]["status"] == "passed"
    assert checks["sec-client-policy"]["status"] == "passed"
    assert checks["raw-cache-tests"]["status"] == "passed"
    assert checks["collection-execution-authorization"]["status"] == "blocked"
    assert checks["token-dashboard-project"]["status"] == "blocked"
    assert checks["chronicle-project-root"]["status"] == "blocked"
    assert checks["build-telemetry"]["status"] == "blocked"
    assert payload["permanent_claim_status"] == "void"


def test_collection_policy_keeps_later_external_phase_actions_blocked() -> None:
    runner = CliRunner()
    root = Path(__file__).resolve().parents[2]
    expectations = {
        "freeze": "freeze-timestamp-authorization",
        "model-runs": "model-execution-authorization",
        "publication": "publication-authorization",
    }
    for phase, key in expectations.items():
        result = runner.invoke(
            app,
            ["gate", "status", "--phase", phase, "--root", str(root), "--json"],
        )
        payload = json.loads(result.stdout)
        checks = {check["key"]: check for check in payload["checks"]}
        assert result.exit_code == 2
        assert checks[key]["status"] == "blocked"


def test_annotation_start_gate_does_not_require_future_pass_one_evidence() -> None:
    runner = CliRunner()
    root = Path(__file__).resolve().parents[2]
    result = runner.invoke(
        app,
        ["gate", "status", "--phase", "annotation", "--root", str(root), "--json"],
    )
    payload = json.loads(result.stdout)
    checks = {check["key"]: check for check in payload["checks"]}

    assert checks["gold-provenance"]["status"] == "passed"
    assert checks["gold-assistance-isolation"]["status"] == "passed"
    assert "repass-sealed" in payload["missing"]
    assert "repass-blind" not in payload["missing"]


def test_current_tool_use_spec_passes_while_production_freeze_evidence_blocks() -> None:
    runner = CliRunner()
    root = Path(__file__).resolve().parents[2]
    result = runner.invoke(
        app,
        ["gate", "status", "--phase", "freeze", "--root", str(root), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks["tool-use-v2.1-doc"]["status"] == "passed"
    assert checks["benchmark-card-frozen"]["status"] == "blocked"
    assert checks["reward-soundness"]["status"] == "blocked"


def test_record_flag_is_the_only_gate_status_write(tmp_path: Path) -> None:
    runner = CliRunner()
    without_record = runner.invoke(
        app,
        ["gate", "status", "--phase", "collection", "--root", str(tmp_path), "--json"],
    )
    assert without_record.exit_code == 2
    ledger = tmp_path / "data/manifests/gate-events.jsonl"
    assert not ledger.exists()
    with_record = runner.invoke(
        app,
        [
            "gate",
            "status",
            "--phase",
            "collection",
            "--root",
            str(tmp_path),
            "--json",
            "--record",
        ],
    )
    assert with_record.exit_code == 2
    assert replay_and_verify(ledger).record_count == 1


def test_publication_gate_names_irreversible_holdback_owner(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["gate", "status", "--phase", "publication", "--root", str(tmp_path), "--json"],
    )
    payload = json.loads(result.stdout)
    assert payload["decision_owner"] == "Darrell"
    assert "irreversible" in payload["decision_warning"].casefold()


@pytest.mark.parametrize(
    ("phase", "key", "relative_path"),
    [
        ("annotation", "repass-sealed", "data/manifests/repass-commitment.json"),
        ("freeze", "repass-blind", "data/manifests/pass-one-events.jsonl"),
        ("freeze", "annotation-telemetry", "data/manifests/annotation-events.jsonl"),
        ("freeze", "external-freeze-proof", "data/manifests/freeze-timestamps.jsonl"),
        ("freeze", "pilot-blocklist", "data/manifests/pilot-blocklist.jsonl"),
        ("model-runs", "model-revision-archive", "data/manifests/model-revisions.jsonl"),
        ("model-runs", "raw-interactions", "data/manifests/interaction-checkpoints.jsonl"),
        ("model-runs", "cutoff-stratification", "data/manifests/model-cutoffs.jsonl"),
        ("publication", "release-canaries", "data/manifests/canary-registry.jsonl"),
        ("publication", "private-test-holdback", "data/manifests/holdback-decisions.jsonl"),
    ],
)
def test_nonempty_placeholder_cannot_satisfy_evidence_gate(
    tmp_path: Path,
    phase: str,
    key: str,
    relative_path: str,
) -> None:
    path = tmp_path / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}\n")
    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", phase, "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks[key]["status"] == "blocked"


@pytest.mark.parametrize(
    ("key", "relative_path", "payload"),
    [
        (
            "token-dashboard-project",
            "data/manifests/token-dashboard-project.json",
            {"slug": "spreading-bench", "health": "verified"},
        ),
        (
            "chronicle-project-root",
            "data/manifests/chronicle-project-root.json",
            {"project_root": "/opt/spreading-bench"},
        ),
    ],
)
def test_self_asserted_local_identity_cannot_satisfy_collection_gate(
    tmp_path: Path,
    key: str,
    relative_path: str,
    payload: dict[str, str],
) -> None:
    path = tmp_path / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", "collection", "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks[key]["status"] == "blocked"


def test_unpaired_measured_telemetry_cannot_satisfy_collection_gate(tmp_path: Path) -> None:
    config = tmp_path / "configs/project.yaml"
    config.parent.mkdir(parents=True)
    config.write_text("execution_gate: collection-approved\n", encoding="utf-8")
    config_hash = hashlib.sha256(config.read_bytes()).hexdigest()
    raw_usage = {
        "input_tokens": 10,
        "cached_input_tokens": 2,
        "output_tokens": 4,
        "reasoning_output_tokens": 1,
        "total_tokens": 14,
    }
    terminal = BuildEvent(
        event_id="build-00000003",
        project_slug="spreading-bench",
        phase="collection-authorization",
        task="focused-telemetry-contract-verification",
        session_id="019f7f10-70e0-72f3-9f04-eb9ebff5e205",
        agent_provider=CODEX_SESSION_PROVIDER,
        token_source=CODEX_SESSION_TOKEN_SOURCE,
        token_usage=normalize_token_usage(CODEX_SESSION_PROVIDER, raw_usage),
        token_measurement_state="measured",
        raw_provider_usage_hash=raw_usage_hash(raw_usage),
        normalization_version="sbtoken.v1",
        wall_time_seconds=1,
        commit_sha="2654ff5856d005b6bf784ad5a945dfd82092e5d7",
        config_hash=config_hash,
        outcome="passed",
        recorded_at=datetime(2026, 7, 20, 10, 55, tzinfo=UTC),
    )
    append_jsonl(tmp_path / "telemetry/build-events.jsonl", terminal)

    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", "collection", "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks["build-telemetry"]["status"] == "blocked"


def test_license_documents_without_live_sec_rights_evidence_stay_blocked(
    tmp_path: Path,
) -> None:
    (tmp_path / "DATA_LICENSE.md").write_text("rights policy\n", encoding="utf-8")
    (tmp_path / "SOURCE_REGISTER.md").write_text("source policy\n", encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", "collection", "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks["data-license"]["status"] == "blocked"


def test_placeholder_tool_use_document_cannot_satisfy_freeze_gate(tmp_path: Path) -> None:
    path = tmp_path / "docs/methodology/tool-use-v2.1.md"
    path.parent.mkdir(parents=True)
    path.write_text("placeholder\n")
    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", "freeze", "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks["tool-use-v2.1-doc"]["status"] == "blocked"


def test_placeholder_reward_artifacts_cannot_satisfy_freeze_gate(tmp_path: Path) -> None:
    manifests = tmp_path / "data/manifests"
    manifests.mkdir(parents=True)
    (manifests / "reward-probe-protocol.json").write_text(
        json.dumps({"state": "production-frozen"})
    )
    (manifests / "reward-human-ordering.jsonl").write_text("{}\n")
    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", "freeze", "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks["reward-soundness"]["status"] == "blocked"


def test_placeholder_claim_cannot_satisfy_publication_gate(tmp_path: Path) -> None:
    path = tmp_path / "claims/claims.yaml"
    path.parent.mkdir(parents=True)
    path.write_text("claims:\n  - claim_id: placeholder\n")
    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", "publication", "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks["claims-match-results"]["status"] == "blocked"


def test_placeholder_release_documents_cannot_satisfy_publication_gate(tmp_path: Path) -> None:
    for relative_path in (
        "DATASHEET.md",
        "PILOT_REPORT.md",
        "paper/sections/methods.md",
        "paper/sections/results.md",
        "paper/sections/limitations.md",
    ):
        path = tmp_path / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("placeholder\n")
    result = CliRunner().invoke(
        app,
        ["gate", "status", "--phase", "publication", "--root", str(tmp_path), "--json"],
    )
    checks = {check["key"]: check for check in json.loads(result.stdout)["checks"]}

    assert checks["release-docs"]["status"] == "blocked"
