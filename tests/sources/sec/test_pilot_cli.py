from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

import spreading_bench.cli as cli
from spreading_bench.cli import (
    GateCheck,
    PhaseGateReport,
    RecordedCollectionGateError,
    _require_recorded_collection_gate,
    app,
)
from spreading_bench.contracts import GateRecord
from spreading_bench.ledger import append_jsonl


def passed_report(evidence_hash: str) -> PhaseGateReport:
    return PhaseGateReport(
        phase="collection",
        status="passed",
        checks=(
            GateCheck(
                key="one",
                status="passed",
                evidence_paths=("one",),
                evidence_hashes=(evidence_hash,),
                explanation="verified",
            ),
        ),
        missing=(),
        permanent_claim_status="void",
    )


def test_recorded_gate_must_bind_current_live_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "evaluate_phase", lambda root, phase: passed_report("a" * 64))
    append_jsonl(
        tmp_path / "data/manifests/gate-events.jsonl",
        GateRecord(
            gate_id="gate-collection-00000001",
            phase="collection",
            status="passed",
            evidence_hashes=("b" * 64,),
            recorded_at=datetime(2026, 7, 20, 12, 0, tzinfo=UTC).isoformat(),
        ),
    )

    with pytest.raises(RecordedCollectionGateError, match="current live evidence"):
        _require_recorded_collection_gate(tmp_path)


def test_pilot_cli_stops_before_contact_resolution_when_gate_is_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contact_calls: list[str] = []

    def forbidden_contact() -> str:
        contact_calls.append("contact")
        raise AssertionError("contact resolution must remain unreachable")

    monkeypatch.setattr(cli, "_resolve_sec_contact", forbidden_contact)
    result = CliRunner().invoke(
        app,
        [
            "sec",
            "pilot-smoke",
            "--root",
            str(tmp_path),
            "--cache-root",
            str(tmp_path.parent / "external-raw"),
        ],
    )

    assert result.exit_code == 2
    assert "live collection gate is blocked" in result.stdout
    assert contact_calls == []
    assert not (tmp_path.parent / "external-raw").exists()


@pytest.mark.parametrize("command", ["pilot-universe", "pilot-batch"])
def test_scaling_cli_stops_before_contact_and_cache_when_recorded_gate_is_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
) -> None:
    contact_calls: list[str] = []

    def forbidden_contact() -> str:
        contact_calls.append("contact")
        raise AssertionError("contact resolution must remain unreachable")

    monkeypatch.setattr(cli, "_resolve_sec_contact", forbidden_contact)
    cache_root = tmp_path.parent / f"{command}-external-raw"
    arguments = [
        "sec",
        command,
        "--root",
        str(tmp_path),
        "--cache-root",
        str(cache_root),
    ]
    if command == "pilot-batch":
        arguments.extend(["--target", "100", "--batch-size", "20"])

    result = CliRunner().invoke(app, arguments)

    assert result.exit_code == 2
    assert "live collection gate is blocked" in result.stdout
    assert contact_calls == []
    assert not cache_root.exists()


def test_contact_resolver_uses_valid_environment_without_echoing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    address = "operator@acme-finance.net"
    monkeypatch.setenv("SPREADING_BENCH_SEC_CONTACT", address)

    assert cli._resolve_sec_contact() == address
