import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from spreading_bench.ledger import append_jsonl
from spreading_bench.telemetry import (
    CODEX_SESSION_PROVIDER,
    CODEX_SESSION_TOKEN_SOURCE,
    BuildEvent,
    BuildTelemetryEvidenceError,
    TokenUsage,
    normalize_token_usage,
    raw_usage_hash,
    subtract_cumulative_usage,
    validate_build_telemetry,
)


def test_provider_subsets_normalize_to_disjoint_token_categories() -> None:
    usage = normalize_token_usage(
        provider="fixture-subset-provider",
        raw_usage={"input": 70, "cached_input": 20, "output": 50, "reasoning": 20},
    )
    assert usage == TokenUsage(input=50, cached_input=20, output=30, reasoning=20, total=120)


def test_disjoint_provider_keeps_reported_categories() -> None:
    usage = normalize_token_usage(
        provider="fixture-disjoint-provider",
        raw_usage={"input": 50, "cached_input": 20, "output": 30, "reasoning": 20},
    )
    assert usage.total == 120


def test_codex_session_profile_normalizes_documented_subset_categories() -> None:
    usage = normalize_token_usage(
        provider=CODEX_SESSION_PROVIDER,
        raw_usage={
            "input_tokens": 132_041,
            "cached_input_tokens": 128_768,
            "output_tokens": 159,
            "reasoning_output_tokens": 37,
            "total_tokens": 132_200,
        },
    )

    assert usage == TokenUsage(
        input=3_273,
        cached_input=128_768,
        output=122,
        reasoning=37,
        total=132_200,
    )


def test_codex_session_profile_rejects_missing_or_inconsistent_metering() -> None:
    with pytest.raises(ValueError, match="cached_input_tokens"):
        normalize_token_usage(
            CODEX_SESSION_PROVIDER,
            {
                "input_tokens": 10,
                "output_tokens": 2,
                "reasoning_output_tokens": 1,
                "total_tokens": 12,
            },
        )
    with pytest.raises(ValueError, match="reported total"):
        normalize_token_usage(
            CODEX_SESSION_PROVIDER,
            {
                "input_tokens": 10,
                "cached_input_tokens": 2,
                "output_tokens": 2,
                "reasoning_output_tokens": 1,
                "total_tokens": 999,
            },
        )


def test_cumulative_usage_delta_is_measured_without_defaulting_missing_counts() -> None:
    before = {
        "input_tokens": 100,
        "cached_input_tokens": 70,
        "output_tokens": 20,
        "reasoning_output_tokens": 5,
        "total_tokens": 120,
    }
    after = {
        "input_tokens": 160,
        "cached_input_tokens": 110,
        "output_tokens": 35,
        "reasoning_output_tokens": 9,
        "total_tokens": 195,
    }

    assert subtract_cumulative_usage(before, after) == {
        "input_tokens": 60,
        "cached_input_tokens": 40,
        "output_tokens": 15,
        "reasoning_output_tokens": 4,
        "total_tokens": 75,
    }
    with pytest.raises(ValueError, match="missing"):
        subtract_cumulative_usage(before, {"input_tokens": 160})
    with pytest.raises(ValueError, match="decreased"):
        subtract_cumulative_usage(after, before)


def test_unknown_or_ambiguous_provider_usage_fails_closed() -> None:
    with pytest.raises(ValueError, match="unregistered provider"):
        normalize_token_usage("mystery", {"input": 1, "output": 1})
    with pytest.raises(ValueError, match="exceed"):
        normalize_token_usage(
            "fixture-subset-provider",
            {"input": 5, "cached_input": 6, "output": 1, "reasoning": 0},
        )


def test_total_must_equal_disjoint_categories() -> None:
    with pytest.raises(ValueError, match="token total"):
        TokenUsage(input=1, cached_input=2, output=3, reasoning=4, total=11)


def test_unavailable_metering_is_explicit_and_cannot_carry_invented_counts() -> None:
    event = BuildEvent(
        event_id="build-00000001",
        project_slug="spreading-bench",
        phase="phase-0",
        task="task-1",
        session_id="codex-task-current",
        agent_provider="codex-desktop",
        token_usage=None,
        token_measurement_state="unavailable",
        wall_time_seconds=0,
        commit_sha="7ba79fc",
        config_hash="a" * 64,
        outcome="started",
        recorded_at=datetime(2026, 7, 18, tzinfo=UTC),
    )
    assert event.token_usage is None
    with pytest.raises(ValueError, match="unavailable metering"):
        event.model_copy(
            update={
                "token_usage": TokenUsage(
                    input=1,
                    cached_input=0,
                    output=0,
                    reasoning=0,
                    total=1,
                )
            }
        ).model_validate(
            event.model_copy(
                update={
                    "token_usage": TokenUsage(
                        input=1,
                        cached_input=0,
                        output=0,
                        reasoning=0,
                        total=1,
                    )
                }
            ).model_dump()
        )


def _config_hash(root: Path) -> str:
    config = root / "configs/project.yaml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("execution_gate: collection-approved\n", encoding="utf-8")
    return hashlib.sha256(config.read_bytes()).hexdigest()


def _paired_events(root: Path) -> tuple[BuildEvent, BuildEvent]:
    config_hash = _config_hash(root)
    common = {
        "project_slug": "spreading-bench",
        "phase": "collection-authorization",
        "task": "focused-telemetry-contract-verification",
        "session_id": "019f7f10-70e0-72f3-9f04-eb9ebff5e205",
        "agent_provider": CODEX_SESSION_PROVIDER,
        "token_source": CODEX_SESSION_TOKEN_SOURCE,
        "normalization_version": "sbtoken.v1",
        "commit_sha": "2654ff5856d005b6bf784ad5a945dfd82092e5d7",
        "config_hash": config_hash,
    }
    start = BuildEvent(
        event_id="build-00000003",
        **common,
        token_usage=None,
        token_measurement_state="not-applicable",
        raw_provider_usage_hash=raw_usage_hash(
            {
                "input_tokens": 100,
                "cached_input_tokens": 70,
                "output_tokens": 20,
                "reasoning_output_tokens": 5,
                "total_tokens": 120,
            }
        ),
        wall_time_seconds=0,
        outcome="started",
        recorded_at=datetime(2026, 7, 20, 10, 55, tzinfo=UTC),
    )
    raw_delta = {
        "input_tokens": 60,
        "cached_input_tokens": 40,
        "output_tokens": 15,
        "reasoning_output_tokens": 4,
        "total_tokens": 75,
    }
    terminal = BuildEvent(
        event_id="build-00000004",
        **common,
        token_usage=normalize_token_usage(CODEX_SESSION_PROVIDER, raw_delta),
        token_measurement_state="measured",
        raw_provider_usage_hash=raw_usage_hash(raw_delta),
        wall_time_seconds=12.5,
        outcome="passed",
        recorded_at=datetime(2026, 7, 20, 10, 55, tzinfo=UTC) + timedelta(seconds=12.5),
    )
    return start, terminal


def test_paired_measured_events_satisfy_build_evidence(tmp_path: Path) -> None:
    start, terminal = _paired_events(tmp_path)
    ledger = tmp_path / "telemetry/build-events.jsonl"
    append_jsonl(ledger, start)
    append_jsonl(ledger, terminal)

    evidence = validate_build_telemetry(tmp_path)

    assert evidence.start_event.event_id == "build-00000003"
    assert evidence.terminal_event.event_id == "build-00000004"
    assert evidence.terminal_event.token_usage is not None
    assert evidence.terminal_event.token_usage.total == 75


def test_unpaired_measured_terminal_cannot_satisfy_gate(tmp_path: Path) -> None:
    _, terminal = _paired_events(tmp_path)
    append_jsonl(tmp_path / "telemetry/build-events.jsonl", terminal)

    with pytest.raises(BuildTelemetryEvidenceError, match="matching start"):
        validate_build_telemetry(tmp_path)


def test_placeholder_or_unavailable_terminal_cannot_satisfy_gate(tmp_path: Path) -> None:
    start, terminal = _paired_events(tmp_path)
    ledger = tmp_path / "telemetry/build-events.jsonl"
    append_jsonl(ledger, start)
    placeholder = terminal.model_copy(
        update={
            "session_id": "codex-task-current",
            "token_usage": None,
            "token_measurement_state": "unavailable",
            "raw_provider_usage_hash": None,
        }
    )
    append_jsonl(ledger, placeholder)

    with pytest.raises(BuildTelemetryEvidenceError, match="measured terminal"):
        validate_build_telemetry(tmp_path)


def test_measured_event_requires_raw_hash_source_and_positive_total(tmp_path: Path) -> None:
    _, terminal = _paired_events(tmp_path)
    payload = terminal.model_dump(mode="json")
    payload["raw_provider_usage_hash"] = None

    with pytest.raises(ValueError, match="raw provider usage hash"):
        BuildEvent.model_validate(payload)

    payload = terminal.model_dump(mode="json")
    payload["token_source"] = None
    with pytest.raises(ValueError, match="token source"):
        BuildEvent.model_validate(payload)

    payload = terminal.model_dump(mode="json")
    payload["token_usage"] = {
        "input": 0,
        "cached_input": 0,
        "output": 0,
        "reasoning": 0,
        "total": 0,
    }
    with pytest.raises(ValueError, match="positive"):
        BuildEvent.model_validate(payload)
