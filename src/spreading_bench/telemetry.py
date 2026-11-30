from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Literal

import orjson
from pydantic import Field, ValidationError, model_validator

from spreading_bench.contracts import FrozenRecord
from spreading_bench.ledger import LedgerIntegrityError, replay_and_verify

CODEX_SESSION_PROVIDER = "openai-codex-session-jsonl"
CODEX_SESSION_TOKEN_SOURCE = (
    "codex-session-jsonl:event_msg.token_count.info.total_token_usage"
)
CODEX_USAGE_FIELDS = (
    "input_tokens",
    "cached_input_tokens",
    "output_tokens",
    "reasoning_output_tokens",
    "total_tokens",
)


class BuildTelemetryEvidenceError(ValueError):
    """Raised when the build ledger lacks a valid measured start/terminal pair."""


class TokenUsage(FrozenRecord):
    input: int = Field(ge=0, description="Non-cached input tokens")
    cached_input: int = Field(ge=0)
    output: int = Field(ge=0, description="Non-reasoning output tokens")
    reasoning: int = Field(ge=0)
    total: int = Field(ge=0)

    @model_validator(mode="after")
    def total_matches_categories(self) -> TokenUsage:
        expected = self.input + self.cached_input + self.output + self.reasoning
        if self.total != expected:
            raise ValueError("token total does not match disjoint categories")
        return self


class ProviderUsageProfile(FrozenRecord):
    input_field: str = "input"
    cached_input_field: str = "cached_input"
    output_field: str = "output"
    reasoning_field: str = "reasoning"
    total_field: str | None = None
    input_includes_cached: bool
    output_includes_reasoning: bool


PROVIDER_USAGE_PROFILES = {
    "fixture-subset-provider": ProviderUsageProfile(
        input_includes_cached=True,
        output_includes_reasoning=True,
    ),
    "fixture-disjoint-provider": ProviderUsageProfile(
        input_includes_cached=False,
        output_includes_reasoning=False,
    ),
    CODEX_SESSION_PROVIDER: ProviderUsageProfile(
        input_field="input_tokens",
        cached_input_field="cached_input_tokens",
        output_field="output_tokens",
        reasoning_field="reasoning_output_tokens",
        total_field="total_tokens",
        input_includes_cached=True,
        output_includes_reasoning=True,
    ),
}


def provider_usage_profile(provider: str) -> ProviderUsageProfile:
    try:
        return PROVIDER_USAGE_PROFILES[provider]
    except KeyError as error:
        raise ValueError(f"unregistered provider usage semantics: {provider}") from error


def _required_count(raw_usage: Mapping[str, int], field: str) -> int:
    if field not in raw_usage:
        raise ValueError(f"provider usage is missing {field}")
    value = raw_usage[field]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"provider usage {field} must be a non-negative integer")
    return value


def normalize_token_usage(provider: str, raw_usage: Mapping[str, int]) -> TokenUsage:
    profile = provider_usage_profile(provider)
    reported_input = _required_count(raw_usage, profile.input_field)
    cached_input = _required_count(raw_usage, profile.cached_input_field)
    reported_output = _required_count(raw_usage, profile.output_field)
    reasoning = _required_count(raw_usage, profile.reasoning_field)
    input_tokens = (
        reported_input - cached_input if profile.input_includes_cached else reported_input
    )
    output_tokens = (
        reported_output - reasoning if profile.output_includes_reasoning else reported_output
    )
    if input_tokens < 0 or output_tokens < 0:
        raise ValueError("provider token subsets exceed their reported parent category")
    canonical_total = input_tokens + cached_input + output_tokens + reasoning
    if profile.total_field is not None:
        reported_total = _required_count(raw_usage, profile.total_field)
        if reported_total != reported_input + reported_output:
            raise ValueError("provider reported total does not equal input plus output")
        if reported_total != canonical_total:
            raise ValueError("provider reported total does not match normalized categories")
    return TokenUsage(
        input=input_tokens,
        cached_input=cached_input,
        output=output_tokens,
        reasoning=reasoning,
        total=canonical_total,
    )


def subtract_cumulative_usage(
    before: Mapping[str, int],
    after: Mapping[str, int],
) -> dict[str, int]:
    delta: dict[str, int] = {}
    for field in CODEX_USAGE_FIELDS:
        before_value = _required_count(before, field)
        after_value = _required_count(after, field)
        if after_value < before_value:
            raise ValueError(f"cumulative provider usage decreased for {field}")
        delta[field] = after_value - before_value
    return delta


def raw_usage_hash(raw_usage: Mapping[str, int]) -> str:
    return hashlib.sha256(orjson.dumps(dict(raw_usage), option=orjson.OPT_SORT_KEYS)).hexdigest()


class BuildEvent(FrozenRecord):
    event_id: str = Field(pattern=r"^build-[0-9]{8}$")
    project_slug: Literal["spreading-bench"]
    phase: str
    task: str
    session_id: str
    agent_provider: str
    token_source: str | None = None
    token_usage: TokenUsage | None
    token_measurement_state: Literal["measured", "unavailable", "not-applicable"] = "measured"
    raw_provider_usage_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    normalization_version: str = "sbtoken.v0"
    wall_time_seconds: float = Field(ge=0)
    commit_sha: str = Field(min_length=7)
    config_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    outcome: Literal["started", "passed", "failed", "blocked"]
    recorded_at: datetime

    @model_validator(mode="after")
    def token_measurement_is_consistent(self) -> BuildEvent:
        if self.token_measurement_state == "measured":
            if self.token_usage is None:
                raise ValueError("measured token usage requires canonical counts")
            if self.token_usage.total <= 0:
                raise ValueError("measured token usage total must be positive")
            if self.raw_provider_usage_hash is None:
                raise ValueError("measured token usage requires a raw provider usage hash")
            if not self.token_source:
                raise ValueError("measured token usage requires a token source")
            if self.outcome == "started":
                raise ValueError("a start event cannot claim measured terminal usage")
        elif self.token_measurement_state == "unavailable":
            if self.token_usage is not None:
                raise ValueError("unavailable metering cannot carry invented token counts")
        else:
            if self.outcome != "started" or self.token_usage is not None:
                raise ValueError("not-applicable token usage is reserved for start events")
            if self.raw_provider_usage_hash is None or not self.token_source:
                raise ValueError("a measured-task start requires source snapshot evidence")
        return self


class BuildTelemetryEvidence(FrozenRecord):
    path: Path
    config_path: Path
    ledger_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    start_event: BuildEvent
    terminal_event: BuildEvent


def _pair_key(event: BuildEvent) -> tuple[str, ...]:
    return (
        event.phase,
        event.task,
        event.session_id,
        event.agent_provider,
        event.token_source or "",
        event.commit_sha,
        event.config_hash,
        event.normalization_version,
    )


def _config_hash(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as error:
        raise BuildTelemetryEvidenceError("build telemetry configuration is unavailable") from error


def _validate_terminal_contract(terminal: BuildEvent, config_hash: str) -> None:
    if terminal.token_measurement_state != "measured" or terminal.token_usage is None:
        raise BuildTelemetryEvidenceError("no measured terminal build event exists")
    if terminal.agent_provider != CODEX_SESSION_PROVIDER:
        raise BuildTelemetryEvidenceError("measured terminal provider semantics are ambiguous")
    if terminal.token_source != CODEX_SESSION_TOKEN_SOURCE:
        raise BuildTelemetryEvidenceError("measured terminal token source is not verified")
    if terminal.normalization_version != "sbtoken.v1":
        raise BuildTelemetryEvidenceError("measured terminal normalization version is not current")
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", terminal.session_id):
        raise BuildTelemetryEvidenceError("measured terminal session ID is a placeholder")
    if not re.fullmatch(r"[0-9a-f]{40}", terminal.commit_sha):
        raise BuildTelemetryEvidenceError("measured terminal commit is not an exact SHA")
    if terminal.config_hash != config_hash:
        raise BuildTelemetryEvidenceError("measured terminal config hash is stale")
    if terminal.task in {"task-1", "placeholder", "unknown"} or not terminal.task.strip():
        raise BuildTelemetryEvidenceError("measured terminal task is a placeholder")
    if terminal.wall_time_seconds <= 0:
        raise BuildTelemetryEvidenceError("measured terminal wall time must be positive")


def validate_build_telemetry(root: Path) -> BuildTelemetryEvidence:
    path = root / "telemetry/build-events.jsonl"
    config_path = root / "configs/project.yaml"
    try:
        state = replay_and_verify(path)
    except (OSError, LedgerIntegrityError, ValueError) as error:
        raise BuildTelemetryEvidenceError("build telemetry ledger does not verify") from error
    try:
        events = tuple(BuildEvent.model_validate(payload) for payload in state.payloads)
    except ValidationError as error:
        raise BuildTelemetryEvidenceError(
            "build telemetry payload schema does not verify"
        ) from error
    measured_indexes = [
        index
        for index, event in enumerate(events)
        if event.outcome in {"passed", "failed", "blocked"}
        and event.token_measurement_state == "measured"
    ]
    if not measured_indexes:
        raise BuildTelemetryEvidenceError("no measured terminal build event exists")
    terminal_index = measured_indexes[-1]
    terminal = events[terminal_index]
    _validate_terminal_contract(terminal, _config_hash(config_path))
    matching_starts = [
        event
        for event in events[:terminal_index]
        if event.outcome == "started"
        and event.token_measurement_state == "not-applicable"
        and _pair_key(event) == _pair_key(terminal)
    ]
    if not matching_starts:
        raise BuildTelemetryEvidenceError("measured terminal has no matching start event")
    start = matching_starts[-1]
    if start.recorded_at > terminal.recorded_at:
        raise BuildTelemetryEvidenceError("measured terminal precedes its matching start")
    return BuildTelemetryEvidence(
        path=path,
        config_path=config_path,
        ledger_hash=state.last_hash,
        start_event=start,
        terminal_event=terminal,
    )
