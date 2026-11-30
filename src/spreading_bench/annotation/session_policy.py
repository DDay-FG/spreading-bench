from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from spreading_bench.contracts import FrozenRecord


class GoldAssistanceIsolationError(PermissionError):
    """Raised when a gold session can resolve assistance."""


class AnnotationSessionPolicy(FrozenRecord):
    split: Literal["train", "development", "test"]
    layer: Literal["candidate", "gold"]
    candidate_visibility: Literal["none", "disclosed"]
    model_access: Literal["disabled", "enabled"]
    network_access: Literal["disabled", "enabled"]

    @classmethod
    def gold(cls, split: Literal["development", "test"]) -> AnnotationSessionPolicy:
        return cls(
            split=split,
            layer="gold",
            candidate_visibility="none",
            model_access="disabled",
            network_access="disabled",
        )

    @classmethod
    def training_candidate(cls) -> AnnotationSessionPolicy:
        return cls(
            split="train",
            layer="candidate",
            candidate_visibility="disclosed",
            model_access="enabled",
            network_access="disabled",
        )


class AnnotationSession(FrozenRecord):
    policy: AnnotationSessionPolicy
    source_store: Path
    candidate_store: Path | None
    model_endpoint: str | None


def open_annotation_session(
    policy: AnnotationSessionPolicy,
    source_store: Path,
    candidate_store: Path | None = None,
    model_endpoint: str | None = None,
) -> AnnotationSession:
    if not source_store.exists():
        raise FileNotFoundError(source_store)
    if policy.layer == "gold":
        environment_dependencies = {
            key: os.environ.get(key)
            for key in (
                "SPREADING_BENCH_CANDIDATE_STORE",
                "SPREADING_BENCH_MODEL_ENDPOINT",
            )
            if os.environ.get(key)
        }
        if candidate_store is not None or model_endpoint is not None or environment_dependencies:
            raise GoldAssistanceIsolationError(
                "gold sessions cannot resolve a candidate store or model endpoint"
            )
    return AnnotationSession(
        policy=policy,
        source_store=source_store,
        candidate_store=candidate_store,
        model_endpoint=model_endpoint,
    )
