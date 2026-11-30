from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from spreading_bench.annotation.models import LabelProvenance, LineAnnotation
from spreading_bench.annotation.provenance_gate import GoldProvenanceError, assert_gold_provenance
from spreading_bench.annotation.session_policy import (
    AnnotationSessionPolicy,
    GoldAssistanceIsolationError,
    open_annotation_session,
)


def annotation(
    *,
    split: str,
    layer: str,
    annotator_type: str,
    annotation_id: str = "annotation-00000001",
) -> LineAnnotation:
    assistance_record_id = None if annotator_type == "human" else "assist-00000001"
    return LineAnnotation(
        annotation_id=annotation_id,
        packet_id="packet-00000001",
        line_id="line-00000001",
        split=split,
        layer=layer,
        target_concept_id="sb.bs.cash",
        evidence_locator="table-1:r2:c1",
        provenance=LabelProvenance(
            annotator_type=annotator_type,
            annotator_id="annotator-1",
            pass_number=1,
            annotated_at=datetime(2026, 7, 18, tzinfo=UTC),
            assistance_record_id=assistance_record_id,
            elapsed_seconds=12.5,
            revision_count=1,
        ),
    )


@pytest.mark.parametrize("split", ["development", "test"])
@pytest.mark.parametrize("annotator_type", ["agent-assisted", "model"])
def test_nonhuman_gold_is_rejected(split: str, annotator_type: str) -> None:
    record = annotation(split=split, layer="gold", annotator_type=annotator_type)
    with pytest.raises(GoldProvenanceError) as error:
        assert_gold_provenance([record])
    assert error.value.failures[0].annotation_id == record.annotation_id


def test_agent_assisted_training_candidate_is_disclosed() -> None:
    record = annotation(split="train", layer="candidate", annotator_type="agent-assisted")
    assert record.provenance.assistance_record_id is not None


def test_assistance_record_contract_is_bidirectional() -> None:
    base = {
        "annotator_id": "annotator-1",
        "pass_number": 1,
        "annotated_at": datetime(2026, 7, 18, tzinfo=UTC),
        "elapsed_seconds": 1,
        "revision_count": 0,
    }
    with pytest.raises(ValidationError, match="requires an assistance"):
        LabelProvenance(annotator_type="model", assistance_record_id=None, **base)
    with pytest.raises(ValidationError, match="human provenance forbids"):
        LabelProvenance(
            annotator_type="human",
            assistance_record_id="assist-00000001",
            **base,
        )


@pytest.mark.parametrize("split", ["development", "test"])
def test_gold_session_cannot_mount_assistance(split: str, tmp_path: Path) -> None:
    policy = AnnotationSessionPolicy.gold(split=split)
    source_store = tmp_path / "source"
    source_store.mkdir()
    with pytest.raises(GoldAssistanceIsolationError):
        open_annotation_session(
            policy,
            source_store=source_store,
            candidate_store=tmp_path / "candidates",
        )
    with pytest.raises(GoldAssistanceIsolationError):
        open_annotation_session(
            policy,
            source_store=source_store,
            model_endpoint="http://127.0.0.1:9000",
        )


def test_gold_session_rejects_assistance_from_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SPREADING_BENCH_MODEL_ENDPOINT", "http://127.0.0.1:9000")
    source_store = tmp_path / "source"
    source_store.mkdir()
    with pytest.raises(GoldAssistanceIsolationError):
        open_annotation_session(
            AnnotationSessionPolicy.gold(split="test"),
            source_store=source_store,
        )


def test_gold_gate_aggregates_record_and_telemetry_failures() -> None:
    invalid_human = annotation(
        split="test",
        layer="gold",
        annotator_type="human",
        annotation_id="annotation-00000001",
    ).model_copy(
        update={
            "provenance": LabelProvenance(
                annotator_type="human",
                annotator_id="annotator-1",
                pass_number=1,
                annotated_at=datetime(2026, 7, 18, tzinfo=UTC),
                elapsed_seconds=0,
                revision_count=0,
            )
        }
    )
    nonhuman = annotation(
        split="development",
        layer="gold",
        annotator_type="model",
        annotation_id="annotation-00000002",
    )
    with pytest.raises(GoldProvenanceError) as error:
        assert_gold_provenance([invalid_human, nonhuman])
    assert {failure.annotation_id for failure in error.value.failures} == {
        "annotation-00000001",
        "annotation-00000002",
    }
