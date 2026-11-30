from __future__ import annotations

from collections.abc import Iterable

from spreading_bench.annotation.models import LineAnnotation
from spreading_bench.contracts import FrozenRecord


class ProvenanceFailure(FrozenRecord):
    annotation_id: str
    fields: tuple[str, ...]


class GoldProvenanceError(ValueError):
    def __init__(self, failures: tuple[ProvenanceFailure, ...]) -> None:
        self.failures = failures
        identifiers = ", ".join(failure.annotation_id for failure in failures)
        super().__init__(f"gold provenance failed for: {identifiers}")


def assert_gold_provenance(records: Iterable[LineAnnotation]) -> None:
    failures: list[ProvenanceFailure] = []
    for record in records:
        if record.layer != "gold" or record.split not in {"development", "test"}:
            continue
        fields: list[str] = []
        if record.provenance.annotator_type != "human":
            fields.append("annotator_type")
        if record.provenance.assistance_record_id is not None:
            fields.append("assistance_record_id")
        if record.provenance.pass_number < 1:
            fields.append("pass_number")
        if record.provenance.elapsed_seconds <= 0:
            fields.append("elapsed_seconds")
        if fields:
            failures.append(
                ProvenanceFailure(annotation_id=record.annotation_id, fields=tuple(fields))
            )
    if failures:
        raise GoldProvenanceError(tuple(failures))
