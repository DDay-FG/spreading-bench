from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field, field_validator, model_validator

from spreading_bench.contracts import FrozenRecord

AnnotatorType = Literal["human", "agent-assisted", "model"]
Split = Literal["train", "development", "test"]
AnnotationLayer = Literal["candidate", "silver", "gold"]


class LabelProvenance(FrozenRecord):
    annotator_type: AnnotatorType
    annotator_id: str = Field(min_length=1)
    pass_number: int = Field(ge=1)
    annotated_at: datetime
    assistance_record_id: str | None = Field(default=None, pattern=r"^assist-[0-9]{8}$")
    elapsed_seconds: float = Field(ge=0)
    revision_count: int = Field(ge=0)

    @field_validator("annotated_at")
    @classmethod
    def timestamp_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("annotation timestamp must be timezone-aware")
        return value

    @model_validator(mode="after")
    def assistance_matches_actor(self) -> LabelProvenance:
        if self.annotator_type in {"agent-assisted", "model"}:
            if self.assistance_record_id is None:
                raise ValueError("nonhuman provenance requires an assistance record ID")
        elif self.assistance_record_id is not None:
            raise ValueError("human provenance forbids an assistance record ID")
        return self


class LineAnnotation(FrozenRecord):
    annotation_id: str = Field(pattern=r"^annotation-[0-9]{8}$")
    packet_id: str = Field(pattern=r"^packet-[0-9]{8}$")
    line_id: str = Field(pattern=r"^line-[0-9]{8}$")
    split: Split
    layer: AnnotationLayer
    target_concept_id: str | None
    evidence_locator: str = Field(min_length=1)
    provenance: LabelProvenance
