from __future__ import annotations

from datetime import date

from pydantic import Field

from spreading_bench.contracts import FrozenRecord
from spreading_bench.results.cutoffs import CutoffStratum


class ResultRow(FrozenRecord):
    result_id: str = Field(pattern=r"^result-[0-9]{8}$")
    commit_sha: str = Field(min_length=7)
    config_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    prompt_template_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    sampling_parameter_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    dataset_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    taxonomy_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    model_revision_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    raw_interaction_record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    filing_date: date
    cutoff_interval_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    cutoff_stratum: CutoffStratum
    packet_id: str = Field(pattern=r"^packet-[0-9]{8}$")
    line_id: str = Field(pattern=r"^line-[0-9]{8}$")
    metric_name: str = Field(min_length=1)
    value: float
