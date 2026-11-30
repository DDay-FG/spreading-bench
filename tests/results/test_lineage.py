from datetime import date

import pytest
from pydantic import ValidationError

from spreading_bench.results.schema import ResultRow


def test_result_row_requires_full_lineage() -> None:
    with pytest.raises(ValidationError):
        ResultRow(model_revision_hash="a" * 64, value=0.75)


def test_complete_result_row_is_immutable() -> None:
    row = ResultRow(
        result_id="result-00000001",
        commit_sha="abcdef1",
        config_hash="a" * 64,
        prompt_template_hash="b" * 64,
        sampling_parameter_hash="c" * 64,
        dataset_hash="d" * 64,
        taxonomy_hash="e" * 64,
        model_revision_hash="f" * 64,
        raw_interaction_record_hash="1" * 64,
        filing_date=date(2026, 1, 1),
        cutoff_interval_hash="2" * 64,
        cutoff_stratum="post-cutoff",
        packet_id="packet-00000001",
        line_id="line-00000001",
        metric_name="exact",
        value=0.75,
    )
    assert row.cutoff_stratum == "post-cutoff"
    with pytest.raises(ValidationError):
        row.value = 1.0  # type: ignore[misc]
