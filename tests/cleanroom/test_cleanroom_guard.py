import hashlib
from pathlib import Path

import pytest
import yaml

from spreading_bench.cleanroom.guard import (
    CleanroomGuard,
    ProhibitedReferenceError,
    UnknownSourceError,
    scan_repository,
    write_void_status,
)
from spreading_bench.ledger import DuplicateLedgerRecordError, replay_and_verify

ROOT = Path(__file__).resolve().parents[2]


def _denylist() -> dict[str, object]:
    return yaml.safe_load((ROOT / "configs/cleanroom-denylist.yaml").read_text(encoding="utf-8"))


def _prohibited_alias() -> str:
    aliases = _denylist()["aliases"]
    assert isinstance(aliases, list)
    return str(aliases[0])


def _write_policy_root(root: Path) -> None:
    configs = root / "configs"
    configs.mkdir(parents=True)
    denylist_bytes = (ROOT / "configs/cleanroom-denylist.yaml").read_bytes()
    (configs / "cleanroom-denylist.yaml").write_bytes(denylist_bytes)
    project = {
        "cleanroom_denylist_sha256": hashlib.sha256(denylist_bytes).hexdigest(),
    }
    (configs / "project.yaml").write_text(yaml.safe_dump(project, sort_keys=True))


def test_guard_rejects_every_related_location(tmp_path: Path) -> None:
    status_ledger = write_void_status(tmp_path / "cleanroom-status.jsonl", incident_id="CR-0001")
    guard = CleanroomGuard(status_ledger=status_ledger)
    alias = _prohibited_alias()
    for material_type, url in [
        ("paper", "https://papers.example.org/prohibited-benchmark-paper.pdf"),
        ("dataset-card", f"https://datasets.example.org/{alias}/card"),
        ("repository", f"https://code.example.org/{alias}/repository"),
    ]:
        with pytest.raises(ProhibitedReferenceError):
            guard.authorize_url(alias, url, material_type=material_type)
    assert guard.independent_reproduction_status == "void"


def test_guard_runs_registered_source_policy_fail_closed(tmp_path: Path) -> None:
    status_ledger = write_void_status(tmp_path / "cleanroom-status.jsonl", incident_id="CR-0001")
    guard = CleanroomGuard(status_ledger=status_ledger)
    with pytest.raises(UnknownSourceError):
        guard.authorize_url("unknown", "https://www.sec.gov/example", material_type="filing")
    guard.authorize_url(
        "sec-edgar",
        "https://www.sec.gov/Archives/example.htm",
        material_type="filing",
    )


def test_void_status_is_append_only_and_irreversible(tmp_path: Path) -> None:
    path = write_void_status(tmp_path / "cleanroom-status.jsonl", incident_id="CR-0001")
    with pytest.raises(DuplicateLedgerRecordError):
        write_void_status(path, incident_id="CR-0001")
    state = replay_and_verify(path)
    assert state.record_count == 1
    assert state.payloads[0]["independent_reproduction_status"] == "void"


def test_repository_scan_rejects_prohibited_reference_outside_carveouts(tmp_path: Path) -> None:
    _write_policy_root(tmp_path)
    source_config = tmp_path / "configs/sources/excluded.yaml"
    source_config.parent.mkdir()
    source_config.write_text(f"url: https://datasets.example/{_prohibited_alias()}/card\n")

    with pytest.raises(ProhibitedReferenceError, match=r"configs/sources/excluded\.yaml"):
        scan_repository(tmp_path)


def test_repository_scan_rejects_outbound_url_inside_incident_document(tmp_path: Path) -> None:
    _write_policy_root(tmp_path)
    alias = _prohibited_alias()
    (tmp_path / "CLEANROOM.md").write_text(
        f"Incident status is void. Do not fetch https://datasets.example/{alias}/card.\n"
    )

    with pytest.raises(ProhibitedReferenceError, match="outbound prohibited URL"):
        scan_repository(tmp_path)


def test_repository_scan_rejects_symlinked_material(tmp_path: Path) -> None:
    _write_policy_root(tmp_path)
    target = tmp_path / "target.txt"
    target.write_text("external material\n")
    link = tmp_path / "configs/sources/linked.txt"
    link.parent.mkdir()
    link.symlink_to(target)

    with pytest.raises(ProhibitedReferenceError, match="symlink"):
        scan_repository(tmp_path)


def test_repository_scan_allows_policy_prose_and_approved_hugging_face_source(
    tmp_path: Path,
) -> None:
    _write_policy_root(tmp_path)
    alias = _prohibited_alias()
    (tmp_path / "CLEANROOM.md").write_text(
        f"Incident CR-0001 permanently voids reproduction claims involving {alias}.\n"
    )
    source_config = tmp_path / "configs/sources/approved.yaml"
    source_config.parent.mkdir()
    source_config.write_text("url: https://huggingface.co/datasets/AAU-NLP/HiFi-KPI\n")

    report = scan_repository(tmp_path)

    assert report.violation_count == 0
    assert report.files_scanned >= 4


def test_current_repository_passes_prohibited_reference_scan() -> None:
    report = scan_repository(ROOT)

    assert report.violation_count == 0
    assert len(report.denylist_sha256) == 64
