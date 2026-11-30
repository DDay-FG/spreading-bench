import hashlib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_repository_contains_no_unignored_junk_or_raw_payloads() -> None:
    system_metadata_names = {".DS_Store", "Thumbs.db"}
    ignored_names = {
        line.strip()
        for line in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    assert system_metadata_names <= ignored_names
    forbidden_suffixes = {".tmp", ".swp", ".pem", ".key"}
    violations = []
    for path in ROOT.rglob("*"):
        if ".git" in path.parts or ".venv" in path.parts or "__pycache__" in path.parts:
            continue
        if path.name not in system_metadata_names and path.suffix in forbidden_suffixes:
            violations.append(path.relative_to(ROOT).as_posix())
        if path.is_file() and "data" in path.parts and "manifests" not in path.parts:
            violations.append(path.relative_to(ROOT).as_posix())
    assert violations == []


def test_manifest_extensions_are_registered() -> None:
    allowed = {".json", ".jsonl", ".age", ".txt"}
    manifests = ROOT / "data/manifests"
    assert all(path.suffix in allowed for path in manifests.iterdir() if path.is_file())


def test_denylist_is_nonempty_hash_pinned_and_unique() -> None:
    denylist_path = ROOT / "configs/cleanroom-denylist.yaml"
    project = yaml.safe_load((ROOT / "configs/project.yaml").read_text(encoding="utf-8"))
    denylist = yaml.safe_load(denylist_path.read_text(encoding="utf-8"))
    assert denylist["aliases"]
    actual_hash = hashlib.sha256(denylist_path.read_bytes()).hexdigest()
    assert actual_hash == project["cleanroom_denylist_sha256"]
    other_definitions = [
        path for path in ROOT.rglob("*denylist*.yaml") if path.is_file() and path != denylist_path
    ]
    assert other_definitions == []
