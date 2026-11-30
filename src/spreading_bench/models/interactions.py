from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime
from pathlib import Path

import orjson
from pydantic import Field, ValidationError, field_validator, model_validator

from spreading_bench.contracts import FrozenRecord
from spreading_bench.telemetry import TokenUsage

GENESIS_HASH = "0" * 64


class InteractionIntegrityError(ValueError):
    """Raised when interaction records, segments, or checkpoints fail replay."""


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical(value: object) -> bytes:
    return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)


class BinaryField(FrozenRecord):
    encoding: str = "base64"
    data: str
    byte_length: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @classmethod
    def from_bytes(cls, value: bytes) -> BinaryField:
        return cls(
            data=base64.b64encode(value).decode("ascii"),
            byte_length=len(value),
            sha256=_sha256(value),
        )

    def to_bytes(self) -> bytes:
        try:
            value = base64.b64decode(self.data, validate=True)
        except ValueError as error:
            raise InteractionIntegrityError("binary field is not valid base64") from error
        if len(value) != self.byte_length or _sha256(value) != self.sha256:
            raise InteractionIntegrityError("binary field length or hash mismatch")
        return value

    @model_validator(mode="after")
    def binary_evidence_matches(self) -> BinaryField:
        self.to_bytes()
        return self


class RawInteractionBody(FrozenRecord):
    interaction_id: str = Field(pattern=r"^interaction-[0-9]{8}$")
    sequence: int = Field(ge=1)
    parent_record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    system: BinaryField
    user: BinaryField
    assistant: BinaryField
    tool_calls: tuple[BinaryField, ...]
    tool_results: tuple[BinaryField, ...]
    prompt_template: BinaryField
    parameters: BinaryField
    complete_output: BinaryField
    sampling_settings_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    seed: int
    started_at: datetime
    finished_at: datetime
    token_usage: TokenUsage
    raw_provider_usage_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    normalization_version: str
    model_manifest_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    output_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("started_at", "finished_at")
    @classmethod
    def timestamps_are_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("interaction timestamps must be timezone-aware")
        return value

    @model_validator(mode="after")
    def interaction_body_is_consistent(self) -> RawInteractionBody:
        if self.finished_at < self.started_at:
            raise ValueError("interaction finish precedes start")
        if self.output_hash != self.complete_output.sha256:
            raise ValueError("output hash does not match complete output bytes")
        return self


class RawInteractionRecord(RawInteractionBody):
    record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def record_hash_matches(self) -> RawInteractionRecord:
        payload = self.model_dump(mode="json", exclude={"record_hash"})
        if _sha256(_canonical(payload)) != self.record_hash:
            raise ValueError("raw interaction record hash mismatch")
        return self

    @classmethod
    def build(
        cls,
        *,
        interaction_id: str,
        sequence: int,
        parent_record_hash: str,
        system: bytes,
        user: bytes,
        assistant: bytes,
        tool_calls: tuple[bytes, ...],
        tool_results: tuple[bytes, ...],
        prompt_template: bytes,
        parameters: bytes,
        complete_output: bytes,
        sampling_settings_hash: str,
        seed: int,
        started_at: datetime,
        finished_at: datetime,
        token_usage: TokenUsage,
        raw_provider_usage_hash: str,
        normalization_version: str,
        model_manifest_hash: str,
    ) -> RawInteractionRecord:
        output_field = BinaryField.from_bytes(complete_output)
        body = RawInteractionBody(
            interaction_id=interaction_id,
            sequence=sequence,
            parent_record_hash=parent_record_hash,
            system=BinaryField.from_bytes(system),
            user=BinaryField.from_bytes(user),
            assistant=BinaryField.from_bytes(assistant),
            tool_calls=tuple(BinaryField.from_bytes(value) for value in tool_calls),
            tool_results=tuple(BinaryField.from_bytes(value) for value in tool_results),
            prompt_template=BinaryField.from_bytes(prompt_template),
            parameters=BinaryField.from_bytes(parameters),
            complete_output=output_field,
            sampling_settings_hash=sampling_settings_hash,
            seed=seed,
            started_at=started_at,
            finished_at=finished_at,
            token_usage=token_usage,
            raw_provider_usage_hash=raw_provider_usage_hash,
            normalization_version=normalization_version,
            model_manifest_hash=model_manifest_hash,
            output_hash=output_field.sha256,
        )
        body_json = body.model_dump(mode="json")
        return cls(**body.model_dump(), record_hash=_sha256(_canonical(body_json)))


class InteractionCheckpointBody(FrozenRecord):
    checkpoint_id: str = Field(pattern=r"^interaction-checkpoint-[0-9]{8}$")
    segment_name: str = Field(pattern=r"^segment-[0-9]{8}\.jsonl$")
    byte_length: int = Field(ge=1)
    record_count: int = Field(ge=1)
    first_sequence: int = Field(ge=1)
    last_sequence: int = Field(ge=1)
    last_record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    parent_checkpoint_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    segment_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    cumulative_record_count: int = Field(ge=1)
    cumulative_root: str = Field(pattern=r"^[0-9a-f]{64}$")


class InteractionCheckpoint(InteractionCheckpointBody):
    checkpoint_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def checkpoint_hash_matches(self) -> InteractionCheckpoint:
        payload = self.model_dump(mode="json", exclude={"checkpoint_hash"})
        if _sha256(_canonical(payload)) != self.checkpoint_hash:
            raise ValueError("interaction checkpoint hash mismatch")
        return self

    @classmethod
    def build(cls, body: InteractionCheckpointBody) -> InteractionCheckpoint:
        payload = body.model_dump(mode="json")
        return cls(**body.model_dump(), checkpoint_hash=_sha256(_canonical(payload)))


class ArchiveReplayState(FrozenRecord):
    record_count: int
    checkpoint_count: int
    last_record_hash: str
    cumulative_root: str


def _decode_record(line: bytes) -> RawInteractionRecord:
    try:
        return RawInteractionRecord.model_validate(orjson.loads(line))
    except (orjson.JSONDecodeError, ValidationError) as error:
        raise InteractionIntegrityError("invalid raw interaction record") from error


def _decode_checkpoint(line: bytes) -> InteractionCheckpoint:
    try:
        return InteractionCheckpoint.model_validate(orjson.loads(line))
    except (orjson.JSONDecodeError, ValidationError) as error:
        raise InteractionIntegrityError("invalid interaction checkpoint") from error


def _read_lines(path: Path) -> list[bytes]:
    if not path.exists():
        return []
    value = path.read_bytes()
    if not value:
        return []
    if not value.endswith(b"\n"):
        raise InteractionIntegrityError(f"incomplete JSONL line: {path}")
    return value.splitlines()


class InteractionArchive:
    def __init__(self, root: Path, max_records_per_segment: int = 1_000) -> None:
        if max_records_per_segment < 1:
            raise ValueError("segment size must be positive")
        self.root = root
        self.max_records_per_segment = max_records_per_segment
        root.mkdir(parents=True, exist_ok=True)

    @property
    def checkpoints_path(self) -> Path:
        return self.root / "checkpoints.jsonl"

    def _segment_path(self, number: int) -> Path:
        return self.root / f"segment-{number:08d}.jsonl"

    def _read_checkpoints(self) -> list[InteractionCheckpoint]:
        checkpoints = [_decode_checkpoint(line) for line in _read_lines(self.checkpoints_path)]
        parent_hash = GENESIS_HASH
        cumulative_root = GENESIS_HASH
        cumulative_count = 0
        for number, checkpoint in enumerate(checkpoints, start=1):
            if checkpoint.checkpoint_id != f"interaction-checkpoint-{number:08d}":
                raise InteractionIntegrityError("checkpoint sequence mismatch")
            if checkpoint.segment_name != f"segment-{number:08d}.jsonl":
                raise InteractionIntegrityError("checkpoint segment mismatch")
            if checkpoint.parent_checkpoint_hash != parent_hash:
                raise InteractionIntegrityError("checkpoint parent hash mismatch")
            expected_root = _sha256((cumulative_root + checkpoint.segment_hash).encode())
            if checkpoint.cumulative_root != expected_root:
                raise InteractionIntegrityError("checkpoint cumulative root mismatch")
            cumulative_count += checkpoint.record_count
            if checkpoint.cumulative_record_count != cumulative_count:
                raise InteractionIntegrityError("checkpoint cumulative count mismatch")
            parent_hash = checkpoint.checkpoint_hash
            cumulative_root = checkpoint.cumulative_root
        return checkpoints

    def _read_segment(
        self,
        path: Path,
        *,
        first_sequence: int,
        parent_record_hash: str,
    ) -> list[RawInteractionRecord]:
        records = [_decode_record(line) for line in _read_lines(path)]
        expected_sequence = first_sequence
        expected_parent = parent_record_hash
        for record in records:
            if record.sequence != expected_sequence:
                raise InteractionIntegrityError("interaction sequence mismatch")
            if record.parent_record_hash != expected_parent:
                raise InteractionIntegrityError("interaction parent hash mismatch")
            expected_sequence += 1
            expected_parent = record.record_hash
        return records

    def append(self, record: RawInteractionRecord) -> InteractionCheckpoint | None:
        checkpoints = self._read_checkpoints()
        prefix_count = checkpoints[-1].cumulative_record_count if checkpoints else 0
        prefix_record_hash = checkpoints[-1].last_record_hash if checkpoints else GENESIS_HASH
        segment_number = len(checkpoints) + 1
        segment_path = self._segment_path(segment_number)
        active = self._read_segment(
            segment_path,
            first_sequence=prefix_count + 1,
            parent_record_hash=prefix_record_hash,
        )
        if len(active) >= self.max_records_per_segment:
            raise InteractionIntegrityError("full interaction segment lacks a checkpoint")
        expected_sequence = prefix_count + len(active) + 1
        expected_parent = active[-1].record_hash if active else prefix_record_hash
        if record.sequence != expected_sequence or record.parent_record_hash != expected_parent:
            raise InteractionIntegrityError(
                "interaction append does not continue the verified chain"
            )
        line = _canonical(record.model_dump(mode="json")) + b"\n"
        with segment_path.open("ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        if len(active) + 1 < self.max_records_per_segment:
            return None

        segment_bytes = segment_path.read_bytes()
        previous_checkpoint_hash = checkpoints[-1].checkpoint_hash if checkpoints else GENESIS_HASH
        previous_root = checkpoints[-1].cumulative_root if checkpoints else GENESIS_HASH
        segment_hash = _sha256(segment_bytes)
        body = InteractionCheckpointBody(
            checkpoint_id=f"interaction-checkpoint-{segment_number:08d}",
            segment_name=segment_path.name,
            byte_length=len(segment_bytes),
            record_count=self.max_records_per_segment,
            first_sequence=prefix_count + 1,
            last_sequence=record.sequence,
            last_record_hash=record.record_hash,
            parent_checkpoint_hash=previous_checkpoint_hash,
            segment_hash=segment_hash,
            cumulative_record_count=record.sequence,
            cumulative_root=_sha256((previous_root + segment_hash).encode()),
        )
        checkpoint = InteractionCheckpoint.build(body)
        with self.checkpoints_path.open("ab") as handle:
            handle.write(_canonical(checkpoint.model_dump(mode="json")) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        segment_path.chmod(0o444)
        return checkpoint

    def full_replay(self) -> ArchiveReplayState:
        checkpoints = self._read_checkpoints()
        expected_sequence = 1
        expected_parent = GENESIS_HASH
        for number, checkpoint in enumerate(checkpoints, start=1):
            segment_path = self._segment_path(number)
            segment_bytes = segment_path.read_bytes()
            if len(segment_bytes) != checkpoint.byte_length:
                raise InteractionIntegrityError("closed segment byte length mismatch")
            if _sha256(segment_bytes) != checkpoint.segment_hash:
                raise InteractionIntegrityError("closed segment hash mismatch")
            records = self._read_segment(
                segment_path,
                first_sequence=expected_sequence,
                parent_record_hash=expected_parent,
            )
            if len(records) != checkpoint.record_count:
                raise InteractionIntegrityError("closed segment record count mismatch")
            if records[0].sequence != checkpoint.first_sequence:
                raise InteractionIntegrityError("closed segment first sequence mismatch")
            if records[-1].sequence != checkpoint.last_sequence:
                raise InteractionIntegrityError("closed segment last sequence mismatch")
            if records[-1].record_hash != checkpoint.last_record_hash:
                raise InteractionIntegrityError("closed segment last hash mismatch")
            expected_sequence = records[-1].sequence + 1
            expected_parent = records[-1].record_hash

        active_number = len(checkpoints) + 1
        active_path = self._segment_path(active_number)
        active = self._read_segment(
            active_path,
            first_sequence=expected_sequence,
            parent_record_hash=expected_parent,
        )
        if len(active) >= self.max_records_per_segment:
            raise InteractionIntegrityError("active segment should have been checkpointed")
        segment_paths = sorted(self.root.glob("segment-*.jsonl"))
        expected_paths = [self._segment_path(number) for number in range(1, active_number)]
        if active:
            expected_paths.append(active_path)
        if segment_paths != expected_paths:
            raise InteractionIntegrityError("interaction archive has an unexpected segment set")
        record_count = (checkpoints[-1].cumulative_record_count if checkpoints else 0) + len(active)
        last_record_hash = active[-1].record_hash if active else expected_parent
        cumulative_root = checkpoints[-1].cumulative_root if checkpoints else GENESIS_HASH
        return ArchiveReplayState(
            record_count=record_count,
            checkpoint_count=len(checkpoints),
            last_record_hash=last_record_hash,
            cumulative_root=cumulative_root,
        )
