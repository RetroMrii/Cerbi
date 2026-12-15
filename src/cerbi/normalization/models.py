"""Typed normalization contracts; extracted facts are not validated findings."""

import math
import re
from dataclasses import dataclass, fields
from datetime import UTC, date, datetime
from enum import StrEnum

from cerbi.models import EvidenceOrigin, validate_timestamp
from cerbi.preservation import IntegrityStatus


class InputFormat(StrEnum):
    CSV = "csv"
    JSON = "json"
    JSON_LINES = "jsonl"


class SourceSchema(StrEnum):
    JOURNAL = "journal_v1"
    CONFIGURATION = "configuration_v1"
    LAB_REFERENCE = "lab_reference_v1"
    EXTERNAL_CLAIMS = "external_claims_v1"


class RecordCategory(StrEnum):
    AUTHENTICATION = "authentication_event"
    CONFIGURATION = "configuration_observation"
    LAB_REFERENCE = "laboratory_reference"
    EXTERNAL_CLAIM = "external_claim"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class EventType(StrEnum):
    AUTHENTICATION = "authentication"
    SESSION_OPENED = "session_opened"
    SESSION_CLOSED = "session_closed"
    AUTHORIZATION = "authorization"
    UNKNOWN = "unknown"


class ValueScope(StrEnum):
    CONFIGURED = "configured"
    EFFECTIVE = "effective"
    REPORTED = "reported"
    UNKNOWN = "unknown"


class ReferenceBasis(StrEnum):
    EXPECTED = "expected"
    OBSERVED = "independently_observed"


class ProcessingStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


class DuplicateKind(StrEnum):
    DUPLICATE = "duplicate"
    CONFLICT = "conflict"


def text(value: object, name: str, *, optional: bool = False) -> None:
    if optional and value is None:
        return
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not value.strip():
        raise ValueError(f"{name} must not be blank")


def artifact_id(value: str) -> None:
    text(value, "artifact_id")
    match = re.fullmatch(r"E[0-9]{2,}-A([0-9]{3,})", value)
    if match is None or int(match[1]) < 1:
        raise ValueError("artifact_id must have an exact source ID and positive sequence")


def member(value: object, expected: type[StrEnum]) -> None:
    if not isinstance(value, expected):
        raise TypeError(f"value must be a {expected.__name__}")


@dataclass(frozen=True, slots=True)
class NormalizationSpec:
    artifact_id: str
    source_schema: SourceSchema
    input_format: InputFormat | None = None

    def __post_init__(self) -> None:
        artifact_id(self.artifact_id)
        member(self.source_schema, SourceSchema)
        if self.input_format is not None:
            member(self.input_format, InputFormat)


@dataclass(frozen=True, slots=True)
class NormalizationLimits:
    max_input_bytes: int = 8 * 1024 * 1024
    max_records: int = 10_000
    max_record_chars: int = 65_536
    max_field_chars: int = 16_384
    max_json_depth: int = 32
    max_json_nodes: int = 100_000
    max_batch_artifacts: int = 16
    max_batch_input_bytes: int = 32 * 1024 * 1024
    max_batch_records: int = 20_000

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int:
                raise TypeError("normalization limits must be integers excluding bool")
            if value < 1:
                raise ValueError("normalization limits must be positive")


@dataclass(frozen=True, slots=True)
class RecordMetadata:
    record_id: str
    source_id: str
    artifact_id: str
    source_locator: str
    origin: EvidenceOrigin
    category: RecordCategory
    asset_id: str | None = None
    service: str | None = None
    timestamp: datetime | None = None

    def __post_init__(self) -> None:
        artifact_id(self.artifact_id)
        text(self.source_id, "source_id")
        if self.source_id != self.artifact_id.split("-")[0]:
            raise ValueError("source_id must match artifact_id exactly")
        text(self.record_id, "record_id")
        match = re.fullmatch(re.escape(self.artifact_id) + r"-R([0-9]{4,})", self.record_id)
        if match is None or int(match[1]) < 1:
            raise ValueError("record_id must match the artifact and positive record position")
        text(self.source_locator, "source_locator")
        member(self.origin, EvidenceOrigin)
        member(self.category, RecordCategory)
        text(self.asset_id, "asset_id", optional=True)
        text(self.service, "service", optional=True)
        if self.timestamp is not None:
            validate_timestamp(self.timestamp)
            object.__setattr__(self, "timestamp", self.timestamp.astimezone(UTC))


def metadata(value: RecordMetadata, category: RecordCategory) -> None:
    if not isinstance(value, RecordMetadata):
        raise TypeError("meta must be RecordMetadata")
    if value.category is not category:
        raise ValueError("metadata category must match the record type")


@dataclass(frozen=True, slots=True)
class AuthenticationEvent:
    meta: RecordMetadata
    outcome: Outcome = Outcome.UNKNOWN
    event_type: EventType = EventType.UNKNOWN
    username: str | None = None
    source_address: str | None = None
    process_id: int | None = None
    message: str | None = None
    native_event_id: str | None = None

    def __post_init__(self) -> None:
        metadata(self.meta, RecordCategory.AUTHENTICATION)
        member(self.outcome, Outcome)
        member(self.event_type, EventType)
        if self.event_type is not EventType.AUTHENTICATION and self.outcome is not Outcome.UNKNOWN:
            raise ValueError("only authentication attempts may have success/failure outcomes")
        for name in ("username", "source_address", "message", "native_event_id"):
            text(getattr(self, name), name, optional=True)
        if self.process_id is not None:
            if type(self.process_id) is not int:
                raise TypeError("process_id must be an integer excluding bool")
            if self.process_id < 0:
                raise ValueError("process_id must be nonnegative")


@dataclass(frozen=True, slots=True)
class ConfigurationObservation:
    meta: RecordMetadata
    control_id: str
    observed_value: str | bool | int | float | None
    value_scope: ValueScope = ValueScope.UNKNOWN
    context: str | None = None

    def __post_init__(self) -> None:
        metadata(self.meta, RecordCategory.CONFIGURATION)
        text(self.control_id, "control_id")
        member(self.value_scope, ValueScope)
        text(self.context, "context", optional=True)
        if self.observed_value is not None and type(self.observed_value) not in (str, bool, int, float):
            raise TypeError("observed_value must be a scalar or None")
        if isinstance(self.observed_value, str):
            text(self.observed_value, "observed_value")
        if isinstance(self.observed_value, float) and not math.isfinite(self.observed_value):
            raise ValueError("observed_value must be finite")


@dataclass(frozen=True, slots=True)
class LaboratoryReference:
    meta: RecordMetadata
    reference_id: str
    basis: ReferenceBasis
    outcome: Outcome
    username: str | None = None
    description: str | None = None

    def __post_init__(self) -> None:
        metadata(self.meta, RecordCategory.LAB_REFERENCE)
        text(self.reference_id, "reference_id")
        member(self.basis, ReferenceBasis)
        member(self.outcome, Outcome)
        text(self.username, "username", optional=True)
        text(self.description, "description", optional=True)


@dataclass(frozen=True, slots=True)
class ExternalClaim:
    meta: RecordMetadata
    claim_id: str
    claim_text: str
    publication_reference: str
    topic: str | None = None
    publication_date: date | None = None
    applicability_limitations: tuple[str, ...] = ()
    publication_artifact_id: str | None = None

    def __post_init__(self) -> None:
        metadata(self.meta, RecordCategory.EXTERNAL_CLAIM)
        if self.meta.timestamp is not None:
            raise ValueError("publication dates must not become event timestamps")
        for name in ("claim_id", "claim_text", "publication_reference"):
            text(getattr(self, name), name)
        text(self.topic, "topic", optional=True)
        if self.publication_date is not None and type(self.publication_date) is not date:
            raise TypeError("publication_date must be a date, not datetime")
        if not isinstance(self.applicability_limitations, tuple):
            raise TypeError("applicability_limitations must be a tuple")
        for item in self.applicability_limitations:
            text(item, "limitation")
        if self.publication_artifact_id is not None:
            artifact_id(self.publication_artifact_id)


NormalizedRecord = AuthenticationEvent | ConfigurationObservation | LaboratoryReference | ExternalClaim


@dataclass(frozen=True, slots=True)
class NormalizationIssue:
    artifact_id: str
    source_id: str
    source_locator: str
    category: str
    message: str
    field: str | None = None


@dataclass(frozen=True, slots=True)
class NormalizationFailure:
    artifact_id: str
    source_id: str | None
    category: str
    message: str
    integrity_status: IntegrityStatus | None = None
    stage: str = "normalization"


@dataclass(frozen=True, slots=True)
class DuplicateRelation:
    record_id: str
    related_record_id: str
    kind: DuplicateKind


@dataclass(frozen=True, slots=True)
class NormalizationResult:
    artifact_id: str
    records: tuple[NormalizedRecord, ...] = ()
    issues: tuple[NormalizationIssue, ...] = ()
    failures: tuple[NormalizationFailure, ...] = ()
    duplicates: tuple[DuplicateRelation, ...] = ()
    input_bytes: int = 0

    @property
    def processing_status(self) -> ProcessingStatus:
        if self.failures:
            return ProcessingStatus.PARTIAL if self.records else ProcessingStatus.FAILED
        return ProcessingStatus.PARTIAL if self.issues else ProcessingStatus.COMPLETE


@dataclass(frozen=True, slots=True)
class NormalizationBatch:
    results: tuple[NormalizationResult, ...]
    not_attempted: tuple[str, ...] = ()

    @property
    def processing_status(self) -> ProcessingStatus:
        if not self.not_attempted and all(r.processing_status is ProcessingStatus.COMPLETE for r in self.results):
            return ProcessingStatus.COMPLETE
        return ProcessingStatus.PARTIAL if any(r.records for r in self.results) else ProcessingStatus.FAILED


def record_to_dict(record: NormalizedRecord, *, include_message: bool = False) -> dict:
    """JSON-compatible record view; authentication messages are omitted by default."""
    if not isinstance(record, (AuthenticationEvent, ConfigurationObservation, LaboratoryReference, ExternalClaim)):
        raise TypeError("record must be a normalized record")

    def scalar(value: object) -> object:
        if isinstance(value, StrEnum):
            return value.value
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, tuple):
            return list(value)
        return value

    result = {f.name: scalar(getattr(record.meta, f.name)) for f in fields(record.meta)}
    for field in fields(record):
        if field.name == "meta" or (field.name == "message" and not include_message):
            continue
        result[field.name] = scalar(getattr(record, field.name))
    return result
