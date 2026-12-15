"""Evidence metadata models with explicit provenance and UTC timestamps."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


class EvidenceOrigin(StrEnum):
    """Describe where evidence originates."""

    OBSERVED = "observed"
    CONTROLLED = "controlled"
    SYNTHETIC = "synthetic"
    EXTERNAL = "external"


class AcquisitionMethod(StrEnum):
    """Retrieval method; HTTP includes HTTPS and establishes no authorization."""

    LOCAL = "local"
    HTTP = "http"


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def validate_timestamp(value: datetime) -> None:
    """Reject non-datetime values and timestamps without a UTC offset."""
    if not isinstance(value, datetime):
        raise TypeError("timestamp must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")


def _as_utc(value: datetime) -> datetime:
    validate_timestamp(value)
    return value.astimezone(UTC)


def _validate_text(value: str, field: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    if not value.strip():
        raise ValueError(f"{field} must not be blank")


def _validate_source_id(value: str) -> None:
    _validate_text(value, "source_id")
    if re.fullmatch(r"E[0-9]{2,}", value) is None:
        raise ValueError("source_id must match E followed by at least two digits")


@dataclass(frozen=True, slots=True)
class EvidenceSource:
    """Registered source metadata; registration proves no authority or authenticity."""

    source_id: str
    name: str
    source_type: str
    location: str
    origin: EvidenceOrigin
    acquisition_method: AcquisitionMethod
    publisher: str | None = None
    report_date: datetime | None = None
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_source_id(self.source_id)
        _validate_text(self.name, "name")
        _validate_text(self.source_type, "source_type")
        _validate_text(self.location, "location")
        if not isinstance(self.origin, EvidenceOrigin):
            raise TypeError("origin must be an EvidenceOrigin")
        if not isinstance(self.acquisition_method, AcquisitionMethod):
            raise TypeError("acquisition_method must be an AcquisitionMethod")
        if self.publisher is not None:
            _validate_text(self.publisher, "publisher")
        if self.report_date is not None:
            object.__setattr__(self, "report_date", _as_utc(self.report_date))
        if not isinstance(self.limitations, tuple):
            raise TypeError("limitations must be a tuple of strings")
        for limitation in self.limitations:
            _validate_text(limitation, "limitation")


@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    """Preserved artifact metadata; construction does not verify files or integrity."""

    artifact_id: str
    source_id: str
    original_filename: str
    preserved_path: str
    sha256: str
    size_bytes: int
    collected_at: datetime

    def __post_init__(self) -> None:
        _validate_source_id(self.source_id)
        _validate_text(self.artifact_id, "artifact_id")
        if re.fullmatch(r"E[0-9]{2,}-A[0-9]{3,}", self.artifact_id) is None:
            raise ValueError("artifact_id must match a source ID followed by -A and at least three digits")
        if self.artifact_id.split("-", 1)[0] != self.source_id:
            raise ValueError("artifact_id must correspond to source_id")
        _validate_text(self.original_filename, "original_filename")
        _validate_text(self.preserved_path, "preserved_path")
        _validate_text(self.sha256, "sha256")
        if re.fullmatch(r"[0-9a-f]{64}", self.sha256) is None:
            raise ValueError("sha256 must contain exactly 64 lowercase hexadecimal characters")
        if not isinstance(self.size_bytes, int) or isinstance(self.size_bytes, bool):
            raise TypeError("size_bytes must be an integer, excluding bool")
        if self.size_bytes < 0:
            raise ValueError("size_bytes must not be negative")
        object.__setattr__(self, "collected_at", _as_utc(self.collected_at))


@dataclass(frozen=True, slots=True)
class AcquisitionFailure:
    """Acquisition failure metadata, without logging or recovery behavior."""

    source_id: str
    location: str
    error_type: str
    message: str
    occurred_at: datetime

    def __post_init__(self) -> None:
        _validate_source_id(self.source_id)
        _validate_text(self.location, "location")
        _validate_text(self.error_type, "error_type")
        _validate_text(self.message, "message")
        object.__setattr__(self, "occurred_at", _as_utc(self.occurred_at))
