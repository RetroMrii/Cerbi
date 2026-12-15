"""Intermediate acquisition records and bounded acquisition configuration."""

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from cerbi.models import AcquisitionFailure, validate_timestamp


class AcquisitionError(Exception):
    """An anticipated rejection with a safe diagnostic, never raw exception text."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


def validate_source_id(source_id: str) -> None:
    """Reject requests that cannot be represented by AcquisitionFailure."""
    if not isinstance(source_id, str) or re.fullmatch(r"E[0-9]{2,}", source_id) is None:
        raise ValueError("source_id must be E followed by at least two ASCII digits")


@dataclass(frozen=True, slots=True)
class AcquiredEvidence:
    """Raw bytes and provenance before preservation; size is derived from content."""

    source_id: str
    original_filename: str
    acquired_from: str
    content: bytes
    collected_at: datetime

    def __post_init__(self) -> None:
        validate_source_id(self.source_id)
        for value in (self.original_filename, self.acquired_from):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("filename and acquisition location must be nonblank strings")
        if not isinstance(self.content, bytes):
            raise TypeError("content must be immutable bytes")
        validate_timestamp(self.collected_at)
        object.__setattr__(self, "collected_at", self.collected_at.astimezone(UTC))

    @property
    def size_bytes(self) -> int:
        return len(self.content)


@dataclass(frozen=True, slots=True)
class AcquisitionBatch:
    """Ordered successes and failures from independent acquisition attempts."""

    acquired: tuple[AcquiredEvidence, ...] = ()
    failures: tuple[AcquisitionFailure, ...] = ()

    def __post_init__(self) -> None:
        for values, expected in (
            (self.acquired, AcquiredEvidence), (self.failures, AcquisitionFailure)
        ):
            if not isinstance(values, tuple) or any(not isinstance(v, expected) for v in values):
                raise TypeError("batch collections must be tuples of the appropriate records")


@dataclass(frozen=True, slots=True)
class AcquisitionLimits:
    """Per-artifact bytes and Requests connect/read inactivity timeouts in seconds."""

    max_artifact_size: int = 25 * 1024 * 1024
    connect_timeout: float = 5.0
    read_timeout: float = 30.0

    def __post_init__(self) -> None:
        if isinstance(self.max_artifact_size, bool) or not isinstance(self.max_artifact_size, int):
            raise TypeError("max_artifact_size must be an integer")
        if self.max_artifact_size < 0:
            raise ValueError("max_artifact_size must not be negative")
        for value in (self.connect_timeout, self.read_timeout):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError("timeouts must be numbers")
            if not math.isfinite(value) or value <= 0:
                raise ValueError("timeouts must be positive and finite")
