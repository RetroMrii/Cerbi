"""Preservation outcomes, distinct from acquisition and analytical findings."""

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from cerbi.models import AcquisitionFailure, EvidenceArtifact, utc_now


def artifact_parts(artifact_id: str) -> tuple[str, int]:
    """Validate a positive artifact sequence without changing source ID padding."""
    if not isinstance(artifact_id, str):
        raise TypeError("artifact_id must be a string")
    match = re.fullmatch(r"(E[0-9]{2,})-A([0-9]{3,})", artifact_id)
    if match is None or int(match[2]) < 1:
        raise ValueError("artifact_id must contain a valid source ID and positive sequence")
    return match[1], int(match[2])


class PreservationError(Exception):
    """An anticipated failure with controlled diagnostics and optional identifiers."""

    def __init__(
        self, category: str, message: str, *, source_id: str | None = None,
        artifact_id: str | None = None, fatal: bool = False,
    ) -> None:
        super().__init__(message)
        self.category = category
        self.source_id = source_id
        self.artifact_id = artifact_id
        self.fatal = fatal
        self.cleanup_pending: tuple[str, ...] = ()

    def as_failure(self) -> "PreservationFailure":
        return PreservationFailure(
            self.category, str(self), self.source_id, self.artifact_id,
            cleanup_pending=self.cleanup_pending,
        )


@dataclass(frozen=True, slots=True)
class PreservationFailure:
    category: str
    message: str
    source_id: str | None = None
    artifact_id: str | None = None
    occurred_at: datetime = field(default_factory=utc_now)
    cleanup_pending: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PreservationBatch:
    artifacts: tuple[EvidenceArtifact, ...] = ()
    failures: tuple[PreservationFailure, ...] = ()
    acquisition_failures: tuple[AcquisitionFailure, ...] = ()
    not_attempted_indices: tuple[int, ...] = ()


class IntegrityStatus(StrEnum):
    VERIFIED = "verified"
    MISSING_ARTIFACT = "missing_artifact"
    SIZE_MISMATCH = "size_mismatch"
    CHECKSUM_MISMATCH = "checksum_mismatch"
    INVALID_MANIFEST = "invalid_manifest"
    PATH_AUTHORIZATION_FAILURE = "path_authorization_failure"
    UNREADABLE_ARTIFACT = "unreadable_artifact"
    INVALID_FILE_TYPE = "invalid_file_type"
    INCOMPLETE_ARTIFACT = "incomplete_artifact"


@dataclass(frozen=True, slots=True)
class IntegrityResult:
    artifact_id: str
    status: IntegrityStatus
    message: str
    checked_at: datetime = field(default_factory=utc_now)
