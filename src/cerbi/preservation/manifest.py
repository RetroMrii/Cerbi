"""Explicit, versioned JSON metadata; acquired evidence content is never parsed."""

import json
import re
from dataclasses import dataclass, fields
from datetime import UTC, datetime
from urllib.parse import urlsplit

from cerbi.models import AcquisitionMethod, EvidenceArtifact, EvidenceOrigin, EvidenceSource, validate_timestamp

from .types import PreservationError, PreservationFailure, artifact_parts

SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 1024 * 1024


def validate_filename(name: str) -> None:
    """Require a portable basename, retaining it verbatim as metadata only."""
    if not isinstance(name, str):
        raise TypeError("original_filename must be a string")
    if (
        not name.strip() or len(name) > 255 or name in (".", "..")
        or name.endswith((".", " ")) or any(ord(c) < 32 or ord(c) == 127 for c in name)
        or any(c in name for c in '/\\<>:"|?*')
        or re.fullmatch(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", name.split(".")[0], re.I)
    ):
        raise PreservationError("UnsafeFilename", "Original filename must be a safe portable basename.")


def validate_provenance(source: EvidenceSource, acquired_from: str) -> None:
    """Reject URL credentials/queries; callers must vet secrets in paths and other text."""
    if not isinstance(acquired_from, str):
        raise TypeError("acquired_from must be a string")
    for location in (source.location, acquired_from):
        if not location.strip() or any(ord(c) < 32 or ord(c) == 127 for c in location):
            raise PreservationError("UnsafeProvenance", "Provenance locations must be nonblank safe text.")
        if source.acquisition_method is AcquisitionMethod.HTTP or "://" in location:
            try:
                url = urlsplit(location)
                valid = (
                    url.scheme in ("http", "https") and url.hostname and url.netloc
                    and url.username is None and url.password is None
                    and "?" not in location and "#" not in location
                    and "\\" not in location and not any(c.isspace() for c in location)
                    and url.port != 0
                )
            except ValueError:
                valid = False
            if not valid:
                raise PreservationError("UnsafeProvenance", "URLs with credentials, queries, fragments, or invalid syntax cannot be preserved.")
    if source.acquisition_method is AcquisitionMethod.HTTP and source.location != acquired_from:
        raise PreservationError("SourceMismatch", "Acquisition URL differs from the registered source.")


@dataclass(frozen=True, slots=True)
class PreservedRecord:
    """Validated manifest metadata; loading does not verify content on disk."""

    artifact: EvidenceArtifact
    source: EvidenceSource
    acquired_from: str
    preserved_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.artifact, EvidenceArtifact) or not isinstance(self.source, EvidenceSource):
            raise TypeError("record requires EvidenceArtifact and EvidenceSource")
        artifact_parts(self.artifact.artifact_id)
        if self.source.source_id != self.artifact.source_id:
            raise PreservationError("SourceMismatch", "Artifact and source snapshot identifiers differ.")
        expected = f"raw/{self.artifact.source_id}/{self.artifact.artifact_id}.bin"
        if self.artifact.preserved_path != expected:
            raise PreservationError("UnauthorizedDestination", "Stored path must match the artifact's canonical root-relative path.")
        validate_filename(self.artifact.original_filename)
        validate_provenance(self.source, self.acquired_from)
        validate_timestamp(self.preserved_at)
        object.__setattr__(self, "preserved_at", self.preserved_at.astimezone(UTC))


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    records: tuple[PreservedRecord, ...] = ()
    complete_artifact_ids: tuple[str, ...] = ()
    issues: tuple[PreservationFailure, ...] = ()


def serialize(record: PreservedRecord) -> bytes:
    artifact = {f.name: getattr(record.artifact, f.name) for f in fields(EvidenceArtifact)}
    artifact["collected_at"] = record.artifact.collected_at.isoformat()
    source = {f.name: getattr(record.source, f.name) for f in fields(EvidenceSource)}
    source.update(
        origin=record.source.origin.value,
        acquisition_method=record.source.acquisition_method.value,
        report_date=record.source.report_date.isoformat() if record.source.report_date else None,
        limitations=list(record.source.limitations),
    )
    document = dict(schema_version=SCHEMA_VERSION, artifact=artifact, source=source,
                    acquired_from=record.acquired_from, preserved_at=record.preserved_at.isoformat())
    try:
        data = (json.dumps(document, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise PreservationError("ManifestSerializationFailure", "Manifest metadata could not be serialized.") from None
    if len(data) > MAX_MANIFEST_BYTES:
        raise PreservationError("ManifestSerializationFailure", "Manifest metadata exceeds the 1 MiB limit.")
    return data


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _keys(value: object, expected: set[str]) -> dict:
    if not isinstance(value, dict):
        raise TypeError("expected an object")
    if set(value) != expected:
        raise ValueError("unexpected or missing metadata fields")
    return value


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise TypeError("timestamp must be an ISO 8601 string")
    if "T" not in value:
        raise ValueError("timestamp must include a time")
    timestamp = datetime.fromisoformat(value)
    validate_timestamp(timestamp)
    return timestamp.astimezone(UTC)


def deserialize(data: bytes, expected_id: str) -> PreservedRecord:
    """Load exact schema v1, rejecting omitted fields, duplicates, and unsafe paths."""
    try:
        if len(data) > MAX_MANIFEST_BYTES:
            raise ValueError("manifest too large")
        document = _keys(json.loads(data, object_pairs_hook=_object), {
            "schema_version", "artifact", "source", "acquired_from", "preserved_at",
        })
        if type(document["schema_version"]) is not int or document["schema_version"] != SCHEMA_VERSION:
            raise ValueError("unsupported schema version")
        artifact = _keys(document["artifact"], {f.name for f in fields(EvidenceArtifact)}).copy()
        source = _keys(document["source"], {f.name for f in fields(EvidenceSource)}).copy()
        if artifact["artifact_id"] != expected_id:
            raise ValueError("manifest filename and artifact ID disagree")
        artifact["collected_at"] = _timestamp(artifact["collected_at"])
        if not isinstance(source["origin"], str) or not isinstance(source["acquisition_method"], str):
            raise TypeError("enum values must be strings")
        source["origin"] = EvidenceOrigin(source["origin"])
        source["acquisition_method"] = AcquisitionMethod(source["acquisition_method"])
        if source["report_date"] is not None:
            source["report_date"] = _timestamp(source["report_date"])
        if not isinstance(source["limitations"], list):
            raise TypeError("limitations must be an array")
        source["limitations"] = tuple(source["limitations"])
        return PreservedRecord(EvidenceArtifact(**artifact), EvidenceSource(**source),
                               document["acquired_from"], _timestamp(document["preserved_at"]))
    except PreservationError as error:
        if error.category == "UnauthorizedDestination":
            raise
        raise PreservationError("InvalidManifest", "Manifest metadata failed validation.", artifact_id=expected_id) from None
    except (TypeError, ValueError, UnicodeError, RecursionError, OverflowError):
        raise PreservationError("InvalidManifest", "Manifest schema or metadata is invalid.", artifact_id=expected_id) from None
