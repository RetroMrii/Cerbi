"""Small shared field conversions with explicit unknowns and issue attribution."""

import re
from datetime import UTC, datetime, timedelta

from cerbi.models import validate_timestamp
from cerbi.preservation import PreservedRecord

from .formats import InputRow, ParseError
from .models import NormalizationIssue, RecordCategory, RecordMetadata


class Fields:
    """Context for one input row; no persistence, logging, or analytical inference."""

    def __init__(self, record: PreservedRecord, row: InputRow, issues: list[NormalizationIssue]) -> None:
        self.record, self.row, self.issues = record, row, issues
        if not isinstance(row.value, dict):
            raise ParseError("InvalidRecord", "A semantic record must be an object.")
        self.data = row.value

    def issue(self, category: str, message: str, field: str | None = None) -> None:
        self.issues.append(NormalizationIssue(self.record.artifact.artifact_id, self.record.source.source_id,
                                              self.row.locator, category, message, field))

    def text(self, name: str, *, required: bool = False) -> str | None:
        value = self.data.get(name)
        if value is None or isinstance(value, str) and not value.strip():
            if required:
                raise ParseError("MissingField", "A required text field is missing or blank.", name)
            return None
        if not isinstance(value, str):
            if required:
                raise ParseError("UnexpectedFieldType", "A required field must be text.", name)
            self.issue("UnexpectedFieldType", "Unsupported field representation; value remains unknown.", name)
            return None
        return value

    def timestamp(self, name: str = "timestamp", *, journal: bool = False) -> datetime | None:
        value = self.text(name)
        if value is None:
            self.issue("UnknownTimestamp", "Event or observation time is unknown.", name)
            return None
        try:
            if journal:
                if re.fullmatch(r"[0-9]{1,20}", value) is None:
                    raise ValueError("invalid journal time")
                return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(value))
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", value) is None:
                raise ValueError("unsupported ISO timestamp")
            parsed = datetime.fromisoformat(value)
            validate_timestamp(parsed)
            return parsed.astimezone(UTC)
        except (ValueError, OverflowError):
            self.issue("InvalidTimestamp", "Timestamp is invalid, out of range, or lacks supported precision/timezone information.", name)
            return None

    def origin(self) -> None:
        if "evidence_origin" in self.data and self.data["evidence_origin"] != self.record.source.origin.value:
            self.issue("OriginConflict", "Input origin disagrees with preserved provenance; preserved origin is retained.", "evidence_origin")

    def keys(self, allowed: set[str]) -> None:
        if not set(self.data) <= allowed | {"evidence_origin"}:
            raise ParseError("UnexpectedField", "Record contains fields outside the documented schema.")

    def meta(self, category: RecordCategory, *, timestamp: datetime | None = None,
             asset_field: str = "asset_id", service_field: str | None = "service") -> RecordMetadata:
        self.origin()
        artifact = self.record.artifact
        return RecordMetadata(f"{artifact.artifact_id}-R{self.row.position:04d}", artifact.source_id,
                              artifact.artifact_id, self.row.locator, self.record.source.origin, category,
                              self.text(asset_field), self.text(service_field) if service_field else None, timestamp)
