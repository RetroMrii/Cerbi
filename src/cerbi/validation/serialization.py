"""Schema-1 review dictionaries and a controlled output view; no file orchestration."""

from dataclasses import fields, is_dataclass
from datetime import date, datetime, timedelta
from enum import StrEnum
from types import UnionType
from typing import get_args, get_origin, get_type_hints

from .models import ReviewSubmission, ValidationResult, plain


def check_document(value: object) -> None:
    """Bound already-decoded JSON input before constructing any review objects."""
    nodes, chars = 0, 0
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > 200000 or depth > 20:
            raise ValueError("review document exceeds node or depth limits")
        if type(item) is dict:
            if any(type(k) is not str for k in item):
                raise TypeError("document keys must be strings")
            chars += sum(len(k) for k in item)
            pending.extend((v, depth + 1) for v in item.values())
        elif type(item) is list:
            if len(item) > 20000:
                raise ValueError("review array exceeds item limit")
            pending.extend((v, depth + 1) for v in item)
        elif type(item) is str:
            chars += len(item)
            if len(item) > 4096:
                raise ValueError("review field exceeds character limit")
        elif item is not None and type(item) not in (bool, int):
            raise TypeError("unsupported review scalar")
        if chars > 4 * 1024 * 1024:
            raise ValueError("review document exceeds character limit")


def decode_record(kind: type, value: object) -> object:
    """Decode only a statically supplied typed input contract, never a user class name."""
    origin, args = get_origin(kind), get_args(kind)
    if origin is UnionType:
        if value is None and type(None) in args:
            return None
        alternatives = [k for k in args if k is not type(None)]
        if len(alternatives) != 1:
            raise TypeError("unsupported input union")
        return decode_record(alternatives[0], value)
    if origin is tuple:
        if type(value) is not list:
            raise TypeError("expected JSON array")
        if len(args) != 2 or args[1] is not Ellipsis:
            raise TypeError("unsupported input tuple")
        return tuple(decode_record(args[0], v) for v in value)
    if isinstance(kind, type) and issubclass(kind, StrEnum):
        if type(value) is not str:
            raise TypeError("expected categorical string")
        return kind(value)
    if kind in (str, bool, int):
        if type(value) is not kind:
            raise TypeError("incorrect review scalar type")
        return value
    if kind in (datetime, date):
        if type(value) is not str:
            raise TypeError("ISO timestamp/date string required")
        return kind.fromisoformat(value)
    if kind is timedelta:
        if type(value) is not int:
            raise TypeError("duration requires integer microseconds")
        return timedelta(microseconds=value)
    if is_dataclass(kind):
        if type(value) is not dict or set(value) != {f.name for f in fields(kind)}:
            raise ValueError("review object requires exactly its documented fields")
        annotations = get_type_hints(kind)
        return kind(**{k: decode_record(annotations[k], v) for k, v in value.items()})
    raise TypeError("unsupported review input contract")


def input_document(kind: type, document: dict) -> object:
    check_document(document)
    if type(document) is not dict or set(document) != {"schema_version", "submission"}:
        raise ValueError("expected schema_version and submission")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ValueError("unsupported schema version")
    return decode_record(kind, document["submission"])


def submission_to_dict(value: ReviewSubmission) -> dict:
    if not isinstance(value, ReviewSubmission):
        raise TypeError("ReviewSubmission required")
    return {"schema_version": 1, "submission": plain(value)}


def submission_from_dict(value: dict) -> ReviewSubmission:
    return input_document(ReviewSubmission, value)


def validation_to_dict(value: ValidationResult) -> dict:
    if not isinstance(value, ValidationResult):
        raise TypeError("ValidationResult required")
    findings = []
    for finding in value.validated_findings:
        encoded = plain(finding)
        encoded.pop("target")
        encoded["observation_reference"] = plain(finding.observation_reference)
        encoded["snapshot"] = finding.target.snapshot
        encoded["evidence_origin"] = plain(finding.evidence_origin)
        findings.append(encoded)
    return {
        "schema_version": 1, "investigation_id": value.context.investigation_id,
        "review_targets": plain(value.context.review_targets),
        "available_evidence": [plain(r.meta) for r in value.context.records],
        "comparisons": plain(value.comparisons), "review_decisions": plain(value.review_decisions),
        "effective_validation_ids": list(value.effective_validation_ids), "validated_findings": findings,
        "unresolved_observations": plain(value.unresolved_observations),
        "rejected_observations": plain(value.rejected_observations), "summary": plain(value.summary),
        "input_complete": value.context.input_complete,
        "inherited_limitations": list(value.context.inherited_limitations),
        "processing_status": value.processing_status,
    }
