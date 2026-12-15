"""Structured configuration facts, independent references, and prepared claims."""

import json
import math
import re
from datetime import date
from typing import Iterator

from .formats import InputRow, ParseError
from .models import (
    ConfigurationObservation, ExternalClaim, InputFormat, LaboratoryReference,
    NormalizationLimits, Outcome, RecordCategory, ReferenceBasis, ValueScope, artifact_id,
)
from .parsing import Fields


def expand_report(row: InputRow, limits: NormalizationLimits) -> Iterator[InputRow]:
    report = row.value
    allowed = {"asset_id", "service", "report_type", "controls", "timestamp", "context", "value_scope", "evidence_origin"}
    if not isinstance(report, dict) or not set(report) <= allowed:
        raise ParseError("InvalidDocument", "Configuration JSON must match the documented report object.")
    if report.get("report_type") != "authentication_control_status":
        raise ParseError("SchemaConflict", "Configuration report_type must be authentication_control_status.")
    controls = report.get("controls")
    if not isinstance(controls, dict) or not controls:
        raise ParseError("InvalidDocument", "Configuration report requires a nonempty controls object.")
    shared = {key: value for key, value in report.items() if key not in {"controls", "report_type"}}
    for position, name in enumerate(sorted(controls), 1):
        locator = "json:/controls/" + name.replace("~", "~0").replace("/", "~1")
        value = controls[name]
        error = None
        data = dict(shared, control_id=name)
        if isinstance(value, dict):
            if not set(value) <= {"value", "value_scope", "context", "timestamp"}:
                error = ParseError("InvalidControl", "Control metadata contains unsupported fields.")
            data.update(value)
        else:
            data["value"] = value
        # Character bound includes shared context repeated in extracted records.
        if len(json.dumps(data, ensure_ascii=False)) > limits.max_record_chars:
            error = ParseError("ResourceLimit", "Extracted control exceeds the configured record character limit.")
        yield InputRow(position, locator, data, error)


def configuration(fields: Fields, fmt: InputFormat) -> ConfigurationObservation:
    fields.keys({"control_id", "value", "value_type", "value_scope", "context", "timestamp", "asset_id", "service"})
    control = fields.text("control_id", required=True)
    value = fields.data.get("value")
    if fmt is InputFormat.CSV:
        kind = fields.text("value_type")
        if value is None or value == "":
            value = None
        elif kind == "string":
            pass
        elif kind == "bool" and value in ("true", "false"):
            value = value == "true"
        elif kind == "int" and re.fullmatch(r"[+-]?[0-9]+", value):
            try:
                value = int(value)
            except ValueError:
                raise ParseError("InvalidValue", "Integer control value is out of supported range.", "value") from None
        elif kind == "number":
            try:
                value = float(value)
            except ValueError:
                raise ParseError("InvalidValue", "Control value does not match its declared type.", "value") from None
        else:
            raise ParseError("InvalidValue", "Control value does not match a supported declared type.", "value")
    if isinstance(value, str) and not value.strip():
        value = None
    if value is not None and type(value) not in (str, bool, int, float):
        raise ParseError("UnsupportedValue", "Control values must be scalar or unknown.", "value")
    if isinstance(value, float) and not math.isfinite(value):
        raise ParseError("InvalidValue", "Control numeric values must be finite.", "value")
    if value is None:
        fields.issue("UnknownValue", "Control value is unavailable; no state is inferred.", "value")
    scope = fields.text("value_scope")
    try:
        value_scope = ValueScope(scope) if scope is not None else ValueScope.UNKNOWN
    except ValueError:
        raise ParseError("InvalidControl", "Unsupported configuration value scope.", "value_scope") from None
    return ConfigurationObservation(fields.meta(RecordCategory.CONFIGURATION, timestamp=fields.timestamp()),
                                    control, value, value_scope, fields.text("context"))


def reference(fields: Fields) -> LaboratoryReference:
    fields.keys({"reference_id", "basis", "outcome", "asset_id", "service", "timestamp", "username", "description"})
    reference_id = fields.text("reference_id", required=True)
    basis = fields.text("basis", required=True)
    outcome = fields.text("outcome")
    try:
        basis = ReferenceBasis(basis)
        outcome = Outcome(outcome) if outcome is not None else Outcome.UNKNOWN
    except ValueError:
        raise ParseError("InvalidReference", "Reference basis or outcome is unsupported.") from None
    if outcome is Outcome.UNKNOWN:
        fields.issue("UnknownValue", "Reference outcome remains unknown.", "outcome")
    return LaboratoryReference(fields.meta(RecordCategory.LAB_REFERENCE, timestamp=fields.timestamp()),
                               reference_id, basis, outcome, fields.text("username"), fields.text("description"))


def claim(fields: Fields) -> ExternalClaim:
    fields.keys({"claim_id", "claim_text", "publication_reference", "topic", "publication_date",
                 "applicability_limitations", "publication_artifact_id", "asset_id", "service"})
    claim_id = fields.text("claim_id", required=True)
    claim_text = fields.text("claim_text", required=True)
    publication_reference = fields.text("publication_reference", required=True)
    published = fields.text("publication_date")
    publication_date = None
    if published is not None:
        try:
            if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", published) is None:
                raise ValueError("date-only required")
            publication_date = date.fromisoformat(published)
        except ValueError:
            fields.issue("InvalidPublicationDate", "Publication date must be a valid date-only YYYY-MM-DD value.", "publication_date")
    limitations = fields.data.get("applicability_limitations", [])
    if not isinstance(limitations, list) or any(not isinstance(v, str) or not v.strip() for v in limitations):
        raise ParseError("InvalidClaim", "Applicability limitations must be an array of nonblank strings.", "applicability_limitations")
    publication_artifact = fields.text("publication_artifact_id")
    if publication_artifact is not None:
        try:
            artifact_id(publication_artifact)
        except ValueError:
            raise ParseError("InvalidClaim", "Publication artifact reference has invalid syntax.", "publication_artifact_id") from None
    return ExternalClaim(fields.meta(RecordCategory.EXTERNAL_CLAIM), claim_id, claim_text,
                         publication_reference, fields.text("topic"), publication_date,
                         tuple(limitations), publication_artifact)
