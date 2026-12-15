"""Explicit schema-1 configuration; no production policy or source discovery defaults."""

from dataclasses import dataclass, fields, replace
from datetime import datetime
from pathlib import Path
from typing import get_type_hints

from cerbi.acquisition import AcquisitionError, AcquisitionLimits, SourceRegistry
from cerbi.analytics import AuthenticationRuleConfig, ControlCriterion, ApplicabilityCondition, AssessmentTarget, CriterionAuthority
from cerbi.decision_support import SystemBoundary, ClassificationPolicy, policies_from_dict
from cerbi.models import EvidenceSource, AcquisitionMethod, EvidenceOrigin, validate_timestamp
from cerbi.normalization import SourceSchema, InputFormat
from cerbi.validation.models import identifier, require_text, plain
from cerbi.validation.serialization import decode_record
from .files import OperatorError, exact, read_json, safe_path, version


@dataclass(frozen=True, slots=True)
class SourceDefinition:
    source: EvidenceSource
    directory: bool
    approved: bool
    source_schema: SourceSchema | None
    input_format: InputFormat | None


@dataclass(frozen=True, slots=True)
class InvestigationConfig:
    investigation_id: str
    research_question: str
    boundary: SystemBoundary
    interval: tuple[datetime, datetime] | None
    sources: tuple[SourceDefinition, ...]
    authentication: AuthenticationRuleConfig | None
    criteria: tuple[ControlCriterion, ...]
    targets: tuple[AssessmentTarget, ...]
    reference_time: datetime | None
    classification_policies: tuple[ClassificationPolicy, ...]
    acquisition_limits: AcquisitionLimits
    quadrant_explanations: dict[str, str]

    def document(self) -> dict:
        return {"schema_version": 1, "investigation": plain(self)}

    def registry(self) -> SourceRegistry:
        registry = SourceRegistry()
        for item in self.sources:
            if item.approved:
                registry.register(item.source, directory=item.directory)
        return registry


def _criterion(kind: type, value: dict):
    """The DEV-07 scalar union is decoded explicitly, preserving exact scalar types."""
    exact(value, {f.name for f in fields(kind)}, kind.__name__)
    hints, args = get_type_hints(kind), {}
    for key, item in value.items():
        if key == "expected_value":
            args[key] = item  # DEV-07 constructor validates finite scalar types.
        elif key == "applicability":
            if type(item) is not list:
                raise ValueError("criteria.applicability must be an array")
            args[key] = tuple(_criterion(ApplicabilityCondition, x) for x in item)
        else:
            args[key] = decode_record(hints[key], item)
    return kind(**args)


def configuration_from_dict(document: dict, base: Path) -> InvestigationConfig:
    exact(document, {"schema_version", "investigation"}, "configuration")
    version(document["schema_version"])
    value = exact(document["investigation"], {f.name for f in fields(InvestigationConfig)}, "investigation")
    hints, args = get_type_hints(InvestigationConfig), {}
    for key, item in value.items():
        try:
            if key == "interval":
                if item is not None and (type(item) is not list or len(item) != 2):
                    raise ValueError("interval requires null or two ISO timestamps")
                args[key] = None if item is None else tuple(decode_record(datetime, x) for x in item)
            elif key == "criteria":
                if type(item) is not list or len(item) > 64:
                    raise ValueError("criteria requires at most 64 items")
                args[key] = tuple(_criterion(ControlCriterion, x) for x in item)
            elif key == "classification_policies":
                args[key] = policies_from_dict({"schema_version": 1, "submission": item})
            elif key == "acquisition_limits":
                exact(item, {f.name for f in fields(AcquisitionLimits)}, key)
                args[key] = AcquisitionLimits(**item)
            elif key == "quadrant_explanations":
                exact(item, {"strength", "weakness", "opportunity", "threat"}, key)
                if any(type(v) is not str or len(v) > 4096 for v in item.values()):
                    raise ValueError("quadrant explanations must be strings, at most 4096 characters")
                args[key] = item.copy()
            else:
                args[key] = decode_record(hints[key], item)
        except (TypeError, ValueError, OverflowError) as error:
            raise ValueError(f"investigation.{key}: {error}") from None
    result = InvestigationConfig(**args)
    identifier(result.investigation_id)
    if len(result.investigation_id) > 50:
        raise ValueError("investigation_id exceeds 50 characters")
    require_text(result.research_question)
    if result.boundary.investigation_id != result.investigation_id:
        raise ValueError("boundary investigation_id mismatch")
    if result.interval:
        for stamp in result.interval:
            validate_timestamp(stamp)
        if result.interval[0] > result.interval[1]:
            raise ValueError("interval start must not exceed end")
    if result.reference_time:
        validate_timestamp(result.reference_time)
    if not 1 <= len(result.sources) <= 128 or len({s.source.source_id for s in result.sources}) != len(result.sources):
        raise ValueError("sources requires 1..128 unique source IDs")
    sources = []
    for item in result.sources:
        source = item.source
        if source.acquisition_method is AcquisitionMethod.LOCAL:
            path = safe_path(base / source.location)
            source = replace(source, location=str(path))
        if item.source_schema is None and item.input_format is not None:
            raise ValueError("publication-only sources cannot specify an input format")
        sources.append(replace(item, source=source))
    result = replace(result, sources=tuple(sources))
    # Validate location syntax even for sources not yet approved; registration is local only.
    check = SourceRegistry()
    for item in result.sources:
        check.register(item.source, directory=item.directory)
    if len(result.targets) > 256 or len(set(result.targets)) != len(result.targets):
        raise ValueError("targets requires at most 256 unique targets")
    if len({c.criterion_id for c in result.criteria}) != len(result.criteria):
        raise ValueError("criteria IDs must be unique")
    if not result.boundary.demonstration_only and (
        any(s.source.origin is EvidenceOrigin.SYNTHETIC for s in result.sources)
        or any(c.authority is CriterionAuthority.DEMONSTRATION for c in result.criteria)
        or any(p.authority is CriterionAuthority.DEMONSTRATION for p in result.classification_policies)
    ):
        raise ValueError("synthetic sources or demonstration policies require boundary.demonstration_only=true")
    return result


def load_configuration(path: str | Path) -> InvestigationConfig:
    path = safe_path(path)
    try:
        return configuration_from_dict(read_json(path, max_bytes=2 * 1024 * 1024), path.parent)
    except (TypeError, ValueError, OverflowError, AcquisitionError) as error:
        raise OperatorError("InvalidConfiguration", f"{path.name}: {error}", 3) from None
