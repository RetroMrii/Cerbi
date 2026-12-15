"""Control-specific observations alongside DEV-06 authentication observations."""

import re
from dataclasses import dataclass, fields, is_dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from cerbi.models import EvidenceOrigin, validate_timestamp
from cerbi.normalization import (
    ConfigurationObservation, DuplicateRelation, NormalizationFailure, NormalizationIssue,
    RecordMetadata, ValueScope,
)

from .criteria import ApplicabilityCondition, ControlCriterion, Scalar, _expected, _text
from .models import AnalysisStatus, AnalyticsLimits, SecurityObservation


class AssessmentOutcome(StrEnum):
    SATISFIED = "satisfied"
    NOT_SATISFIED = "not_satisfied"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"
    CONFLICTING = "conflicting"


class ApplicabilityOutcome(StrEnum):
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"
    CONFLICTING = "conflicting"


class ObservationCategory(StrEnum):
    AUTHENTICATION = "authentication"
    CONFIGURATION = "configuration_assessment"


@dataclass(frozen=True, slots=True)
class AssessmentTarget:
    asset_id: str
    service: str
    evidence_origin: EvidenceOrigin

    def __post_init__(self) -> None:
        _text(self.asset_id, "asset_id")
        _text(self.service, "service")
        if not isinstance(self.evidence_origin, EvidenceOrigin):
            raise TypeError("evidence_origin must be EvidenceOrigin")

    def sort_key(self) -> tuple[str, ...]:
        return self.asset_id, self.service, self.evidence_origin.value


@dataclass(frozen=True, slots=True)
class ConfigurationLimits:
    input_limits: AnalyticsLimits = AnalyticsLimits()
    max_criteria: int = 64
    max_targets: int = 256
    max_assessments: int = 20_000
    max_evidence_visits: int = 100_000

    def __post_init__(self) -> None:
        if not isinstance(self.input_limits, AnalyticsLimits):
            raise TypeError("input_limits must be AnalyticsLimits")
        for name in ("max_criteria", "max_targets", "max_assessments", "max_evidence_visits"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError("configuration limits must be positive integers excluding bool")


@dataclass(frozen=True, slots=True)
class ApplicabilityEvaluation:
    condition: ApplicabilityCondition
    outcome: ApplicabilityOutcome
    supporting_record_ids: tuple[str, ...]
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.condition, ApplicabilityCondition) or not isinstance(self.outcome, ApplicabilityOutcome):
            raise TypeError("typed applicability condition and outcome required")
        if not isinstance(self.supporting_record_ids, tuple) or any(not isinstance(rid, str) for rid in self.supporting_record_ids):
            raise TypeError("applicability references must be a tuple of record IDs")
        if len(set(self.supporting_record_ids)) != len(self.supporting_record_ids):
            raise ValueError("applicability references must be unique")
        _text(self.reason, "reason")


@dataclass(frozen=True, slots=True)
class ConfigurationAssessment:
    """CTRL-001 observation; no validation status, security score or SWOT label."""

    assessment_id: str
    criterion: ControlCriterion
    target: AssessmentTarget | None
    observation_timestamp: datetime | None
    value_scope: ValueScope | None
    observed_values: tuple[Scalar | None, ...]
    outcome: AssessmentOutcome
    applicability_outcome: ApplicabilityOutcome
    applicability_evaluations: tuple[ApplicabilityEvaluation, ...]
    control_record_ids: tuple[str, ...]
    supporting_records: tuple[RecordMetadata, ...]
    reason_code: str
    reasoning: str
    limitations: tuple[str, ...]
    rule_id: str = "CTRL-001"
    rule_version: str = "1"

    def __post_init__(self) -> None:
        if not isinstance(self.assessment_id, str) or re.fullmatch(r"CFG-[0-9]{3,}", self.assessment_id) is None or int(self.assessment_id[4:]) < 1:
            raise ValueError("invalid configuration assessment identifier")
        if not isinstance(self.criterion, ControlCriterion) or (self.target is not None and not isinstance(self.target, AssessmentTarget)):
            raise TypeError("typed criterion and optional target required")
        if self.target is not None and self.target.service != self.criterion.service:
            raise ValueError("criterion and target services differ")
        if self.rule_id != "CTRL-001" or self.rule_version != "1":
            raise ValueError("unsupported configuration rule/version")
        if not isinstance(self.outcome, AssessmentOutcome) or not isinstance(self.applicability_outcome, ApplicabilityOutcome):
            raise TypeError("typed assessment/applicability outcomes required")
        if self.value_scope is not None and not isinstance(self.value_scope, ValueScope):
            raise TypeError("value_scope must be ValueScope or None")
        if self.observation_timestamp is not None:
            validate_timestamp(self.observation_timestamp)
            object.__setattr__(self, "observation_timestamp", self.observation_timestamp.astimezone(UTC))
        for name in ("observed_values", "applicability_evaluations", "control_record_ids", "supporting_records", "limitations"):
            if not isinstance(getattr(self, name), tuple):
                raise TypeError("assessment collections must be tuples")
        for value in self.observed_values:
            if value is not None:
                _expected(value)
        if any(not isinstance(ref, RecordMetadata) for ref in self.supporting_records):
            raise TypeError("supporting records must be RecordMetadata")
        refs = {ref.record_id: ref for ref in self.supporting_records}
        if len(refs) != len(self.supporting_records) or len(set(self.control_record_ids)) != len(self.control_record_ids):
            raise ValueError("assessment evidence references must be unique")
        if not set(self.control_record_ids) <= refs.keys():
            raise ValueError("control evidence must be supporting evidence")
        for ref in self.supporting_records:
            if self.target is None or (ref.asset_id, ref.service, ref.origin) != (
                self.target.asset_id, self.target.service, self.target.evidence_origin
            ) or ref.category.value != "configuration_observation" or ref.timestamp != self.observation_timestamp:
                raise ValueError("supporting metadata differs from the assessment snapshot")
        for item in self.applicability_evaluations:
            if not isinstance(item, ApplicabilityEvaluation) or not set(item.supporting_record_ids) <= refs.keys():
                raise ValueError("applicability evidence must be supporting evidence")
        for value in (self.reason_code, self.reasoning, *self.limitations):
            _text(value, "assessment explanation")

    @property
    def observation_id(self) -> str:
        return f"OBS-{self.assessment_id}"

    @property
    def observation_category(self) -> ObservationCategory:
        return ObservationCategory.CONFIGURATION

    @property
    def supporting_record_ids(self) -> tuple[str, ...]:
        return tuple(ref.record_id for ref in self.supporting_records)

    @property
    def supporting_artifact_ids(self) -> tuple[str, ...]:
        return tuple(sorted({ref.artifact_id for ref in self.supporting_records}))

    @property
    def supporting_source_ids(self) -> tuple[str, ...]:
        return tuple(sorted({ref.source_id for ref in self.supporting_records}))


@dataclass(frozen=True, slots=True)
class UnassessedConfiguration:
    meta: RecordMetadata
    control_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class ConfigurationSummary:
    evidence_origin: EvidenceOrigin | None
    normalized_records: int
    supplied_criteria: int
    assessments: int
    distinct_assessed_controls: int
    satisfied: int
    not_satisfied: int
    unknown: int
    not_applicable: int
    conflicting: int
    unassessed_records: int
    missing_control_assessments: int
    insufficient_scope_assessments: int


@dataclass(frozen=True, slots=True)
class ConfigurationAnalysisResult:
    assessments: tuple[ConfigurationAssessment, ...]
    summaries: tuple[ConfigurationSummary, ...]
    unassessed_records: tuple[UnassessedConfiguration, ...]
    configuration_records: tuple[ConfigurationObservation, ...]
    applied_criteria: tuple[ControlCriterion, ...]
    requested_targets: tuple[AssessmentTarget, ...]
    reference_time: datetime | None
    inherited_input_issues: tuple[NormalizationIssue, ...]
    inherited_input_failures: tuple[NormalizationFailure, ...]
    duplicate_relationships: tuple[DuplicateRelation, ...]
    input_artifact_ids: tuple[str, ...]
    not_attempted_artifact_ids: tuple[str, ...]
    input_complete: bool
    non_configuration_records: int
    processing_status: AnalysisStatus
    limitations: tuple[str, ...]

    @property
    def observations(self) -> tuple[ConfigurationAssessment, ...]:
        """Assessments are the specialized CTRL-001 observations, without duplication."""
        return self.assessments


def observation_identity(value: SecurityObservation | ConfigurationAssessment) -> tuple[ObservationCategory, str]:
    """A typed category plus local ID; callers must also retain their run namespace."""
    if isinstance(value, SecurityObservation):
        return ObservationCategory.AUTHENTICATION, value.observation_id
    if isinstance(value, ConfigurationAssessment):
        return ObservationCategory.CONFIGURATION, value.observation_id
    raise TypeError("expected an authentication observation or configuration assessment")


def configuration_to_dict(result: ConfigurationAnalysisResult) -> dict:
    """Machine view; omit record context and upstream free-text diagnostics."""
    if not isinstance(result, ConfigurationAnalysisResult):
        raise TypeError("result must be ConfigurationAnalysisResult")

    def encode(value: object) -> object:
        if isinstance(value, StrEnum):
            return value.value
        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, timedelta):
            return value.total_seconds()
        if isinstance(value, tuple):
            return [encode(item) for item in value]
        if is_dataclass(value):
            return {f.name: encode(getattr(value, f.name)) for f in fields(value)}
        return value

    output = encode(result)
    output["observation_category"] = ObservationCategory.CONFIGURATION.value
    # Keep each criterion once. Assessments use exact ID/version references.
    for target, assessment in zip(output["assessments"], result.assessments):
        target.pop("criterion")
        target.update(criterion_id=assessment.criterion.criterion_id,
                      criterion_version=assessment.criterion.criterion_version,
                      observation_id=assessment.observation_id,
                      observation_category=assessment.observation_category.value,
                      supporting_record_ids=list(assessment.supporting_record_ids),
                      supporting_artifact_ids=list(assessment.supporting_artifact_ids),
                      supporting_source_ids=list(assessment.supporting_source_ids))
    used_ids = {rid for assessment in result.assessments for rid in assessment.supporting_record_ids}
    for record in output["configuration_records"]:
        record.pop("context")
        if record["meta"]["record_id"] not in used_ids:
            record.pop("observed_value")  # Do not export unrelated unassessed values.
    for diagnostic in output["inherited_input_issues"] + output["inherited_input_failures"]:
        diagnostic.pop("message", None)
    return output
