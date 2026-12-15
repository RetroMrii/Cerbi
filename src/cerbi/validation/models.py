"""Immutable submitted-review contracts; reviewer identity is not authenticated."""

import re
from dataclasses import dataclass, fields, is_dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from hashlib import sha256
import json

from cerbi.analytics import (
    AuthenticationAnalysisResult, ConfigurationAnalysisResult, ConfigurationAssessment,
    ObservationCategory, SecurityObservation,
)
from cerbi.models import EvidenceArtifact, EvidenceOrigin, validate_timestamp
from cerbi.normalization import NormalizationBatch, NormalizationResult, RecordMetadata
from cerbi.normalization.models import NormalizedRecord


class ValidationStatus(StrEnum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ReviewOrigin(StrEnum):
    SIMULATED = "simulated"
    SUBMITTED = "submitted_human"


class ComparisonOutcome(StrEnum):
    COMPATIBLE = "compatible"
    INCOMPATIBLE = "incompatible"
    AMBIGUOUS = "ambiguous"
    INSUFFICIENT = "insufficient_information"


def require_text(value: str, name: str = "text") -> None:
    if type(value) is not str:
        raise TypeError(f"{name} must be text")
    if not value.strip() or len(value) > 4096:
        raise ValueError(f"{name} must be nonblank and at most 4096 characters")


def identifier(value: str) -> None:
    require_text(value, "identifier")
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,79}", value) is None:
        raise ValueError("invalid identifier")


def items(value: tuple, kind: type, *, maximum: int = 20000) -> None:
    if type(value) is not tuple or any(not isinstance(v, kind) for v in value):
        raise TypeError("expected a tuple of the declared type")
    if len(value) > maximum:
        raise ValueError("collection exceeds its item limit")


def texts(value: tuple[str, ...]) -> None:
    items(value, str)
    for v in value:
        require_text(v)


def ids(value: tuple[str, ...]) -> None:
    items(value, str)
    for v in value:
        identifier(v)
    if len(set(value)) != len(value):
        raise ValueError("duplicate references")


def enum(value: object, kind: type[StrEnum]) -> None:
    if not isinstance(value, kind):
        raise TypeError(f"expected {kind.__name__}")


def utc(instance: object, name: str) -> None:
    value = getattr(instance, name)
    validate_timestamp(value)
    object.__setattr__(instance, name, value.astimezone(UTC))


def digest_text(value: str) -> None:
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("snapshot must be a lowercase SHA-256 content binding")


def plain(value: object) -> object:
    """Internal canonical representation; not a privacy-filtered output view."""
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return (value.days * 86400 + value.seconds) * 1000000 + value.microseconds
    if is_dataclass(value):
        return {f.name: plain(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, tuple):
        return [plain(v) for v in value]
    return value


def content_binding(value: object) -> str:
    return sha256(json.dumps(plain(value), sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class ObservationReference:
    investigation_id: str
    analysis_run_id: str
    observation_category: ObservationCategory
    observation_id: str

    def __post_init__(self) -> None:
        identifier(self.investigation_id)
        identifier(self.analysis_run_id)
        enum(self.observation_category, ObservationCategory)
        pattern = r"OBS-([0-9]{3,})" if self.observation_category is ObservationCategory.AUTHENTICATION else r"OBS-CFG-([0-9]{3,})"
        match = re.fullmatch(pattern, self.observation_id) if type(self.observation_id) is str else None
        if match is None or int(match[1]) < 1:
            raise ValueError("local observation ID differs from its category")


@dataclass(frozen=True, slots=True)
class AnalysisRun:
    analysis_run_id: str
    analysis: AuthenticationAnalysisResult | ConfigurationAnalysisResult
    evidence: NormalizationResult | NormalizationBatch

    def __post_init__(self) -> None:
        identifier(self.analysis_run_id)
        if not isinstance(self.analysis, (AuthenticationAnalysisResult, ConfigurationAnalysisResult)):
            raise TypeError("actual analytical result required")
        if not isinstance(self.evidence, (NormalizationResult, NormalizationBatch)):
            raise TypeError("normalized evidence context required")


@dataclass(frozen=True, slots=True)
class ReviewTarget:
    reference: ObservationReference
    snapshot: str
    observation: SecurityObservation | ConfigurationAssessment
    related_observations: tuple[ObservationReference, ...]
    limitations: tuple[str, ...]

    @property
    def primary_record_ids(self) -> tuple[str, ...]:
        return self.observation.supporting_record_ids

    @property
    def origin(self) -> EvidenceOrigin | None:
        o = self.observation
        return o.group.evidence_origin if isinstance(o, SecurityObservation) else (o.target.evidence_origin if o.target else None)

    @property
    def asset_id(self) -> str | None:
        o = self.observation
        return o.group.asset_id if isinstance(o, SecurityObservation) else (o.target.asset_id if o.target else None)

    @property
    def service(self) -> str | None:
        o = self.observation
        return o.group.service if isinstance(o, SecurityObservation) else (o.target.service if o.target else None)


@dataclass(frozen=True, slots=True)
class ValidationContext:
    investigation_id: str
    runs: tuple[AnalysisRun, ...]
    independent_evidence: NormalizationBatch
    artifacts: tuple[EvidenceArtifact, ...]
    review_targets: tuple[ReviewTarget, ...]
    records: tuple[NormalizedRecord, ...]
    interval: tuple[datetime, datetime] | None
    inherited_limitations: tuple[str, ...]
    input_complete: bool


@dataclass(frozen=True, slots=True)
class ComparisonSelection:
    comparison_id: str
    observation_reference: ObservationReference
    snapshot: str
    primary_record_id: str
    independent_record_id: str
    verification_method: str
    independent: bool
    independence_rationale: str
    tolerance: timedelta | None = None
    temporal_rationale: str | None = None
    origin_rationale: str | None = None
    reuse_rationale: str | None = None

    def __post_init__(self) -> None:
        for v in (self.comparison_id, self.primary_record_id, self.independent_record_id):
            identifier(v)
        if not isinstance(self.observation_reference, ObservationReference):
            raise TypeError("exact observation reference required")
        digest_text(self.snapshot)
        require_text(self.verification_method)
        if type(self.independent) is not bool:
            raise TypeError("independent must be bool")
        require_text(self.independence_rationale)
        for v in (self.temporal_rationale, self.origin_rationale, self.reuse_rationale):
            if v is not None:
                require_text(v)
        if self.tolerance is not None and (not isinstance(self.tolerance, timedelta) or not timedelta(0) <= self.tolerance <= timedelta(days=1)):
            raise ValueError("explicit comparison tolerance must be between zero and one day")


@dataclass(frozen=True, slots=True)
class EvidenceComparison:
    selection: ComparisonSelection
    outcome: ComparisonOutcome
    time_difference_microseconds: int | None
    reasons: tuple[str, ...]
    independent_support: bool


@dataclass(frozen=True, slots=True)
class Discrepancy:
    description: str
    record_ids: tuple[str, ...]
    resolution: str | None = None
    resolution_record_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require_text(self.description)
        ids(self.record_ids)
        ids(self.resolution_record_ids)
        if not self.record_ids:
            raise ValueError("discrepancy requires evidence references")
        if self.resolution is not None:
            require_text(self.resolution)
            if not self.resolution_record_ids:
                raise ValueError("resolution requires supporting evidence")
        elif self.resolution_record_ids:
            raise ValueError("resolution evidence requires a resolution")


@dataclass(frozen=True, slots=True)
class ValidationDecision:
    validation_id: str
    observation_reference: ObservationReference
    snapshot: str
    reviewer_id: str
    reviewed_at: datetime
    status: ValidationStatus
    verification_method: str
    comparison_ids: tuple[str, ...]
    decision_rationale: str
    coverage_rationale: str
    confidence: Confidence | None
    confidence_rationale: str | None
    review_origin: ReviewOrigin
    discrepancies: tuple[Discrepancy, ...] = ()
    limitations: tuple[str, ...] = ()
    significant: bool = False
    significance_rationale: str | None = None
    supersedes: str | None = None

    def __post_init__(self) -> None:
        identifier(self.validation_id)
        identifier(self.reviewer_id)
        if not isinstance(self.observation_reference, ObservationReference):
            raise TypeError("exact observation reference required")
        digest_text(self.snapshot)
        utc(self, "reviewed_at")
        enum(self.status, ValidationStatus)
        enum(self.review_origin, ReviewOrigin)
        for v in (self.verification_method, self.decision_rationale, self.coverage_rationale):
            require_text(v)
        ids(self.comparison_ids)
        items(self.discrepancies, Discrepancy, maximum=1000)
        texts(self.limitations)
        if self.status is ValidationStatus.PENDING:
            if self.confidence is not None or self.confidence_rationale is not None:
                raise ValueError("pending review has no confidence")
        else:
            enum(self.confidence, Confidence)
            require_text(self.confidence_rationale)
        if type(self.significant) is not bool:
            raise TypeError("significant must be bool")
        if self.significant:
            require_text(self.significance_rationale)
        elif self.significance_rationale is not None:
            require_text(self.significance_rationale)
        if self.supersedes is not None:
            identifier(self.supersedes)


@dataclass(frozen=True, slots=True)
class ValidatedFinding:
    finding_id: str
    target: ReviewTarget
    validation_id: str
    finding_statement: str
    evidence_references: tuple[RecordMetadata, ...]
    independent_record_ids: tuple[str, ...]
    confidence: Confidence
    confidence_rationale: str
    validation_method: str
    review_origin: ReviewOrigin
    demonstration_only: bool
    significant: bool
    limitations: tuple[str, ...]

    @property
    def observation_reference(self) -> ObservationReference:
        return self.target.reference

    @property
    def evidence_origin(self) -> EvidenceOrigin | None:
        return self.target.origin


@dataclass(frozen=True, slots=True)
class ValidationSummary:
    total_targets: int
    pending: int
    confirmed: int
    rejected: int
    inconclusive: int
    validated_findings: int
    unresolved_discrepancies: int
    insufficiently_supported: int
    actual_significant_validations: int
    academic_validation_ready: bool
    findings_by_origin: tuple[tuple[str, int], ...]
    comparison_counts: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class ValidationResult:
    context: ValidationContext
    comparisons: tuple[EvidenceComparison, ...]
    review_decisions: tuple[ValidationDecision, ...]
    effective_validation_ids: tuple[str, ...]
    validated_findings: tuple[ValidatedFinding, ...]
    unresolved_observations: tuple[ObservationReference, ...]
    rejected_observations: tuple[ObservationReference, ...]
    summary: ValidationSummary
    processing_status: str = "processed"


@dataclass(frozen=True, slots=True)
class ReviewSubmission:
    comparisons: tuple[ComparisonSelection, ...] = ()
    decisions: tuple[ValidationDecision, ...] = ()

    def __post_init__(self) -> None:
        items(self.comparisons, ComparisonSelection, maximum=20000)
        items(self.decisions, ValidationDecision, maximum=5000)
