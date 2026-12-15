"""Typed human-authored decision inputs and derived SWOT output contracts."""

from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum

from cerbi.analytics import CriterionAuthority
from cerbi.models import EvidenceArtifact, EvidenceOrigin
from cerbi.normalization import ExternalClaim, NormalizationBatch, RecordMetadata
from cerbi.validation import Confidence, ObservationReference, ReviewOrigin, ValidationResult
from cerbi.validation.models import digest_text, enum, identifier, ids, items, require_text, texts, utc


class SWOTCategory(StrEnum):
    STRENGTH = "strength"
    WEAKNESS = "weakness"
    OPPORTUNITY = "opportunity"
    THREAT = "threat"

    @property
    def internal(self) -> bool:
        return self in (self.STRENGTH, self.WEAKNESS)


class ReviewDisposition(StrEnum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


class PublicationStatus(StrEnum):
    VERIFIED = "reviewer_verified"
    UNVERIFIED = "unverified"
    UNAVAILABLE = "unavailable"


class ClaimApplicability(StrEnum):
    APPLICABLE = "applicable"
    CONDITIONAL = "conditional"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"
    CONTRADICTORY = "contradictory"


class QualitativeLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True, slots=True)
class ReviewerAssessment:
    reviewer_id: str
    reviewed_at: datetime
    review_origin: ReviewOrigin
    confidence: Confidence
    confidence_rationale: str

    def __post_init__(self) -> None:
        identifier(self.reviewer_id)
        utc(self, "reviewed_at")
        enum(self.review_origin, ReviewOrigin)
        enum(self.confidence, Confidence)
        require_text(self.confidence_rationale)


def reviewer(value: ReviewerAssessment) -> None:
    if not isinstance(value, ReviewerAssessment):
        raise TypeError("explicit reviewer assessment required")


@dataclass(frozen=True, slots=True)
class SystemBoundary:
    investigation_id: str
    system_name: str
    description: str
    asset_ids: tuple[str, ...]
    services: tuple[str, ...]
    demonstration_only: bool

    def __post_init__(self) -> None:
        identifier(self.investigation_id)
        require_text(self.system_name)
        require_text(self.description)
        texts(self.asset_ids)
        texts(self.services)
        if not self.asset_ids or not self.services or len(set(self.asset_ids)) != len(self.asset_ids) or len(set(self.services)) != len(self.services):
            raise ValueError("boundary requires distinct explicit assets and services")
        if type(self.demonstration_only) is not bool:
            raise TypeError("demonstration_only must be bool")


@dataclass(frozen=True, slots=True)
class ClassificationPolicy:
    policy_id: str
    version: str
    category: SWOTCategory
    service: str
    authority: CriterionAuthority
    authority_reference: str
    security_relevance: str
    authority_review_rationale: str
    authority_reviewed: bool
    criterion_id: str | None = None
    criterion_version: str | None = None
    requires_active_service: bool = False
    requires_exposure: bool = False
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        identifier(self.policy_id)
        require_text(self.version)
        enum(self.category, SWOTCategory)
        enum(self.authority, CriterionAuthority)
        for v in (self.service, self.authority_reference, self.security_relevance, self.authority_review_rationale):
            require_text(v)
        for v in (self.authority_reviewed, self.requires_active_service, self.requires_exposure):
            if type(v) is not bool:
                raise TypeError("policy flags must be bool")
        if self.category.internal:
            identifier(self.criterion_id)
            require_text(self.criterion_version)
        elif self.criterion_id is not None or self.criterion_version is not None:
            raise ValueError("external policies do not assert an internal criterion")
        texts(self.limitations)


@dataclass(frozen=True, slots=True)
class ExternalClaimReview:
    review_id: str
    claim_record_id: str
    claim_binding: str
    reviewer: ReviewerAssessment
    existence: PublicationStatus
    fidelity: PublicationStatus
    applicability: ClaimApplicability
    factor_category: SWOTCategory
    affected_asset_id: str
    affected_service: str
    related_finding_ids: tuple[str, ...]
    verification_method: str
    existence_rationale: str
    fidelity_rationale: str
    applicability_rationale: str
    exposure_limitations: tuple[str, ...]
    scenario: str | None = None
    limitations: tuple[str, ...] = ()
    supersedes: str | None = None

    def __post_init__(self) -> None:
        identifier(self.review_id)
        identifier(self.claim_record_id)
        digest_text(self.claim_binding)
        reviewer(self.reviewer)
        enum(self.existence, PublicationStatus)
        enum(self.fidelity, PublicationStatus)
        enum(self.applicability, ClaimApplicability)
        enum(self.factor_category, SWOTCategory)
        if self.factor_category.internal:
            raise ValueError("publication reviews describe an external factor")
        for v in (self.affected_asset_id, self.affected_service, self.verification_method,
                  self.existence_rationale, self.fidelity_rationale, self.applicability_rationale):
            require_text(v)
        ids(self.related_finding_ids)
        texts(self.exposure_limitations)
        texts(self.limitations)
        if self.applicability is ClaimApplicability.CONDITIONAL:
            require_text(self.scenario)
        elif self.scenario is not None:
            require_text(self.scenario)
        if self.supersedes is not None:
            identifier(self.supersedes)

    @property
    def reviewed_at(self) -> datetime:
        return self.reviewer.reviewed_at


@dataclass(frozen=True, slots=True)
class FactorRequest:
    proposal_id: str
    policy_id: str
    finding_ids: tuple[str, ...]
    classification_rationale: str
    applicability_context: str
    claim_record_id: str | None = None
    observation_reference: ObservationReference | None = None
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        identifier(self.proposal_id)
        identifier(self.policy_id)
        ids(self.finding_ids)
        require_text(self.classification_rationale)
        require_text(self.applicability_context)
        if self.claim_record_id is not None:
            identifier(self.claim_record_id)
        if self.observation_reference is not None and not isinstance(self.observation_reference, ObservationReference):
            raise TypeError("typed unresolved observation reference required")
        texts(self.limitations)


@dataclass(frozen=True, slots=True)
class SWOTProposal:
    proposal_id: str
    investigation_id: str
    binding: str
    category: SWOTCategory
    policy_id: str
    policy_version: str
    factor_statement: str
    finding_ids: tuple[str, ...]
    claim_record_ids: tuple[str, ...]
    external_review_id: str | None
    evidence_references: tuple[RecordMetadata, ...]
    evidence_origins: tuple[EvidenceOrigin, ...]
    confidence: Confidence
    classification_rationale: str
    applicability_context: str
    eligible: bool
    missing_evidence: tuple[str, ...]
    demonstration_only: bool
    limitations: tuple[str, ...]
    factor_key: str
    status: str = "proposed"


@dataclass(frozen=True, slots=True)
class SWOTReviewDecision:
    review_id: str
    proposal_id: str
    proposal_binding: str
    reviewer: ReviewerAssessment
    disposition: ReviewDisposition
    accepted_category: SWOTCategory | None
    decision_rationale: str
    supporting_record_ids: tuple[str, ...]
    corrected_policy_id: str | None = None
    missing_evidence: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    supersedes: str | None = None

    def __post_init__(self) -> None:
        identifier(self.review_id)
        identifier(self.proposal_id)
        digest_text(self.proposal_binding)
        reviewer(self.reviewer)
        enum(self.disposition, ReviewDisposition)
        require_text(self.decision_rationale)
        ids(self.supporting_record_ids)
        texts(self.missing_evidence)
        texts(self.limitations)
        if self.disposition is ReviewDisposition.ACCEPTED:
            enum(self.accepted_category, SWOTCategory)
        elif self.accepted_category is not None or self.corrected_policy_id is not None:
            raise ValueError("only accepted reviews assign a category or correction")
        if self.disposition is ReviewDisposition.INCONCLUSIVE and not self.missing_evidence:
            raise ValueError("inconclusive review requires missing evidence or review work")
        for v in (self.supersedes, self.corrected_policy_id):
            if v is not None:
                identifier(v)

    @property
    def reviewed_at(self) -> datetime:
        return self.reviewer.reviewed_at


@dataclass(frozen=True, slots=True)
class SWOTEntry:
    entry_id: str
    binding: str
    investigation_id: str
    proposal: SWOTProposal
    review_id: str
    category: SWOTCategory
    confidence: Confidence
    rationale: str
    demonstration_only: bool
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EntryReference:
    entry_id: str
    binding: str

    def __post_init__(self) -> None:
        identifier(self.entry_id)
        digest_text(self.binding)


@dataclass(frozen=True, slots=True)
class ResearchConclusion:
    conclusion_id: str
    research_question_reference: str
    statement: str
    finding_ids: tuple[str, ...]
    entry_references: tuple[EntryReference, ...]
    reviewer: ReviewerAssessment
    rationale: str
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        identifier(self.conclusion_id)
        for v in (self.research_question_reference, self.statement, self.rationale):
            require_text(v)
        ids(self.finding_ids)
        items(self.entry_references, EntryReference, maximum=2000)
        reviewer(self.reviewer)
        texts(self.limitations)
        if not self.finding_ids and not self.entry_references:
            raise ValueError("conclusion requires eligible supporting evidence")


@dataclass(frozen=True, slots=True)
class SecurityRecommendation:
    recommendation_id: str
    title: str
    action_description: str
    entry_references: tuple[EntryReference, ...]
    reviewer: ReviewerAssessment
    expected_risk_impact: QualitativeLevel
    impact_rationale: str
    implementation_effort: QualitativeLevel
    effort_rationale: str
    responsible_owner: str
    verification_date: date
    success_metric: str
    success_target: str
    verification_method: str
    prerequisites: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        identifier(self.recommendation_id)
        import re
        if re.fullmatch(r"REC-[0-9]{3,}", self.recommendation_id) is None or int(self.recommendation_id[4:]) < 1:
            raise ValueError("recommendations use positive REC-001 identifiers")
        for v in (self.title, self.action_description, self.impact_rationale, self.effort_rationale,
                  self.responsible_owner, self.success_metric, self.success_target, self.verification_method):
            require_text(v)
        items(self.entry_references, EntryReference, maximum=2000)
        if not self.entry_references:
            raise ValueError("recommendation requires an accepted SWOT entry")
        reviewer(self.reviewer)
        enum(self.expected_risk_impact, QualitativeLevel)
        enum(self.implementation_effort, QualitativeLevel)
        if type(self.verification_date) is not date:
            raise TypeError("verification_date must be a date, not datetime or text")
        texts(self.prerequisites)
        texts(self.limitations)


@dataclass(frozen=True, slots=True)
class SupportedConclusion:
    submission: ResearchConclusion
    evidence_references: tuple[RecordMetadata, ...]
    confidence: Confidence
    demonstration_only: bool
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RecommendationProposal:
    submission: SecurityRecommendation
    binding: str
    evidence_references: tuple[RecordMetadata, ...]
    confidence: Confidence
    demonstration_only: bool
    limitations: tuple[str, ...]
    status: str = "draft"
    priority: int | None = None


@dataclass(frozen=True, slots=True)
class PriorityAssignment:
    recommendation_id: str
    recommendation_binding: str
    priority: int
    rationale: str

    def __post_init__(self) -> None:
        identifier(self.recommendation_id)
        digest_text(self.recommendation_binding)
        if type(self.priority) is not int or self.priority < 1:
            raise ValueError("priority must be a positive integer excluding bool")
        require_text(self.rationale)


@dataclass(frozen=True, slots=True)
class PrioritizationReview:
    review_id: str
    reviewer: ReviewerAssessment
    assignments: tuple[PriorityAssignment, ...]
    relative_order_rationale: str

    def __post_init__(self) -> None:
        identifier(self.review_id)
        reviewer(self.reviewer)
        items(self.assignments, PriorityAssignment, maximum=100)
        require_text(self.relative_order_rationale)
        if not self.assignments or {a.priority for a in self.assignments} != set(range(1, len(self.assignments) + 1)):
            raise ValueError("priorities must be unique and contiguous from one")
        ids(tuple(a.recommendation_id for a in self.assignments))


@dataclass(frozen=True, slots=True)
class RequestedDecision:
    decision_id: str
    decision_statement: str
    requested_from: str
    recommendation_ids: tuple[str, ...]
    prioritization_review_id: str
    prioritization_binding: str
    decision_rationale: str
    expected_outcome: str
    verification_plan: str
    reviewer: ReviewerAssessment

    def __post_init__(self) -> None:
        identifier(self.decision_id)
        identifier(self.prioritization_review_id)
        digest_text(self.prioritization_binding)
        ids(self.recommendation_ids)
        if not self.recommendation_ids:
            raise ValueError("requested decision requires reviewed recommendations")
        for v in (self.decision_statement, self.requested_from, self.decision_rationale, self.expected_outcome, self.verification_plan):
            require_text(v)
        reviewer(self.reviewer)

    @property
    def decision_status(self) -> str:
        return "requested"


@dataclass(frozen=True, slots=True)
class DecisionSubmission:
    context_binding: str
    external_reviews: tuple[ExternalClaimReview, ...] = ()
    factor_requests: tuple[FactorRequest, ...] = ()
    classification_reviews: tuple[SWOTReviewDecision, ...] = ()
    conclusions: tuple[ResearchConclusion, ...] = ()
    recommendations: tuple[SecurityRecommendation, ...] = ()
    prioritization: PrioritizationReview | None = None
    requested_decision: RequestedDecision | None = None

    def __post_init__(self) -> None:
        digest_text(self.context_binding)
        for value, kind, maximum in ((self.external_reviews, ExternalClaimReview, 2000),
                (self.factor_requests, FactorRequest, 2000), (self.classification_reviews, SWOTReviewDecision, 5000),
                (self.conclusions, ResearchConclusion, 100), (self.recommendations, SecurityRecommendation, 100)):
            items(value, kind, maximum=maximum)
        if self.prioritization is not None and not isinstance(self.prioritization, PrioritizationReview):
            raise TypeError("typed prioritization required")
        if self.requested_decision is not None and not isinstance(self.requested_decision, RequestedDecision):
            raise TypeError("typed requested decision required")


@dataclass(frozen=True, slots=True)
class DecisionContext:
    boundary: SystemBoundary
    validation: ValidationResult
    policies: tuple[ClassificationPolicy, ...]
    external_evidence: NormalizationBatch
    publication_artifacts: tuple[EvidenceArtifact, ...]
    claims: tuple[ExternalClaim, ...]
    binding: str


@dataclass(frozen=True, slots=True)
class QuadrantSummary:
    category: SWOTCategory
    proposed: int
    accepted: int
    rejected: int
    inconclusive: int
    pending: int
    actual_accepted: int
    additional_actual_entries_needed: int


@dataclass(frozen=True, slots=True)
class AcademicReadiness:
    actual_significant_validations: int
    actual_conclusions: int
    actual_prioritized_actions: int
    actual_owner_request: bool
    missing_deliverables: tuple[str, ...]
    actual_investigation_ready: bool


@dataclass(frozen=True, slots=True)
class DecisionSupportResult:
    context: DecisionContext
    submission: DecisionSubmission
    classification_proposals: tuple[SWOTProposal, ...]
    effective_external_review_ids: tuple[str, ...]
    effective_classification_review_ids: tuple[str, ...]
    accepted_swot_entries: tuple[SWOTEntry, ...]
    evidence_gaps: tuple[str, ...]
    research_conclusions: tuple[SupportedConclusion, ...]
    recommendations: tuple[RecommendationProposal, ...]
    completeness_summary: tuple[QuadrantSummary, ...]
    academic_readiness: AcademicReadiness
    inherited_limitations: tuple[str, ...]
    processing_status: str = "processed"
