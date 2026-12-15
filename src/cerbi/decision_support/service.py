"""Deterministic proposals, explicit review and evidence-linked human decisions."""

from collections import Counter, defaultdict
from dataclasses import replace

from cerbi.analytics import ApplicabilityOutcome, AssessmentOutcome, ConfigurationAssessment, CriterionAuthority
from cerbi.analytics.models import AnalyticsLimits
from cerbi.analytics.service import _input_context
from cerbi.models import EvidenceArtifact, EvidenceOrigin
from cerbi.normalization import ConfigurationObservation, ExternalClaim, NormalizationBatch, NormalizationResult, ValueScope
from cerbi.validation import Confidence, ReviewOrigin, ValidationResult, ValidationService
from cerbi.validation.models import content_binding, items
from cerbi.validation.service import effective_history

from .models import (
    AcademicReadiness, ClaimApplicability, ClassificationPolicy, DecisionContext,
    DecisionSubmission, DecisionSupportResult, EntryReference, FactorRequest,
    PublicationStatus, QuadrantSummary, RecommendationProposal, ReviewDisposition,
    SupportedConclusion, SWOTCategory, SWOTEntry, SWOTProposal, SystemBoundary,
)


LIMITATIONS = (
    "Classification policies and reviewer identity/fidelity/applicability are submitted assertions, not authenticated facts.",
    "SWOT describes factors within the supplied system boundary; it does not certify security or prove exploitability.",
    "External factors describe potential relevance, not proof that an attack occurred or an improvement will succeed.",
    "Conclusions and actions are human-authored submissions; software checks references, not the truth of arbitrary prose.",
    "Recommendation impact is expected, priorities are reviewer judgments, and owner decisions remain requested.",
)


def lower_confidence(*values: Confidence) -> Confidence:
    """Ordinal ceiling on support, not a security score or probability."""
    order = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)
    return min(values, key=order.index)


def claim_binding(claim: ExternalClaim) -> str:
    if not isinstance(claim, ExternalClaim):
        raise TypeError("ExternalClaim required")
    return content_binding(claim)


def entry_reference(entry: SWOTEntry) -> EntryReference:
    if not isinstance(entry, SWOTEntry):
        raise TypeError("SWOTEntry required")
    return EntryReference(entry.entry_id, entry.binding)


def prioritization_binding(review) -> str:
    from .models import PrioritizationReview
    if not isinstance(review, PrioritizationReview):
        raise TypeError("PrioritizationReview required")
    return content_binding(replace(review, assignments=tuple(sorted(review.assignments, key=lambda a: a.priority))))


def _unique(values: tuple, key) -> dict:
    result = {}
    for value in values:
        k = key(value)
        if k in result:
            raise ValueError("duplicate decision-support identifier or reference")
        result[k] = value
    return result


class DecisionSupportService:
    """No raw parsing, network access, autonomous approval or remediation."""

    def prepare(self, validation: ValidationResult, boundary: SystemBoundary,
                policies: tuple[ClassificationPolicy, ...], *,
                external_evidence: NormalizationResult | NormalizationBatch = NormalizationBatch(()),
                publication_artifacts: tuple[EvidenceArtifact, ...] = ()) -> DecisionContext:
        ValidationService().verify_result(validation)
        if not isinstance(boundary, SystemBoundary):
            raise TypeError("explicit system boundary required")
        if boundary.investigation_id != validation.context.investigation_id:
            raise ValueError("system and validation investigation namespaces differ")
        items(policies, ClassificationPolicy, maximum=100)
        items(publication_artifacts, EvidenceArtifact, maximum=128)
        _unique(policies, lambda p: p.policy_id)
        _unique(publication_artifacts, lambda a: a.artifact_id)
        batch = _input_context(external_evidence, AnalyticsLimits())
        claims = tuple(r for result in batch.results for r in result.records)
        if any(not isinstance(c, ExternalClaim) for c in claims):
            raise TypeError("external input requires normalized ExternalClaim records")
        if len(claims) > 2000:
            raise ValueError("at most 2000 external claims supported")
        internal_aids = {a.artifact_id for a in validation.context.artifacts}
        if any(c.meta.artifact_id in internal_aids for c in claims):
            raise ValueError("external claim artifact collides with validation context")
        policies = tuple(sorted(policies, key=lambda p: p.policy_id))
        claims = tuple(sorted(claims, key=lambda c: c.meta.record_id))
        publication_artifacts = tuple(sorted(publication_artifacts, key=lambda a: a.artifact_id))
        binding = content_binding((validation, boundary, policies, batch, publication_artifacts))
        return DecisionContext(boundary, validation, policies, batch, publication_artifacts, claims, binding)

    def evaluate(self, context: DecisionContext, submission: DecisionSubmission) -> DecisionSupportResult:
        if not isinstance(context, DecisionContext) or not isinstance(submission, DecisionSubmission):
            raise TypeError("typed decision context and submission required")
        expected = self.prepare(context.validation, context.boundary, context.policies,
                                external_evidence=context.external_evidence, publication_artifacts=context.publication_artifacts)
        if expected != context or submission.context_binding != context.binding:
            raise ValueError("submission targets an altered or different investigation context")
        findings = _unique(context.validation.validated_findings, lambda f: f.finding_id)
        records = {r.meta.record_id: r for r in context.validation.context.records}
        snapshot_findings = defaultdict(list)
        for f in findings.values():
            if isinstance(f.target.observation, ConfigurationAssessment):
                snapshot_findings[(f.target.asset_id, f.target.service, f.target.observation.observation_timestamp, f.evidence_origin)].append(f)
        claims = {c.meta.record_id: c for c in context.claims}
        policies = {p.policy_id: p for p in context.policies}
        targets = {t.reference for t in context.validation.context.review_targets}
        external_history, external_effective = effective_history(submission.external_reviews, lambda r: r.claim_record_id, lambda r: r.review_id)
        for review in external_history:
            claim = claims.get(review.claim_record_id)
            if claim is None or review.claim_binding != claim_binding(claim):
                raise ValueError("publication review has a missing or changed claim")
            if not set(review.related_finding_ids) <= findings.keys():
                raise ValueError("publication review has unavailable internal findings")
            if review.reviewer.confidence is Confidence.HIGH and review.applicability is ClaimApplicability.CONTRADICTORY:
                raise ValueError("unresolved applicability contradiction cannot have high confidence")
        requests = _unique(submission.factor_requests, lambda r: r.proposal_id)
        if sum(len(r.finding_ids) for r in submission.factor_requests) + sum(len(r.supporting_record_ids) for r in submission.classification_reviews) > 100000:
            raise ValueError("decision support exceeds 100000 submitted reference visits")
        proposals = []
        factor_keys = set()
        evidence_visits = 0
        for request in sorted(requests.values(), key=lambda r: r.proposal_id):
            if request.policy_id not in policies or not set(request.finding_ids) <= findings.keys():
                raise ValueError("proposal references unavailable policy or findings")
            if request.claim_record_id is not None and request.claim_record_id not in claims:
                raise ValueError("proposal references unavailable external claim")
            if request.observation_reference is not None and request.observation_reference not in targets:
                raise ValueError("proposal references unavailable observation namespace")
            p = self._propose(context, request, policies[request.policy_id], findings, records, claims, external_effective, snapshot_findings)
            evidence_visits += len(p.evidence_references)
            if evidence_visits > 100000:
                raise ValueError("decision support exceeds 100000 proposal evidence visits")
            if p.factor_key in factor_keys:
                raise ValueError("duplicate factor cannot inflate SWOT completeness")
            factor_keys.add(p.factor_key)
            proposals.append(p)
        proposal_index = {p.proposal_id: p for p in proposals}
        review_history, effective = effective_history(submission.classification_reviews, lambda r: r.proposal_id, lambda r: r.review_id)
        reviewed_proposals = {}
        for review in review_history:
            p = proposal_index.get(review.proposal_id)
            if p is None or review.proposal_binding != p.binding:
                raise ValueError("classification review targets missing or changed proposal")
            all_records = {r.record_id for r in p.evidence_references}
            corrected = p
            if review.disposition is ReviewDisposition.ACCEPTED:
                if review.accepted_category.internal != p.category.internal:
                    raise ValueError("category correction cannot change internal/external nature")
                if review.corrected_policy_id is not None:
                    policy = policies.get(review.corrected_policy_id)
                    if policy is None or policy.category is not review.accepted_category:
                        raise ValueError("correction requires an explicit compatible policy")
                    corrected = self._propose(context, requests[p.proposal_id], policy, findings, records, claims, external_effective, snapshot_findings)
                elif review.accepted_category is not p.category:
                    raise ValueError("category correction requires an explicit alternative policy")
                if not corrected.eligible:
                    raise ValueError("unsupported proposal cannot become an accepted SWOT entry")
                all_records = {r.record_id for r in corrected.evidence_references}
                if not all_records or set(review.supporting_record_ids) != all_records:
                    raise ValueError("acceptance must retain every supporting evidence reference")
            elif not set(review.supporting_record_ids) <= all_records:
                raise ValueError("classification review evidence differs from proposal")
            reviewed_proposals[review.review_id] = corrected
        entries, gaps = [], []
        accepted_keys = set()
        quadrant_positions = Counter()
        for p in proposals:
            review = effective.get(p.proposal_id)
            selected = reviewed_proposals[review.review_id] if review else p
            quadrant_positions[selected.category] += 1
            gaps.extend(f"{p.proposal_id}: {g}" for g in p.missing_evidence)
            if review is None:
                gaps.append(f"{p.proposal_id}: explicit classification review required")
            elif review.disposition is not ReviewDisposition.ACCEPTED:
                gaps.extend(f"{p.proposal_id}: {g}" for g in review.missing_evidence)
            else:
                if selected.factor_key in accepted_keys:
                    raise ValueError("corrected duplicate factor cannot inflate accepted entries")
                accepted_keys.add(selected.factor_key)
                prefix = {SWOTCategory.STRENGTH: "S", SWOTCategory.WEAKNESS: "W", SWOTCategory.OPPORTUNITY: "O", SWOTCategory.THREAT: "T"}[selected.category]
                entry_id = f"{prefix}-{quadrant_positions[selected.category]:03d}"
                binding = content_binding((context.binding, entry_id, selected, review))
                demo = selected.demonstration_only or review.reviewer.review_origin is ReviewOrigin.SIMULATED
                entries.append(SWOTEntry(entry_id, binding, context.boundary.investigation_id, selected,
                    review.review_id, selected.category, lower_confidence(selected.confidence, review.reviewer.confidence),
                    review.decision_rationale, demo, tuple(dict.fromkeys((*selected.limitations, *review.limitations,
                        "Accepted confidence cannot exceed supporting validation/publication review confidence.")))))
        entry_index = {e.entry_id: e for e in entries}
        conclusions = []
        _unique(submission.conclusions, lambda c: c.conclusion_id)
        for c in sorted(submission.conclusions, key=lambda c: c.conclusion_id):
            if not set(c.finding_ids) <= findings.keys():
                raise ValueError("conclusion has unavailable validated finding")
            es = self._entries(c.entry_references, entry_index)
            fs = [findings[fid] for fid in c.finding_ids]
            if any(f.target.asset_id not in context.boundary.asset_ids or f.target.service not in context.boundary.services for f in fs):
                raise ValueError("conclusion finding is outside assessed boundary")
            refs = {r.record_id: r for f in fs for r in f.evidence_references}
            refs.update({r.record_id: r for e in es for r in e.proposal.evidence_references})
            confidence = lower_confidence(c.reviewer.confidence, *(f.confidence for f in fs), *(e.confidence for e in es))
            demo = context.boundary.demonstration_only or c.reviewer.review_origin is ReviewOrigin.SIMULATED or any(f.demonstration_only for f in fs) or any(e.demonstration_only for e in es)
            inherited = tuple(dict.fromkeys((*c.limitations, *(s for f in fs for s in f.limitations), *(s for e in es for s in e.limitations))))
            conclusions.append(SupportedConclusion(c, tuple(refs[k] for k in sorted(refs)), confidence, demo, inherited))
        _unique(submission.recommendations, lambda r: r.recommendation_id)
        recommendations = []
        action_keys = set()
        for r in sorted(submission.recommendations, key=lambda r: r.recommendation_id):
            es = self._entries(r.entry_references, entry_index)
            action_key = content_binding((r.action_description, tuple(sorted(e.entry_id for e in es)), r.success_metric, r.success_target))
            if action_key in action_keys:
                raise ValueError("duplicate action cannot inflate recommendation completeness")
            action_keys.add(action_key)
            refs = {m.record_id: m for e in es for m in e.proposal.evidence_references}
            confidence = lower_confidence(r.reviewer.confidence, *(e.confidence for e in es))
            demo = context.boundary.demonstration_only or r.reviewer.review_origin is ReviewOrigin.SIMULATED or any(e.demonstration_only for e in es)
            inherited = tuple(dict.fromkeys((*r.limitations, *(s for e in es for s in e.limitations))))
            binding = content_binding((context.binding, r))
            recommendations.append(RecommendationProposal(r, binding, tuple(refs[k] for k in sorted(refs)), confidence, demo, inherited))
        rec_index = {r.submission.recommendation_id: r for r in recommendations}
        priority = submission.prioritization
        if priority:
            for assignment in priority.assignments:
                r = rec_index.get(assignment.recommendation_id)
                if r is None or r.binding != assignment.recommendation_binding:
                    raise ValueError("priority targets missing or changed recommendation")
            order = {a.recommendation_id: a.priority for a in priority.assignments}
            recommendations = [replace(r, status="reviewed", priority=order[r.submission.recommendation_id],
                                demonstration_only=r.demonstration_only or priority.reviewer.review_origin is ReviewOrigin.SIMULATED)
                               if r.submission.recommendation_id in order else r for r in recommendations]
            recommendations.sort(key=lambda r: (r.priority is None, r.priority or 0, r.submission.recommendation_id))
        requested = submission.requested_decision
        if requested:
            if priority is None or requested.prioritization_review_id != priority.review_id or requested.prioritization_binding != prioritization_binding(priority):
                raise ValueError("owner request requires the exact reviewed prioritization")
            prioritized = {a.recommendation_id for a in priority.assignments}
            highest = next(a.recommendation_id for a in priority.assignments if a.priority == 1)
            if not set(requested.recommendation_ids) <= prioritized or highest not in requested.recommendation_ids:
                raise ValueError("owner request must include the highest-priority reviewed action")
        summaries = []
        for category in SWOTCategory:
            ps = [p for p in proposals if p.category is category]
            es = [e for e in entries if e.category is category]
            counts = Counter(effective[p.proposal_id].disposition for p in ps if p.proposal_id in effective)
            actual = sum(not e.demonstration_only for e in es)
            summaries.append(QuadrantSummary(category, len(ps), len(es), counts[ReviewDisposition.REJECTED],
                counts[ReviewDisposition.INCONCLUSIVE], sum(p.proposal_id not in effective for p in ps), actual, max(0, 2 - actual)))
            if actual < 2:
                gaps.append(f"{category.value}: {2-actual} additional distinct supported actual entries or documented evidence gaps required")
        for ref in context.validation.unresolved_observations:
            gaps.append(f"Validation unresolved: {ref.analysis_run_id}/{ref.observation_id}; independent evidence/review required")
        for ref in context.validation.rejected_observations:
            gaps.append(f"Validation rejected: {ref.analysis_run_id}/{ref.observation_id}; cannot support factual SWOT")
        for claim in context.claims:
            review = external_effective.get(claim.meta.record_id)
            if review is None or review.applicability not in (ClaimApplicability.APPLICABLE, ClaimApplicability.CONDITIONAL):
                gaps.append(f"{claim.meta.record_id}: publication/applicability review remains unresolved or non-applicable")
        actual_conclusions = sum(not c.demonstration_only for c in conclusions)
        actual_actions = sum(r.status == "reviewed" and not r.demonstration_only for r in recommendations)
        actual_request = bool(requested and requested.reviewer.review_origin is ReviewOrigin.SUBMITTED and
                              all(not r.demonstration_only for r in recommendations if r.submission.recommendation_id in requested.recommendation_ids))
        missing = []
        validated = len({content_binding((f.target.observation, f.target.primary_record_ids)) for f in findings.values()
                         if f.significant and not f.demonstration_only and f.target.asset_id in context.boundary.asset_ids
                         and f.target.service in context.boundary.services})
        if context.boundary.demonstration_only:
            missing.append("Synthetic engineering demonstration is not an actual completed investigation")
        if validated < 2:
            missing.append("At least two distinct significant actual observations need independent validation")
        for s in summaries:
            if s.actual_accepted < 2:
                missing.append(f"{s.category.value}: target of two actual entries unmet; retain documented evidence gaps")
        if actual_conclusions < 3:
            missing.append("Three supported actual human-authored research conclusions required")
        if actual_actions < 2:
            missing.append("Two actual reviewed and prioritized improvement actions required")
        if not actual_request:
            missing.append("An actual requested owner decision linked to reviewed priorities is required")
        inherited = tuple(dict.fromkeys((*LIMITATIONS, *context.validation.context.inherited_limitations,
            *(s for f in findings.values() for s in f.limitations),
            *(s for claim in context.claims for s in claim.applicability_limitations))))
        if context.external_evidence.not_attempted or any(r.issues or r.failures for r in context.external_evidence.results):
            inherited += ("External evidence normalization was incomplete; original diagnostics remain in context.",)
        normalized_submission = replace(submission, external_reviews=external_history, classification_reviews=review_history,
            factor_requests=tuple(sorted(submission.factor_requests, key=lambda r: r.proposal_id)),
            conclusions=tuple(sorted(submission.conclusions, key=lambda c: c.conclusion_id)),
            recommendations=tuple(sorted(submission.recommendations, key=lambda r: r.recommendation_id)),
            prioritization=replace(priority, assignments=tuple(sorted(priority.assignments, key=lambda a: a.priority))) if priority else None)
        return DecisionSupportResult(context, normalized_submission, tuple(proposals),
            tuple(external_effective[k].review_id for k in sorted(external_effective)),
            tuple(effective[k].review_id for k in sorted(effective)), tuple(entries), tuple(dict.fromkeys(gaps)),
            tuple(conclusions), tuple(recommendations), tuple(summaries),
            AcademicReadiness(validated, actual_conclusions, actual_actions, actual_request, tuple(missing), not missing), inherited)

    @staticmethod
    def _entries(references: tuple, entries: dict) -> list:
        _unique(references, lambda r: r.entry_id)
        selected = []
        for ref in references:
            entry = entries.get(ref.entry_id)
            if entry is None or entry.binding != ref.binding:
                raise ValueError("support must reference a current accepted entry with its exact binding")
            selected.append(entry)
        return selected

    @staticmethod
    def _propose(context, request, policy, findings, records, claims, external_reviews, snapshot_findings) -> SWOTProposal:
        gaps, limits = [], list(policy.limitations + request.limitations)
        fs = [findings[fid] for fid in request.finding_ids]
        supporting_finding_ids = set(request.finding_ids)
        refs = {r.record_id: r for f in fs for r in f.evidence_references}
        demo = context.boundary.demonstration_only or any(f.demonstration_only for f in fs) or policy.authority is CriterionAuthority.DEMONSTRATION
        confidence = lower_confidence(*(f.confidence for f in fs)) if fs else Confidence.LOW
        if policy.authority is CriterionAuthority.UNSPECIFIED or not policy.authority_reviewed:
            gaps.append("Explicit reviewed classification authority is required")
        if policy.service not in context.boundary.services:
            gaps.append("Classification policy service is outside the assessed system")
        external_id, claim_ids = None, ()
        statement = "Unresolved factor request; no factual SWOT assertion is established."
        factor_parts = []
        for f in fs:
            limits.extend(f.limitations)
            if f.target.asset_id not in context.boundary.asset_ids or f.target.service != policy.service:
                gaps.append("Supporting finding is outside the exact assessed asset/service context")
        if policy.category.internal:
            if request.claim_record_id is not None:
                gaps.append("Internal factual classification requires DEV-08 findings, not an external claim")
            matched = [f for f in fs if isinstance(f.target.observation, ConfigurationAssessment) and
                       (f.target.observation.criterion.criterion_id, f.target.observation.criterion.criterion_version) ==
                       (policy.criterion_id, policy.criterion_version)]
            if not matched:
                gaps.append("A validated applicable protective control condition is required; behavioral or unresolved observations are insufficient")
            required = AssessmentOutcome.SATISFIED if policy.category is SWOTCategory.STRENGTH else AssessmentOutcome.NOT_SATISFIED
            for f in matched:
                o = f.target.observation
                if o.outcome is not required or o.applicability_outcome is not ApplicabilityOutcome.APPLICABLE:
                    gaps.append("Validated control outcome does not support this category")
                if o.criterion.authority is CriterionAuthority.UNSPECIFIED:
                    gaps.append("Control criterion authority is unspecified")
                if o.criterion.authority is CriterionAuthority.EXTERNAL and not policy.authority_reviewed:
                    gaps.append("External criterion interpretation requires documented policy review")
                if o.criterion.authority is CriterionAuthority.DEMONSTRATION:
                    demo = True
                factor_parts.append((f.target.asset_id, f.target.service, o.criterion.control_id))
            if matched:
                statement = " / ".join(f.finding_statement for f in matched)
                statement += " Protective relevance is asserted by the supplied classification policy; exploitability and complete security are not established."
        else:
            claim = claims.get(request.claim_record_id)
            review = external_reviews.get(request.claim_record_id)
            if claim is None:
                gaps.append("A structured external claim and publication/applicability review are required")
            else:
                refs[claim.meta.record_id] = claim.meta
                claim_ids = (claim.meta.record_id,)
                limits.extend(claim.applicability_limitations)
                demo = demo or claim.meta.origin is EvidenceOrigin.SYNTHETIC
                if claim.meta.origin not in (EvidenceOrigin.EXTERNAL, EvidenceOrigin.SYNTHETIC):
                    gaps.append("Claim is not identified as external evidence or a synthetic external example")
                if claim.publication_artifact_id is not None and claim.publication_artifact_id not in {a.artifact_id for a in context.publication_artifacts}:
                    gaps.append("Referenced publication artifact is unavailable; syntax alone does not verify it")
                factor_parts.append((claim.claim_id, claim.publication_reference))
                if review is None:
                    gaps.append("Explicit publication fidelity and system applicability review required")
                else:
                    external_id = review.review_id
                    demo = demo or review.reviewer.review_origin is ReviewOrigin.SIMULATED
                    limits.extend(review.limitations + review.exposure_limitations)
                    confidence = lower_confidence(review.reviewer.confidence, *(f.confidence for f in fs))
                    if review.existence is not PublicationStatus.VERIFIED or review.fidelity is not PublicationStatus.VERIFIED:
                        gaps.append("Both publication existence and interpretation must be explicitly reviewer-verified")
                    if review.applicability not in (ClaimApplicability.APPLICABLE, ClaimApplicability.CONDITIONAL):
                        gaps.append("External applicability is missing, contradicted or not established")
                    if review.factor_category is not policy.category:
                        gaps.append("Reviewed external factor nature does not support this category")
                    if review.affected_asset_id not in context.boundary.asset_ids or review.affected_service != policy.service:
                        gaps.append("Reviewed external factor is outside the assessed asset/service boundary")
                    if claim.meta.service is not None and claim.meta.service != review.affected_service:
                        gaps.append("Claim service differs from reviewed applicability")
                    if claim.meta.asset_id is not None and claim.meta.asset_id != review.affected_asset_id:
                        gaps.append("Claim asset differs from reviewed applicability")
                    related = [findings[fid] for fid in review.related_finding_ids]
                    supporting_finding_ids.update(review.related_finding_ids)
                    if any(f.target.asset_id != review.affected_asset_id or f.target.service != review.affected_service for f in related):
                        gaps.append("Applicability findings have incompatible asset/service context")
                    refs.update({r.record_id: r for f in related for r in f.evidence_references})
                    demo = demo or any(f.demonstration_only for f in related)
                    if related:
                        confidence = lower_confidence(confidence, *(f.confidence for f in related))
                        limits.extend(s for f in related for s in f.limitations)
                    if review.applicability is ClaimApplicability.APPLICABLE:
                        # Do not hide a known contradictory validated condition at
                        # the same selected snapshot by omitting its finding ID.
                        keys = {(review.affected_asset_id, review.affected_service, f.target.observation.observation_timestamp, f.evidence_origin)
                                for f in related if isinstance(f.target.observation, ConfigurationAssessment)}
                        same_snapshot = [f for key in sorted(keys, key=str) for f in snapshot_findings[key]]
                        for control, required in (("service_active", policy.requires_active_service), ("remote_exposed", policy.requires_exposure)):
                            if not required:
                                continue
                            values = []
                            for f in same_snapshot:
                                for rid in f.target.primary_record_ids:
                                    r = records[rid]
                                    if isinstance(r, ConfigurationObservation) and r.control_id == control and r.value_scope is ValueScope.EFFECTIVE:
                                        values.append(r.observed_value)
                                        refs.update({m.record_id: m for m in f.evidence_references})
                                        supporting_finding_ids.add(f.finding_id)
                                        demo = demo or f.demonstration_only
                                        confidence = lower_confidence(confidence, f.confidence)
                                        limits.extend(f.limitations)
                            if not values or any(v is not True for v in values):
                                gaps.append(f"Current applicability requires independently validated effective {control}=true; use explicit conditional scenario otherwise")
                    else:
                        limits.append("Conditional external scenario is not established current exposure.")
                    statement = (f"Reviewed external {policy.category.value} for {review.affected_asset_id}/{review.affected_service}: "
                                 f"{claim.claim_text} Applicability: {review.applicability.value}. "
                                 + (f"Conditional scenario: {review.scenario}. " if review.scenario else "")
                                 + "This does not establish a laboratory attack or a successful improvement.")
        if request.observation_reference is not None:
            gaps.append("Unresolved/rejected observation reference identifies an evidence gap, not a validated internal factor")
        if not refs:
            gaps.append("Supporting evidence is missing")
        origins = tuple(sorted({r.origin for r in refs.values()}, key=str))
        factor_key = content_binding((policy.category, tuple(sorted(set(factor_parts))) if factor_parts else request.observation_reference))
        binding = content_binding((context.binding, request, policy, external_reviews.get(request.claim_record_id)))
        return SWOTProposal(request.proposal_id, context.boundary.investigation_id, binding, policy.category, policy.policy_id,
            policy.version, statement, tuple(sorted(supporting_finding_ids)),
            claim_ids, external_id, tuple(refs[k] for k in sorted(refs)), origins, confidence,
            request.classification_rationale, request.applicability_context, not gaps, tuple(dict.fromkeys(gaps)), demo,
            tuple(dict.fromkeys((*limits, *LIMITATIONS))), factor_key)
