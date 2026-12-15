"""Synthetic evidence-to-SWOT acceptance, review, prioritization and gap checks."""

from dataclasses import FrozenInstanceError, replace
from datetime import date, datetime, timedelta
import json

import pytest

from cerbi.acquisition import AcquisitionService, SourceRegistry
from cerbi.analytics import ConfigurationAnalytics, CriterionAuthority
from cerbi.models import AcquisitionMethod, EvidenceOrigin, EvidenceSource
from cerbi.normalization import ExternalClaim, NormalizationBatch, NormalizationService, NormalizationSpec, RecordCategory, SourceSchema
from cerbi.preservation import PreservationService, IntegrityStatus
from cerbi.validation import AnalysisRun, Confidence, ReviewOrigin, ReviewSubmission, ValidationService, ValidationStatus
from cerbi.decision_support import (
    ClaimApplicability, ClassificationPolicy, DecisionSubmission, DecisionSupportService,
    EntryReference, ExternalClaimReview, FactorRequest, PrioritizationReview, PriorityAssignment,
    PublicationStatus, QualitativeLevel, RequestedDecision, ResearchConclusion, ReviewerAssessment,
    ReviewDisposition, SecurityRecommendation, SWOTCategory, SWOTReviewDecision, SystemBoundary,
    claim_binding, decision_submission_from_dict, decision_submission_to_dict, decision_support_to_dict,
    entry_reference, policies_from_dict, prioritization_binding,
)

from test_validation import (
    FIXTURES, STAMP, auth_context, auth_selections, batch, config_record, context_for,
    artifact, criterion, decision, meta, pipeline_context, pipeline_review, reviewed, selection,
)


def reviewer(**changes):
    return ReviewerAssessment(**(dict(reviewer_id="SIMULATED-ACADEMIC-REVIEWER", reviewed_at=STAMP + timedelta(days=3),
        review_origin=ReviewOrigin.SIMULATED, confidence=Confidence.MEDIUM,
        confidence_rationale="Synthetic review with explicit evidence limitations; not actual academic conclusions") | changes))


def policy(category=SWOTCategory.STRENGTH, **changes):
    args = dict(policy_id=f"DEMO-{category.value.upper()}", version="1", category=category, service="ssh",
        authority=CriterionAuthority.DEMONSTRATION, authority_reference="SYNTHETIC-POLICY",
        security_relevance="Simulated protective criterion or relevant external factor for the assessed authentication service",
        authority_review_rationale="Simulated policy review with explicit limitations", authority_reviewed=True,
        criterion_id="DEMO-VALIDATION" if category.internal else None, criterion_version="1" if category.internal else None)
    return ClassificationPolicy(**(args | changes))


def external_claim(number=1, **changes):
    return ExternalClaim(**(dict(meta=replace(meta("E9601", number, RecordCategory.EXTERNAL_CLAIM), timestamp=None),
        claim_id=f"SYNTHETIC-CLAIM-{number}", claim_text="Fabricated external factor, not an actual publication or incident",
        publication_reference=f"SYNTHETIC-PUBLICATION-{number}", publication_date=date(2026, 2, 1),
        applicability_limitations=("Synthetic publication only",)) | changes))


def ds_context(validation=None, policies=None, claims=(), **changes):
    validation = reviewed() if validation is None else validation
    b = SystemBoundary(validation.context.investigation_id, "Synthetic Linux laboratory", "Linux authentication investigation only",
                       ("SYNTH-TEST",), ("ssh",), True)
    args = dict(external_evidence=batch(claims)) | changes
    return DecisionSupportService().prepare(validation, b, policies if policies is not None else (policy(),), **args)


def request(context, *, category=SWOTCategory.STRENGTH, **changes):
    args = dict(proposal_id="PROP-001", policy_id=f"DEMO-{category.value.upper()}",
        finding_ids=(context.validation.validated_findings[0].finding_id,) if context.validation.validated_findings else (),
        classification_rationale="Simulated security relevance reviewed against the actual control condition",
        applicability_context="Exact synthetic assessed asset and service; no inference of exploitability")
    return FactorRequest(**(args | changes))


def publication_review(context, **changes):
    claim = context.claims[0]
    args = dict(review_id="EXT-001", claim_record_id=claim.meta.record_id, claim_binding=claim_binding(claim), reviewer=reviewer(),
        existence=PublicationStatus.VERIFIED, fidelity=PublicationStatus.VERIFIED, applicability=ClaimApplicability.APPLICABLE,
        factor_category=SWOTCategory.OPPORTUNITY, affected_asset_id="SYNTH-TEST", affected_service="ssh",
        related_finding_ids=(context.validation.validated_findings[0].finding_id,) if context.validation.validated_findings else (),
        verification_method="Simulated inspection of fabricated publication text; no real publication reviewed",
        existence_rationale="Fabricated example exists only as synthetic fixture",
        fidelity_rationale="Simulated fidelity check of the fabricated structured assertion",
        applicability_rationale="Simulated exact service context review",
        exposure_limitations=("No actual exposure or attack is established",))
    return ExternalClaimReview(**(args | changes))


def swot_review(proposal, **changes):
    args = dict(review_id="SWREV-001", proposal_id=proposal.proposal_id, proposal_binding=proposal.binding,
        reviewer=reviewer(), disposition=ReviewDisposition.ACCEPTED, accepted_category=proposal.category,
        decision_rationale="Simulated explicit acceptance of this limited factor and its documented policy",
        supporting_record_ids=tuple(r.record_id for r in proposal.evidence_references))
    return SWOTReviewDecision(**(args | changes))


def accepted(context=None, req=None, external_reviews=()):
    context = context or ds_context()
    req = req or request(context)
    sub = DecisionSubmission(context.binding, external_reviews=external_reviews, factor_requests=(req,))
    result = DecisionSupportService().evaluate(context, sub)
    sub = replace(sub, classification_reviews=(swot_review(result.classification_proposals[0]),))
    return DecisionSupportService().evaluate(context, sub)


def recommendation(entry, **changes):
    args = dict(recommendation_id="REC-001", title="Synthetic control verification plan",
        action_description="Request a controlled independent recheck of the reviewed authentication setting",
        entry_references=(entry_reference(entry),), reviewer=reviewer(), expected_risk_impact=QualitativeLevel.MEDIUM,
        impact_rationale="Expected reduction of uncertainty in this specific control, not measured effectiveness",
        implementation_effort=QualitativeLevel.LOW, effort_rationale="Simulated narrow repeat of an already documented procedure",
        responsible_owner="SIMULATED-LAB-OWNER", verification_date=date(2027, 1, 15),
        success_metric="Independently observed control state", success_target="Matches explicitly approved applicable criterion",
        verification_method="Acquire, preserve, normalize and independently review a new authorized control observation",
        prerequisites=("Separate supervisor authorization and real policy approval",), limitations=("No action implemented",))
    return SecurityRecommendation(**(args | changes))


def test_internal_strength_manual_review_and_provenance():
    c = ds_context()
    sub = DecisionSubmission(c.binding, factor_requests=(request(c),))
    p = DecisionSupportService().evaluate(c, sub)
    assert p.classification_proposals[0].eligible and not p.accepted_swot_entries
    result = accepted(c)
    e, = result.accepted_swot_entries
    assert e.entry_id == "S-001" and e.demonstration_only and e.proposal.finding_ids == ("F-001",)
    assert {m.record_id for m in e.proposal.evidence_references} == {"E9501-A001-R0001", "E9502-A001-R0001"}
    assert not result.academic_readiness.actual_investigation_ready
    with pytest.raises(FrozenInstanceError):
        e.entry_id = "S-999"


def test_internal_weakness_requires_validated_mismatch():
    v = reviewed(context_for((config_record(value=True),), (config_record("E9502", value=True),)))
    c = ds_context(v, (policy(SWOTCategory.WEAKNESS),))
    result = accepted(c, request(c, category=SWOTCategory.WEAKNESS))
    assert result.accepted_swot_entries[0].entry_id == "W-001"
    assert "exploitability" in result.accepted_swot_entries[0].proposal.factor_statement


@pytest.mark.parametrize("status", [ValidationStatus.PENDING, ValidationStatus.REJECTED, ValidationStatus.INCONCLUSIVE])
def test_unresolved_or_rejected_observation_is_gap_only(status):
    c = context_for()
    t = c.review_targets[0]
    args = dict(status=status, confidence=None, confidence_rationale=None) if status is ValidationStatus.PENDING else dict(status=status)
    v = ValidationService().review(c, ReviewSubmission(decisions=(decision(t, (), **args),)))
    ctx = ds_context(v)
    req = request(ctx, finding_ids=(), observation_reference=t.reference)
    result = DecisionSupportService().evaluate(ctx, DecisionSubmission(ctx.binding, factor_requests=(req,)))
    assert not result.classification_proposals[0].eligible and not result.accepted_swot_entries and result.evidence_gaps
    with pytest.raises(ValueError, match="unsupported proposal"):
        accepted(ctx, req)


@pytest.mark.parametrize("changes", [{"authority": CriterionAuthority.UNSPECIFIED}, {"authority_reviewed": False}])
def test_unapproved_policy_remains_ineligible(changes):
    c = ds_context(policies=(policy(**changes),))
    result = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, factor_requests=(request(c),)))
    assert not result.classification_proposals[0].eligible


def test_behavioral_pattern_cannot_automatically_become_weakness():
    c = auth_context()
    ss = auth_selections(c)
    v = ValidationService().review(c, ReviewSubmission(ss, (decision(c.review_targets[0], tuple(s.comparison_id for s in ss)),)))
    context = ds_context(v, (policy(SWOTCategory.WEAKNESS),))
    r = request(context, category=SWOTCategory.WEAKNESS)
    result = DecisionSupportService().evaluate(context, DecisionSubmission(context.binding, factor_requests=(r,)))
    assert not result.classification_proposals[0].eligible
    assert "behavioral" in " ".join(result.classification_proposals[0].missing_evidence)


@pytest.mark.parametrize("change", [{"finding_ids": ("F-999",)}, {"policy_id": "MISSING"}, {"claim_record_id": "E9601-A001-R9999"}])
def test_dangling_factor_references_rejected(change):
    c = ds_context()
    with pytest.raises(ValueError):
        DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, factor_requests=(request(c, **change),)))


def test_changed_namespace_and_forged_validation_rejected():
    c = ds_context()
    with pytest.raises(ValueError, match="namespaces"):
        DecisionSupportService().prepare(c.validation, replace(c.boundary, investigation_id="OTHER"), c.policies)
    with pytest.raises(ValueError, match="different investigation"):
        DecisionSupportService().evaluate(c, DecisionSubmission("0" * 64))
    with pytest.raises(ValueError):
        ds_context(replace(c.validation, validated_findings=()))


@pytest.mark.parametrize("field,value", [("existence", PublicationStatus.UNVERIFIED), ("fidelity", PublicationStatus.UNAVAILABLE),
    ("applicability", ClaimApplicability.UNKNOWN), ("applicability", ClaimApplicability.NOT_APPLICABLE),
    ("applicability", ClaimApplicability.CONTRADICTORY), ("affected_service", "sudo"), ("affected_asset_id", "OTHER")])
def test_external_review_separates_existence_fidelity_applicability(field, value):
    c = ds_context(policies=(policy(SWOTCategory.OPPORTUNITY),), claims=(external_claim(),))
    review = publication_review(c, **{field: value})
    req = request(c, category=SWOTCategory.OPPORTUNITY, claim_record_id=c.claims[0].meta.record_id)
    result = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, external_reviews=(review,), factor_requests=(req,)))
    assert not result.classification_proposals[0].eligible
    with pytest.raises(ValueError):
        accepted(c, req, (review,))


def test_reviewed_external_opportunity_retains_publication_and_origin():
    c = ds_context(policies=(policy(SWOTCategory.OPPORTUNITY),), claims=(external_claim(),))
    req = request(c, category=SWOTCategory.OPPORTUNITY, claim_record_id=c.claims[0].meta.record_id)
    result = accepted(c, req, (publication_review(c),))
    e, = result.accepted_swot_entries
    assert e.entry_id == "O-001" and e.demonstration_only
    assert e.proposal.external_review_id == "EXT-001" and e.proposal.claim_record_ids == ("E9601-A001-R0001",)
    assert c.claims[0].publication_date == date(2026, 2, 1)


def test_external_origin_alone_or_url_artifact_string_does_not_verify_claim():
    claim = external_claim(publication_artifact_id="E9699-A001", publication_reference="https://example.invalid/synthetic")
    c = ds_context(policies=(policy(SWOTCategory.OPPORTUNITY),), claims=(claim,))
    req = request(c, category=SWOTCategory.OPPORTUNITY, claim_record_id=claim.meta.record_id)
    result = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, factor_requests=(req,), external_reviews=(publication_review(c),)))
    assert any("artifact is unavailable" in g for g in result.classification_proposals[0].missing_evidence)
    result = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding))
    assert not result.classification_proposals and not result.accepted_swot_entries


def test_missing_or_changed_publication_references_rejected():
    c = ds_context(claims=(external_claim(),))
    for rev in (replace(publication_review(c), claim_record_id="E9601-A001-R9999"),
                replace(publication_review(c), claim_binding="0"*64),
                replace(publication_review(c), related_finding_ids=("F-999",))):
        with pytest.raises(ValueError):
            DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, external_reviews=(rev,)))


def test_remote_threat_requires_current_activity_exposure_or_explicit_conditional_scenario():
    c = ds_context(policies=(policy(SWOTCategory.THREAT, requires_active_service=True, requires_exposure=True),), claims=(external_claim(),))
    req = request(c, category=SWOTCategory.THREAT, claim_record_id=c.claims[0].meta.record_id)
    review = publication_review(c, factor_category=SWOTCategory.THREAT)
    result = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, factor_requests=(req,), external_reviews=(review,)))
    assert not result.classification_proposals[0].eligible
    review = replace(review, applicability=ClaimApplicability.CONDITIONAL, scenario="Synthetic future scenario only if the service is activated and remotely exposed")
    result = accepted(c, req, (review,))
    assert result.accepted_swot_entries[0].entry_id == "T-001"
    assert "Conditional scenario" in result.accepted_swot_entries[0].proposal.factor_statement


@pytest.mark.parametrize("active", [False, True])
def test_current_threat_checks_verified_service_state(active):
    p = config_record(value=active, control="service_active")
    independent = config_record("E9502", value=active, control="service_active")
    v = reviewed(context_for((p,), (independent,), policy=criterion(control_id="service_active", expected_value=active)))
    c = ds_context(v, (policy(SWOTCategory.THREAT, requires_active_service=True),), (external_claim(),))
    req = request(c, category=SWOTCategory.THREAT, claim_record_id=c.claims[0].meta.record_id)
    rev = publication_review(c, factor_category=SWOTCategory.THREAT)
    result = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, external_reviews=(rev,), factor_requests=(req,)))
    assert result.classification_proposals[0].eligible is active


def test_known_same_snapshot_contradiction_cannot_be_hidden_by_external_review_selection():
    p1, p2 = config_record(value=True, control="service_active"), config_record("E9503", value=False, control="service_active")
    r1, r2 = config_record("E9502", value=True, control="service_active"), config_record("E9504", value=False, control="service_active")
    runs = tuple(AnalysisRun(f"run-{i}", ConfigurationAnalytics((criterion(control_id="service_active", expected_value=p.observed_value),)).analyze(batch((p,))), batch((p,)))
                 for i, p in enumerate((p1, p2), 1))
    context = ValidationService().prepare("SYNTH-INV", runs, independent_evidence=batch((r1, r2)),
        artifacts=tuple(artifact(s, h) for s, h in zip(("E9501", "E9502", "E9503", "E9504"), "abcd")))
    ss = tuple(selection(t, independent=f"{source}-A001-R0001", name=f"CMP-{i:03d}")
               for i, (t, source) in enumerate(zip(context.review_targets, ("E9502", "E9504")), 1))
    ds = tuple(decision(t, (s.comparison_id,), validation_id=f"VAL-{i:03d}")
               for i, (t, s) in enumerate(zip(context.review_targets, ss), 1))
    v = ValidationService().review(context, ReviewSubmission(ss, ds))
    c = ds_context(v, (policy(SWOTCategory.THREAT, requires_active_service=True),), (external_claim(),))
    req = request(c, category=SWOTCategory.THREAT, claim_record_id=c.claims[0].meta.record_id)
    rev = publication_review(c, factor_category=SWOTCategory.THREAT, related_finding_ids=("F-001",))
    result = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, external_reviews=(rev,), factor_requests=(req,)))
    proposal = result.classification_proposals[0]
    assert not proposal.eligible and proposal.finding_ids == ("F-001", "F-002")
    assert {m.source_id for m in proposal.evidence_references} >= {"E9501", "E9502", "E9503", "E9504"}


@pytest.mark.parametrize("disposition", [ReviewDisposition.REJECTED, ReviewDisposition.INCONCLUSIVE])
def test_rejected_and_inconclusive_classifications_retained(disposition):
    c = ds_context()
    sub = DecisionSubmission(c.binding, factor_requests=(request(c),))
    p = DecisionSupportService().evaluate(c, sub).classification_proposals[0]
    rev = swot_review(p, disposition=disposition, accepted_category=None, missing_evidence=("Simulated need for additional reviewed policy evidence",))
    r = DecisionSupportService().evaluate(c, replace(sub, classification_reviews=(rev,)))
    assert not r.accepted_swot_entries and r.submission.classification_reviews == (rev,)


def test_category_correction_requires_compatible_policy_and_actual_support():
    v = reviewed(context_for((config_record(value=True),), (config_record("E9502", value=True),)))
    c = ds_context(v, (policy(), policy(SWOTCategory.WEAKNESS)))
    sub = DecisionSubmission(c.binding, factor_requests=(request(c),))
    p = DecisionSupportService().evaluate(c, sub).classification_proposals[0]
    assert not p.eligible
    rev = swot_review(p, accepted_category=SWOTCategory.WEAKNESS, corrected_policy_id="DEMO-WEAKNESS")
    r = DecisionSupportService().evaluate(c, replace(sub, classification_reviews=(rev,)))
    assert r.accepted_swot_entries[0].category is SWOTCategory.WEAKNESS
    assert r.classification_proposals[0].category is SWOTCategory.STRENGTH
    with pytest.raises(ValueError, match="internal/external"):
        DecisionSupportService().evaluate(c, replace(sub, classification_reviews=(replace(rev, accepted_category=SWOTCategory.THREAT),)))


def test_corrected_classification_requires_acknowledging_newly_relevant_evidence():
    primary = (config_record(value=True, control="service_active"), config_record(number=2, value=True, control="remote_exposed"))
    independent = (config_record("E9502", value=True, control="service_active"), config_record("E9502", number=2, value=True, control="remote_exposed"))
    criteria = (criterion(criterion_id="DEMO-ACTIVE", control_id="service_active", expected_value=True),
                criterion(criterion_id="DEMO-EXPOSURE", control_id="remote_exposed", expected_value=True))
    b = batch(primary)
    vc = ValidationService().prepare("SYNTH-INV", (AnalysisRun("controls", ConfigurationAnalytics(criteria).analyze(b), b),),
        independent_evidence=batch(independent), artifacts=(artifact("E9501", "a"), artifact("E9502", "b")))
    ss = tuple(selection(t, independent=f"E9502-A001-R{i:04d}", name=f"CMP-{i:03d}") for i,t in enumerate(vc.review_targets,1))
    ds = tuple(decision(t,(s.comparison_id,),validation_id=f"VAL-{i:03d}") for i,(t,s) in enumerate(zip(vc.review_targets,ss),1))
    v = ValidationService().review(vc,ReviewSubmission(ss,ds))
    ctx = ds_context(v,(policy(SWOTCategory.OPPORTUNITY),policy(SWOTCategory.THREAT,requires_active_service=True,requires_exposure=True)),(external_claim(),))
    req = request(ctx,category=SWOTCategory.OPPORTUNITY,finding_ids=("F-001",),claim_record_id=ctx.claims[0].meta.record_id)
    external = publication_review(ctx,factor_category=SWOTCategory.THREAT,related_finding_ids=("F-001",))
    sub = DecisionSubmission(ctx.binding,external_reviews=(external,),factor_requests=(req,))
    original = DecisionSupportService().evaluate(ctx,sub).classification_proposals[0]
    rev = swot_review(original,accepted_category=SWOTCategory.THREAT,corrected_policy_id="DEMO-THREAT")
    with pytest.raises(ValueError,match="every supporting"):
        DecisionSupportService().evaluate(ctx,replace(sub,classification_reviews=(rev,)))
    all_ids = tuple(sorted(set(rev.supporting_record_ids) | {m.record_id for f in v.validated_findings for m in f.evidence_references}))
    result = DecisionSupportService().evaluate(ctx,replace(sub,classification_reviews=(replace(rev,supporting_record_ids=all_ids),)))
    assert result.accepted_swot_entries[0].proposal.finding_ids == ("F-001","F-002")


def test_review_history_supersession_and_stale_bindings():
    r = accepted()
    first = r.submission.classification_reviews[0]
    second = replace(first, review_id="SWREV-002", supersedes=first.review_id, disposition=ReviewDisposition.REJECTED, accepted_category=None)
    result = DecisionSupportService().evaluate(r.context, replace(r.submission, classification_reviews=(second, first)))
    assert not result.accepted_swot_entries and result.effective_classification_review_ids == ("SWREV-002",)
    assert len(result.submission.classification_reviews) == 2
    for bad in (replace(first, proposal_binding="0"*64), replace(first, supporting_record_ids=())):
        with pytest.raises(ValueError):
            DecisionSupportService().evaluate(r.context, replace(r.submission, classification_reviews=(bad,)))
    with pytest.raises(ValueError):
        DecisionSupportService().evaluate(r.context, replace(r.submission, classification_reviews=(first, replace(second, supersedes=None))))


def test_external_review_revision_retains_history():
    c = ds_context(policies=(policy(SWOTCategory.OPPORTUNITY),), claims=(external_claim(),))
    first = publication_review(c, applicability=ClaimApplicability.UNKNOWN)
    second = replace(first, review_id="EXT-002", supersedes="EXT-001", applicability=ClaimApplicability.APPLICABLE)
    req = request(c, category=SWOTCategory.OPPORTUNITY, claim_record_id=c.claims[0].meta.record_id)
    r = accepted(c, req, (second, first))
    assert r.effective_external_review_ids == ("EXT-002",) and len(r.submission.external_reviews) == 2


def test_duplicate_factor_and_empty_matrix_do_not_fabricate_entries():
    c = ds_context()
    empty = DecisionSupportService().evaluate(c, DecisionSubmission(c.binding))
    assert len(empty.completeness_summary) == 4 and all(q.additional_actual_entries_needed == 2 for q in empty.completeness_summary)
    req = request(c)
    with pytest.raises(ValueError, match="duplicate factor"):
        DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, factor_requests=(req, replace(req, proposal_id="PROP-002"))))


def test_supported_conclusion_is_explicit_human_text_and_bounded_to_evidence():
    r = accepted()
    c = ResearchConclusion("CON-001", "RQ-AUTH", "Synthetic conclusion limited to the documented protective control condition",
        (), (entry_reference(r.accepted_swot_entries[0]),), reviewer(), "Submitted simulated academic interpretation")
    result = DecisionSupportService().evaluate(r.context, replace(r.submission, conclusions=(c,)))
    assert result.research_conclusions[0].submission.statement == c.statement
    assert result.research_conclusions[0].demonstration_only and result.academic_readiness.actual_conclusions == 0
    for bad in (replace(c, finding_ids=("F-999",)), replace(c, entry_references=(EntryReference("S-999", "0"*64),))):
        with pytest.raises(ValueError):
            DecisionSupportService().evaluate(r.context, replace(r.submission, conclusions=(bad,)))


@pytest.mark.parametrize("field,value", [("impact_rationale", ""), ("effort_rationale", ""), ("responsible_owner", " "),
    ("verification_date", "2027-01-15"), ("verification_date", datetime(2027, 1, 15)), ("success_metric", ""),
    ("success_target", ""), ("verification_method", ""), ("entry_references", ()), ("expected_risk_impact", "high")])
def test_recommendation_contract_rejects_missing_methodology(field, value):
    with pytest.raises((TypeError, ValueError)):
        recommendation(accepted().accepted_swot_entries[0], **{field: value})


def recommendation_result():
    r = accepted()
    first = recommendation(r.accepted_swot_entries[0])
    second = recommendation(r.accepted_swot_entries[0], recommendation_id="REC-002", title="Synthetic repeat exercise",
        action_description="Prepare a separately authorized simulated exercise to check the intended control behavior",
        success_metric="Documented controlled exercise result", success_target="Reviewer verifies the explicit expected result")
    return DecisionSupportService().evaluate(r.context, replace(r.submission, recommendations=(second, first)))


def priority_for(result):
    return PrioritizationReview("PRIORITY-001", reviewer(),
        tuple(PriorityAssignment(r.submission.recommendation_id, r.binding, i, "Explicit relative judgment: control verification before exercise")
              for i, r in enumerate(result.recommendations, 1)),
        "Verify the foundational control before the dependent exercise; compare expected impact, effort and confidence without a score")


def owner_request(priority):
    return RequestedDecision("DECISION-001", "Request approval for the synthetic highest-priority action; approval not granted",
        "SIMULATED-SYSTEM-OWNER", ("REC-001",), priority.review_id, prioritization_binding(priority),
        "Control verification precedes dependent exercises", "Expected better evidence, not a demonstrated security improvement",
        "Use the recommendation's dated independent verification plan and measurable target", reviewer())


def test_draft_actions_explicit_priority_and_requested_owner_decision():
    r = recommendation_result()
    assert all(x.status == "draft" and x.priority is None for x in r.recommendations)
    priority = priority_for(r)
    result = DecisionSupportService().evaluate(r.context, replace(r.submission, prioritization=priority, requested_decision=owner_request(priority)))
    assert [r.priority for r in result.recommendations] == [1, 2]
    assert all(r.status == "reviewed" for r in result.recommendations)
    assert result.submission.requested_decision.decision_status == "requested"
    assert not result.academic_readiness.actual_investigation_ready
    assert decision_support_to_dict(result)["requested_decision"]["decision_status"] == "requested"


def test_priority_and_request_reject_duplicate_missing_or_changed_references():
    r = recommendation_result()
    p = priority_for(r)
    with pytest.raises(ValueError):
        replace(p, assignments=(p.assignments[0], replace(p.assignments[1], priority=1)))
    with pytest.raises(ValueError):
        replace(p.assignments[0], rationale=" ")
    with pytest.raises(ValueError):
        DecisionSupportService().evaluate(r.context, replace(r.submission, prioritization=replace(p,
            assignments=(replace(p.assignments[0], recommendation_binding="0"*64), p.assignments[1]))))
    for bad in (replace(owner_request(p), recommendation_ids=("REC-999",)),
                replace(owner_request(p), prioritization_binding="0"*64),
                replace(owner_request(p), recommendation_ids=("REC-002",))):
        with pytest.raises(ValueError):
            DecisionSupportService().evaluate(r.context, replace(r.submission, prioritization=p, requested_decision=bad))


def test_no_recommendation_from_pending_entry_and_no_duplicate_actions():
    r = accepted()
    rec = recommendation(r.accepted_swot_entries[0])
    with pytest.raises(ValueError):
        DecisionSupportService().evaluate(r.context, replace(r.submission, classification_reviews=(), recommendations=(rec,)))
    with pytest.raises(ValueError, match="duplicate action"):
        DecisionSupportService().evaluate(r.context, replace(r.submission, recommendations=(rec, replace(rec, recommendation_id="REC-002"))))


def test_strict_operator_roundtrip_types_and_output_privacy():
    r = recommendation_result()
    p = priority_for(r)
    sub = replace(r.submission, prioritization=p, requested_decision=owner_request(p))
    doc = decision_submission_to_dict(sub)
    assert decision_submission_from_dict(json.loads(json.dumps(doc))) == sub
    for change in ({"schema_version": 2}, {"schema_version": True}, {"extra": "bad"}):
        with pytest.raises((ValueError, TypeError)):
            decision_submission_from_dict(doc | change)
    view = decision_support_to_dict(DecisionSupportService().evaluate(r.context, sub))
    text = json.dumps(view, allow_nan=False)
    assert "preserved_path" not in text and '"message"' not in text


def test_policy_fixture_is_explicit_versioned_and_strict():
    doc = json.loads((FIXTURES / "synthetic_decision_policies.json").read_text())
    ps = policies_from_dict(doc)
    assert len(ps) == 4 and all(p.authority is CriterionAuthority.DEMONSTRATION for p in ps)
    with pytest.raises(ValueError):
        policies_from_dict(doc | {"schema_version": 9})


def test_resource_limits_and_programming_errors_propagate(monkeypatch):
    c = ds_context()
    with pytest.raises(ValueError):
        DecisionSubmission(c.binding, factor_requests=(request(c),)*2001)
    def broken(*args, **kwargs):
        raise RuntimeError("synthetic programming defect")
    monkeypatch.setattr(DecisionSupportService, "_propose", broken)
    with pytest.raises(RuntimeError, match="programming defect"):
        DecisionSupportService().evaluate(c, DecisionSubmission(c.binding, factor_requests=(request(c),)))


@pytest.mark.parametrize("field,value", [("reviewer_id", ""), ("confidence_rationale", " "),
    ("reviewed_at", datetime(2026, 2, 1)), ("review_origin", "submitted_human"), ("confidence", "high")])
def test_invalid_reviewer_metadata(field, value):
    with pytest.raises((ValueError, TypeError)):
        reviewer(**{field: value})


def test_rejected_proposal_cannot_supply_conclusion_and_stale_revision_cannot_supply_action():
    r = accepted()
    e = r.accepted_swot_entries[0]
    conclusion = ResearchConclusion("CON-001", "RQ-AUTH", "Synthetic human statement", (), (entry_reference(e),), reviewer(), "Synthetic reason")
    original = r.submission.classification_reviews[0]
    rejected = replace(original, disposition=ReviewDisposition.REJECTED, accepted_category=None)
    with pytest.raises(ValueError):
        DecisionSupportService().evaluate(r.context, replace(r.submission, classification_reviews=(rejected,), conclusions=(conclusion,)))
    revised = replace(original, review_id="SWREV-002", supersedes=original.review_id, decision_rationale="Revised explicit acceptance")
    with pytest.raises(ValueError):
        DecisionSupportService().evaluate(r.context, replace(r.submission, classification_reviews=(original, revised), recommendations=(recommendation(e),)))


def test_low_upstream_confidence_cannot_be_upgraded_by_classification():
    c = context_for()
    t = c.review_targets[0]
    v = ValidationService().review(c, ReviewSubmission((selection(t),), (decision(t, confidence=Confidence.LOW),)))
    ds = ds_context(v)
    sub = DecisionSubmission(ds.binding, factor_requests=(request(ds),))
    p = DecisionSupportService().evaluate(ds, sub).classification_proposals[0]
    result = DecisionSupportService().evaluate(ds, replace(sub, classification_reviews=(swot_review(p, reviewer=reviewer(confidence=Confidence.HIGH)),)))
    assert result.accepted_swot_entries[0].confidence is Confidence.LOW


def test_complete_readiness_branch_uses_constructed_unit_inputs_not_actual_human_activity():
    # Exercise the submitted/controlled enum branches with fictional unit data.
    # This is not the academic demonstration and is not evidence of real reviews.
    primary, independent = [], []
    for i, value in enumerate((False, False, True, True), 1):
        for source, dest in (("E9501", primary), ("E9502", independent)):
            r = config_record(source, number=i, value=value)
            dest.append(replace(r, meta=replace(r.meta, asset_id=f"SYNTH-UNIT-{i}", origin=EvidenceOrigin.CONTROLLED)))
    vc = context_for(tuple(primary), tuple(independent), policy=criterion(authority=CriterionAuthority.SUPERVISOR, authority_reference="FICTIONAL-UNIT-POLICY"))
    selections = tuple(selection(t, independent=f"E9502-A001-R{i:04d}", name=f"CMP-{i:03d}") for i, t in enumerate(vc.review_targets, 1))
    decisions = tuple(decision(t, (s.comparison_id,), validation_id=f"VAL-{i:03d}", review_origin=ReviewOrigin.SUBMITTED)
                      for i, (t, s) in enumerate(zip(vc.review_targets, selections), 1))
    v = ValidationService().review(vc, ReviewSubmission(selections, decisions))
    assert v.summary.actual_significant_validations == 4
    claims = tuple(replace(external_claim(i), meta=replace(external_claim(i).meta, origin=EvidenceOrigin.EXTERNAL, asset_id=None)) for i in range(1, 5))
    boundary = SystemBoundary("SYNTH-INV", "Fictional unit Linux lab", "Constructed testing context only", tuple(f"SYNTH-UNIT-{i}" for i in range(1,5)), ("ssh",), False)
    policies = tuple(policy(c, authority=CriterionAuthority.SUPERVISOR) for c in SWOTCategory)
    service = DecisionSupportService()
    ctx = service.prepare(v, boundary, policies, external_evidence=batch(claims))
    human_enum = reviewer(review_origin=ReviewOrigin.SUBMITTED)
    requests = tuple(request(ctx, proposal_id=f"PROP-{i:03d}", category=SWOTCategory.STRENGTH if i<=2 else SWOTCategory.WEAKNESS,
                            finding_ids=(f"F-{i:03d}",)) for i in range(1,5))
    extreviews = tuple(publication_review(ctx, review_id=f"EXT-{i:03d}", claim_record_id=c.meta.record_id, claim_binding=claim_binding(c),
        reviewer=human_enum, factor_category=SWOTCategory.OPPORTUNITY if i<=2 else SWOTCategory.THREAT,
        affected_asset_id=f"SYNTH-UNIT-{i}", related_finding_ids=(f"F-{i:03d}",)) for i,c in enumerate(claims,1))
    requests += tuple(request(ctx, proposal_id=f"PROP-{i+4:03d}", category=r.factor_category, finding_ids=(f"F-{i:03d}",),
                              claim_record_id=r.claim_record_id) for i,r in enumerate(extreviews,1))
    sub = DecisionSubmission(ctx.binding, external_reviews=extreviews, factor_requests=requests)
    first = service.evaluate(ctx,sub)
    sub = replace(sub,classification_reviews=tuple(swot_review(p,review_id=f"SWREV-{i:03d}",reviewer=human_enum) for i,p in enumerate(first.classification_proposals,1)))
    matrix = service.evaluate(ctx,sub)
    assert all(q.actual_accepted==2 for q in matrix.completeness_summary)
    es = matrix.accepted_swot_entries
    conclusions = tuple(ResearchConclusion(f"CON-{i:03d}","RQ-AUTH",f"Fictional unit conclusion {i}",(),(entry_reference(e),),human_enum,"Unit reference check only") for i,e in enumerate(es[:3],1))
    recs = (recommendation(es[0],reviewer=human_enum), recommendation(es[1],recommendation_id="REC-002", reviewer=human_enum,
        action_description="Fictional second distinct control verification action"))
    sub = replace(sub, conclusions=conclusions,recommendations=recs)
    draft = service.evaluate(ctx,sub)
    pri = replace(priority_for(draft),reviewer=human_enum)
    owner = replace(owner_request(pri),reviewer=human_enum)
    complete = service.evaluate(ctx,replace(sub,prioritization=pri,requested_decision=owner))
    assert complete.academic_readiness.actual_investigation_ready
    assert not service.evaluate(ctx,replace(complete.submission,conclusions=conclusions[:2])).academic_readiness.actual_investigation_ready
    reduced = service.evaluate(ctx,replace(complete.submission,classification_reviews=complete.submission.classification_reviews[:-1]))
    assert not reduced.academic_readiness.actual_investigation_ready
    assert next(q for q in reduced.completeness_summary if q.category is SWOTCategory.THREAT).actual_accepted == 1


def complete_pipeline(tmp_path):
    validation = pipeline_review(pipeline_context(tmp_path))
    path = (FIXTURES / "synthetic_swot_claims.json").resolve()
    before = path.read_bytes()
    source = EvidenceSource("E9611", "Fabricated external SWOT publications", SourceSchema.EXTERNAL_CLAIMS.value,
                            str(path), EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL,
                            limitations=("Fabricated sources, claims and reviews; no actual publication",))
    registry = SourceRegistry((source,))
    store = PreservationService(tmp_path / "external-preserved", registry)
    acquired = AcquisitionService(registry).acquire(source.source_id)
    assert not acquired.failures
    saved = store.preserve_batch(acquired)
    assert not saved.failures
    artifact, = saved.artifacts
    assert store.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
    external = NormalizationService(store).normalize(NormalizationSpec(artifact.artifact_id, SourceSchema.EXTERNAL_CLAIMS))
    assert len(external.records) == 2 and not external.failures and not external.issues
    assert (store.root / artifact.preserved_path).read_bytes() == path.read_bytes() == before
    boundary = SystemBoundary(validation.context.investigation_id, "Synthetic Linux authentication laboratory",
        "Only the fabricated authentication service and controls, not Cerbi or the development team",
        ("SYNTH-ACTIVE", "SYNTH-PASSWORD-ENABLED", "SYNTH-CONFLICT", "SYNTH-ANALYTICS-01"), ("ssh",), True)
    policies = policies_from_dict(json.loads((FIXTURES / "synthetic_decision_policies.json").read_text()))
    service = DecisionSupportService()
    context = service.prepare(validation, boundary, policies, external_evidence=external)
    fs = {f.target.asset_id:f for f in validation.validated_findings}
    strength, weakness = fs["SYNTH-ACTIVE"], fs["SYNTH-PASSWORD-ENABLED"]
    claims = context.claims
    ext1 = publication_review(context, claim_record_id=claims[0].meta.record_id, claim_binding=claim_binding(claims[0]),
        affected_asset_id="SYNTH-PASSWORD-ENABLED", related_finding_ids=(weakness.finding_id,))
    ext2 = publication_review(context, review_id="EXT-002", claim_record_id=claims[1].meta.record_id, claim_binding=claim_binding(claims[1]),
        factor_category=SWOTCategory.THREAT, affected_asset_id="SYNTH-PASSWORD-ENABLED", related_finding_ids=(weakness.finding_id,),
        applicability=ClaimApplicability.CONDITIONAL, scenario="Only if this synthetic SSH service becomes remotely exposed; current exposure is unverified")
    unresolved = next(t for t in validation.context.review_targets if t.asset_id == "SYNTH-CONFLICT" and t.reference.observation_id == "OBS-CFG-003")
    requests = (
        request(context, proposal_id="PROP-001", finding_ids=(strength.finding_id,)),
        request(context, proposal_id="PROP-002", category=SWOTCategory.WEAKNESS, finding_ids=(weakness.finding_id,)),
        request(context, proposal_id="PROP-003", category=SWOTCategory.OPPORTUNITY, finding_ids=(weakness.finding_id,), claim_record_id=claims[0].meta.record_id),
        request(context, proposal_id="PROP-004", category=SWOTCategory.THREAT, finding_ids=(weakness.finding_id,), claim_record_id=claims[1].meta.record_id),
        request(context, proposal_id="PROP-005", category=SWOTCategory.WEAKNESS, finding_ids=(), observation_reference=unresolved.reference),
    )
    submission = DecisionSubmission(context.binding, external_reviews=(ext1, ext2), factor_requests=requests)
    proposals = service.evaluate(context, submission).classification_proposals
    reviews = tuple(swot_review(p, review_id=f"SWREV-{i:03d}") if p.eligible else swot_review(p, review_id=f"SWREV-{i:03d}",
        disposition=ReviewDisposition.INCONCLUSIVE, accepted_category=None,
        missing_evidence=("Resolve contradictory configuration with independent evidence before factual SWOT classification",))
        for i, p in enumerate(proposals, 1))
    submission = replace(submission, classification_reviews=reviews)
    result = service.evaluate(context, submission)
    entries = {e.category:e for e in result.accepted_swot_entries}
    conclusions = (
        ResearchConclusion("CON-001", "RQ-AUTH", "Synthetic evidence supports the specific protective authentication condition under demonstration policy",
            (), (entry_reference(entries[SWOTCategory.STRENGTH]),), reviewer(), "Simulated narrow interpretation of the accepted strength"),
        ResearchConclusion("CON-002", "RQ-AUTH", "Synthetic password-enabled condition differs from the demonstration policy; exploitability is not established",
            (), (entry_reference(entries[SWOTCategory.WEAKNESS]),), reviewer(), "Simulated narrow interpretation of the accepted mismatch"),
        ResearchConclusion("CON-003", "RQ-AUTH", "Fabricated guidance and conditional threat illustrate additional review inputs, not actual publications or incidents",
            (), (entry_reference(entries[SWOTCategory.OPPORTUNITY]), entry_reference(entries[SWOTCategory.THREAT])), reviewer(),
            "Simulated external-factor interpretation with explicit exposure limitations"),
    )
    rec1 = recommendation(entries[SWOTCategory.WEAKNESS], title="Synthetic applicable authentication-policy change proposal",
        action_description="Request authorization to trial the approved alternative authentication setting on the synthetic password-enabled asset",
        expected_risk_impact=QualitativeLevel.HIGH, impact_rationale="Expected reduction of the policy-identified password exposure, not measured risk reduction",
        implementation_effort=QualitativeLevel.MEDIUM, effort_rationale="Access continuity, rollback and independent verification require planning",
        success_target="Independent effective password_authentication=false with intended service and approved alternative still verified")
    rec2 = recommendation(entries[SWOTCategory.OPPORTUNITY], recommendation_id="REC-002", title="Synthetic guidance applicability exercise",
        action_description="Request a controlled evaluation of the hypothetical external guidance against the reviewed synthetic control",
        success_metric="Reviewed applicability and independently verified exercise result",
        success_target="Documented exercise meets its approved acceptance conditions with limitations recorded")
    submission = replace(submission, conclusions=conclusions, recommendations=(rec1, rec2))
    result = service.evaluate(context, submission)
    priority = priority_for(result)
    submission = replace(submission, prioritization=priority, requested_decision=owner_request(priority))
    result = service.evaluate(context, submission)
    assert result == service.evaluate(context, result.submission)
    return result


def test_complete_source_to_swot_demonstration(tmp_path, capsys):
    r = complete_pipeline(tmp_path)
    assert {e.category for e in r.accepted_swot_entries} == set(SWOTCategory)
    assert len(r.classification_proposals) == 5 and len(r.accepted_swot_entries) == 4
    assert all(e.demonstration_only for e in r.accepted_swot_entries)
    assert len(r.research_conclusions) == 3 and [x.priority for x in r.recommendations] == [1, 2]
    assert not r.academic_readiness.actual_investigation_ready
    assert decision_submission_from_dict(json.loads(json.dumps(decision_submission_to_dict(r.submission)))) == r.submission
    view = decision_support_to_dict(r)
    summary = {"investigation_id":r.context.boundary.investigation_id,
        "validation_findings":view["validated_finding_references"],
        "external_records":[c.meta.record_id for c in r.context.claims],
        "external_claim_ids":[c.claim_id for c in r.context.claims],
        "external_review_ids":list(r.effective_external_review_ids),
        "proposals":[{"id":p.proposal_id,"category":p.category.value,"eligible":p.eligible,"evidence":[m.record_id for m in p.evidence_references]} for p in r.classification_proposals],
        "reviews":list(r.effective_classification_review_ids),
        "entries":[{"id":e.entry_id,"proposal":e.proposal.proposal_id,"review":e.review_id,"category":e.category.value,"demo":e.demonstration_only} for e in r.accepted_swot_entries],
        "recommendations":[{"id":x.submission.recommendation_id,"priority":x.priority,"status":x.status,"owner":x.submission.responsible_owner,"verify_date":str(x.submission.verification_date)} for x in r.recommendations],
        "requested_decision_id":r.submission.requested_decision.decision_id,"requested_status":r.submission.requested_decision.decision_status,
        "academic_readiness":view["academic_readiness"],"evidence_gaps":view["evidence_gaps"],"limitations":view["inherited_limitations"]}
    with capsys.disabled():
        print("DEV09_DEMO="+json.dumps(summary,sort_keys=True))
