"""Small schema-1 decision input and output dictionaries for future CLI integration."""

from cerbi.validation.models import plain
from cerbi.validation.serialization import input_document

from .models import ClassificationPolicy, DecisionSubmission, DecisionSupportResult


def policies_from_dict(value: dict) -> tuple[ClassificationPolicy, ...]:
    """Explicit policy catalogue input, with the same strict schema-1 envelope."""
    result = input_document(tuple[ClassificationPolicy, ...], value)
    if len(result) > 100 or len({p.policy_id for p in result}) != len(result):
        raise ValueError("policy catalogue must contain at most 100 unique policy IDs")
    return result


def decision_submission_to_dict(value: DecisionSubmission) -> dict:
    if not isinstance(value, DecisionSubmission):
        raise TypeError("DecisionSubmission required")
    return {"schema_version": 1, "submission": plain(value)}


def decision_submission_from_dict(value: dict) -> DecisionSubmission:
    return input_document(DecisionSubmission, value)


def decision_support_to_dict(value: DecisionSupportResult) -> dict:
    """Reference-oriented output; raw normalized internal payloads are not copied."""
    if not isinstance(value, DecisionSupportResult):
        raise TypeError("DecisionSupportResult required")
    entries = []
    for e in value.accepted_swot_entries:
        encoded = plain(e)
        encoded.pop("proposal")
        encoded.update(proposal_id=e.proposal.proposal_id, proposal_binding=e.proposal.binding,
                       policy_id=e.proposal.policy_id, policy_version=e.proposal.policy_version,
                       factor_statement=e.proposal.factor_statement,
                       evidence_references=plain(e.proposal.evidence_references),
                       finding_ids=list(e.proposal.finding_ids), claim_record_ids=list(e.proposal.claim_record_ids))
        entries.append(encoded)
    request = plain(value.submission.requested_decision)
    if request is not None:
        request["decision_status"] = "requested"
    return {
        "schema_version": 1, "boundary": plain(value.context.boundary), "context_binding": value.context.binding,
        "policies": plain(value.context.policies), "external_claims": plain(value.context.claims),
        "external_reviews": plain(value.submission.external_reviews),
        "effective_external_review_ids": list(value.effective_external_review_ids),
        "validated_finding_references": [{"finding_id": f.finding_id, "validation_id": f.validation_id,
            "observation_reference": plain(f.observation_reference), "snapshot": f.target.snapshot,
            "demonstration_only": f.demonstration_only} for f in value.context.validation.validated_findings],
        "classification_proposals": plain(value.classification_proposals),
        "classification_reviews": plain(value.submission.classification_reviews),
        "effective_classification_review_ids": list(value.effective_classification_review_ids),
        "accepted_swot_entries": entries, "evidence_gaps": list(value.evidence_gaps),
        "research_conclusions": plain(value.research_conclusions), "recommendations": plain(value.recommendations),
        "prioritization": plain(value.submission.prioritization), "requested_decision": request,
        "completeness_summary": plain(value.completeness_summary), "academic_readiness": plain(value.academic_readiness),
        "inherited_limitations": list(value.inherited_limitations), "processing_status": value.processing_status,
    }
