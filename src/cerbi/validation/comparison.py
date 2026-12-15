"""Selected-pair comparison assistance, never a human validation decision."""

from datetime import timedelta

from cerbi.models import EvidenceArtifact, EvidenceOrigin
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, LaboratoryReference, Outcome,
    ReferenceBasis, ValueScope,
)

from .models import ComparisonOutcome, ComparisonSelection, EvidenceComparison, ValidationContext


def compare_pair(selection: ComparisonSelection, primary: object, independent: object,
                 artifacts: dict[str, EvidenceArtifact], context: ValidationContext,
                 *, ambiguous: bool = False) -> EvidenceComparison:
    """Signed delta is independent time minus primary time, in exact microseconds."""
    reasons = []
    insufficient = False
    incompatible = False
    a, b = primary.meta, independent.meta
    delta = None
    if not all((a.asset_id, b.asset_id, a.service, b.service)):
        insufficient = True
        reasons.append("missing_asset_or_service")
    elif (a.asset_id, a.service) != (b.asset_id, b.service):
        incompatible = True
        reasons.append("different_asset_or_service")
    if a.origin is EvidenceOrigin.EXTERNAL or b.origin is EvidenceOrigin.EXTERNAL:
        incompatible = True
        reasons.append("external_assertion_cannot_confirm_internal_fact")
    elif a.origin != b.origin:
        if EvidenceOrigin.SYNTHETIC in (a.origin, b.origin):
            incompatible = True
            reasons.append("synthetic_actual_origin_mismatch")
        elif selection.origin_rationale is None:
            insufficient = True
            reasons.append("cross_origin_justification_required")
        else:
            reasons.append("cross_origin_compatibility_is_reviewer_asserted")
    if a.timestamp is None or b.timestamp is None:
        insufficient = True
        reasons.append("unknown_timestamp")
    else:
        difference = b.timestamp - a.timestamp
        delta = (difference.days * 86400 + difference.seconds) * 1000000 + difference.microseconds
        if abs(difference) > (selection.tolerance or timedelta(0)):
            incompatible = True
            reasons.append("outside_comparison_window_possible_historical_change")
        elif difference:
            reasons.append("nonzero_time_difference")
            if selection.temporal_rationale is None:
                insufficient = True
                reasons.append("temporal_justification_required")
        if context.interval and any(not context.interval[0] <= t <= context.interval[1] for t in (a.timestamp, b.timestamp)):
            reasons.append("outside_investigation_interval")
            if selection.temporal_rationale is None:
                insufficient = True
    if isinstance(primary, AuthenticationEvent) and isinstance(independent, LaboratoryReference):
        if not primary.username or not independent.username:
            insufficient = True
            reasons.append("unknown_username")
        elif primary.username != independent.username:
            incompatible = True
            reasons.append("different_username")
        if Outcome.UNKNOWN in (primary.outcome, independent.outcome):
            insufficient = True
            reasons.append("unknown_outcome")
        elif primary.outcome is not independent.outcome:
            incompatible = True
            reasons.append("outcome_disagreement")
        if independent.basis is not ReferenceBasis.OBSERVED:
            insufficient = True
            reasons.append("expected_reference_is_not_observed_corroboration")
        reasons.append("reference_has_no_source_address_field_review_exercise_context")
    elif isinstance(primary, ConfigurationObservation) and isinstance(independent, ConfigurationObservation):
        if primary.control_id != independent.control_id:
            incompatible = True
            reasons.append("different_control")
        if ValueScope.UNKNOWN in (primary.value_scope, independent.value_scope):
            insufficient = True
            reasons.append("unknown_value_scope")
        elif primary.value_scope is not independent.value_scope:
            incompatible = True
            reasons.append("different_value_scope")
        if primary.observed_value is None or independent.observed_value is None:
            insufficient = True
            reasons.append("unknown_value")
        elif type(primary.observed_value) is not type(independent.observed_value):
            incompatible = True
            reasons.append("value_type_disagreement")
        elif primary.observed_value != independent.observed_value:
            incompatible = True
            reasons.append("value_disagreement")
    else:
        raise ValueError("selected evidence types do not support this comparison")
    if a.artifact_id == b.artifact_id or artifacts[a.artifact_id].sha256 == artifacts[b.artifact_id].sha256:
        insufficient = True
        reasons.append("same_artifact_or_exact_duplicate_export")
    if not selection.independent:
        insufficient = True
        reasons.append("additional_evidence_not_asserted_independent")
    if ambiguous:
        reasons.append("ambiguous_reference_assignment")
    outcome = (ComparisonOutcome.AMBIGUOUS if ambiguous else
               ComparisonOutcome.INCOMPATIBLE if incompatible else
               ComparisonOutcome.INSUFFICIENT if insufficient else ComparisonOutcome.COMPATIBLE)
    return EvidenceComparison(selection, outcome, delta, tuple(reasons), outcome is ComparisonOutcome.COMPATIBLE)
