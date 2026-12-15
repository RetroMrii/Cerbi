"""Synthetic criterion semantics, provenance, integration and regression guards."""

import json
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from cerbi.acquisition import AcquisitionService, SourceRegistry
from cerbi.analytics import (
    AnalysisStatus, AnalyticsLimitError, AnalyticsLimits, ApplicabilityCondition,
    ApplicabilityOutcome, AssessmentOutcome, AssessmentTarget, AuthenticationAnalytics,
    ComparisonOperator, ConfigurationAnalytics, ConfigurationLimits, ControlCriterion,
    CriterionAuthority, ObservationCategory, configuration_to_dict, demonstration_criteria,
    observation_identity,
)
from cerbi.analytics.criteria import compare_value
from cerbi.models import AcquisitionMethod, EvidenceOrigin, EvidenceSource
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, EventType, ExternalClaim,
    LaboratoryReference, NormalizationBatch, NormalizationFailure, NormalizationIssue,
    NormalizationResult, NormalizationService, NormalizationSpec, Outcome,
    RecordCategory, RecordMetadata, ReferenceBasis, SourceSchema, ValueScope,
)
from cerbi.preservation import IntegrityStatus, PreservationService

STAMP = datetime(2026, 2, 1, tzinfo=UTC)
FIXTURES = Path(__file__).parent / "fixtures"
TARGET = AssessmentTarget("SYNTH-LAB-01", "ssh", EvidenceOrigin.SYNTHETIC)


def record(index=1, value=False, *, control="password_authentication", scope=ValueScope.EFFECTIVE,
           stamp=STAMP, asset="SYNTH-LAB-01", service="ssh", origin=EvidenceOrigin.SYNTHETIC,
           source="E9400", artifact="A001"):
    aid = f"{source}-{artifact}"
    meta = RecordMetadata(f"{aid}-R{index:04d}", source, aid, f"line:{index}", origin,
                          RecordCategory.CONFIGURATION, asset, service, stamp)
    return ConfigurationObservation(meta, control, value, scope, "PRIVATE SYNTHETIC CONTEXT")


def criterion(**kwargs):
    values = dict(criterion_id="DEMO-TEST", criterion_version="1", control_id="password_authentication",
                  service="ssh", title="Synthetic criterion", description="Synthetic exact equality",
                  expected_value=False, acceptable_scopes=(ValueScope.EFFECTIVE,), rationale="Synthetic test only",
                  authority=CriterionAuthority.DEMONSTRATION)
    return ControlCriterion(**(values | kwargs))


def context(records=(), *, issues=(), failures=(), not_attempted=()):
    grouped = {}
    for item in records:
        grouped.setdefault(item.meta.artifact_id, []).append(item)
    for item in issues + failures:
        grouped.setdefault(item.artifact_id, [])
    if not grouped:
        grouped["E9400-A001"] = []
    return NormalizationBatch(tuple(NormalizationResult(aid, tuple(items),
                              tuple(i for i in issues if i.artifact_id == aid),
                              tuple(f for f in failures if f.artifact_id == aid))
                              for aid, items in grouped.items()), not_attempted)


def analyze(records=(), *, criteria=None, targets=None, reference_time=None, **kwargs):
    return ConfigurationAnalytics((criterion(),) if criteria is None else criteria).analyze(
        context(records, **kwargs), targets=targets, reference_time=reference_time)


def only(result):
    assessment, = result.assessments
    return assessment


@pytest.mark.parametrize("changes", [
    {"criterion_id": "bad id"}, {"criterion_id": ""}, {"criterion_version": "0"},
    {"criterion_version": 1}, {"control_id": "Invalid Control"}, {"control_id": ""},
    {"comparison_operator": "equals"}, {"comparison_operator": "eval"},
    {"expected_value": None}, {"expected_value": []}, {"expected_value": ""},
    {"expected_value": float("nan")}, {"expected_value": float("inf")},
    {"acceptable_scopes": ()}, {"acceptable_scopes": [ValueScope.EFFECTIVE]},
    {"acceptable_scopes": ("effective",)}, {"acceptable_scopes": (ValueScope.UNKNOWN,)},
    {"acceptable_scopes": (ValueScope.EFFECTIVE, ValueScope.EFFECTIVE)},
    {"applicability": []}, {"applicability": ("service_active",)},
    {"applicability": (ApplicabilityCondition("password_authentication", True),)},
    {"authority": "demonstration"}, {"authority": CriterionAuthority.EXTERNAL},
    {"authority": CriterionAuthority.SUPERVISOR}, {"rationale": " "}, {"service": None},
    {"require_timestamp": 1}, {"max_evidence_age": 10}, {"max_evidence_age": timedelta(0)},
    {"limitations": []},
])
def test_invalid_criteria(changes):
    with pytest.raises((TypeError, ValueError)):
        criterion(**changes)


def test_criterion_identity_applicability_and_immutability():
    policy = criterion()
    with pytest.raises(FrozenInstanceError):
        policy.expected_value = True
    assert policy.comparison_operator is ComparisonOperator.EQUALS
    assert policy.authority is CriterionAuthority.DEMONSTRATION
    assert not hasattr(policy, "__dict__")
    with pytest.raises(ValueError):
        ConfigurationAnalytics((policy, replace(policy, criterion_version="2")))
    with pytest.raises(ValueError):
        criterion(applicability=(ApplicabilityCondition("service_active", True),) * 2)
    with pytest.raises(ValueError):
        criterion(applicability=tuple(ApplicabilityCondition(f"control_{i}", True) for i in range(9)))


@pytest.mark.parametrize("changes", [{"control_id": "bad id"}, {"expected_value": None}, {"acceptable_scopes": (ValueScope.UNKNOWN,)}])
def test_invalid_applicability_conditions(changes):
    with pytest.raises((TypeError, ValueError)):
        ApplicabilityCondition(**({"control_id": "service_active", "expected_value": True} | changes))


@pytest.mark.parametrize("observed,expected,outcome", [
    (False, False, AssessmentOutcome.SATISFIED), (True, False, AssessmentOutcome.NOT_SATISFIED),
    ("prohibit-password", "prohibit-password", AssessmentOutcome.SATISFIED),
    ("NO", "no", AssessmentOutcome.NOT_SATISFIED), (0, 0, AssessmentOutcome.SATISFIED),
    (1, 0, AssessmentOutcome.NOT_SATISFIED), (0.0, 0.0, AssessmentOutcome.SATISFIED),
    (False, 0, AssessmentOutcome.UNKNOWN), (0, False, AssessmentOutcome.UNKNOWN),
    (True, 1, AssessmentOutcome.UNKNOWN), (1, True, AssessmentOutcome.UNKNOWN),
    (1.0, 1, AssessmentOutcome.UNKNOWN), ("false", False, AssessmentOutcome.UNKNOWN),
    (None, False, AssessmentOutcome.UNKNOWN),
])
def test_exact_typed_comparison(observed, expected, outcome):
    assessment = only(analyze((record(value=observed),), criteria=(criterion(expected_value=expected),)))
    assert assessment.outcome is outcome
    assert assessment.observed_values == (observed,)
    assert assessment.criterion.expected_value is expected or assessment.criterion.expected_value == expected


def test_comparator_rejects_unsupported_or_nonfinite_combinations():
    assert compare_value([], False, ComparisonOperator.EQUALS) is None
    assert compare_value(float("nan"), 1.0, ComparisonOperator.EQUALS) is None
    with pytest.raises(TypeError):
        compare_value(False, False, "not_equals")
    with pytest.raises(ValueError):
        compare_value(1, float("inf"), ComparisonOperator.EQUALS)


@pytest.mark.parametrize("scope,acceptable,outcome", [
    (ValueScope.EFFECTIVE, (ValueScope.EFFECTIVE,), AssessmentOutcome.SATISFIED),
    (ValueScope.CONFIGURED, (ValueScope.EFFECTIVE,), AssessmentOutcome.UNKNOWN),
    (ValueScope.REPORTED, (ValueScope.EFFECTIVE,), AssessmentOutcome.UNKNOWN),
    (ValueScope.UNKNOWN, (ValueScope.EFFECTIVE,), AssessmentOutcome.UNKNOWN),
    (ValueScope.CONFIGURED, (ValueScope.CONFIGURED,), AssessmentOutcome.SATISFIED),
    (ValueScope.REPORTED, (ValueScope.REPORTED,), AssessmentOutcome.SATISFIED),
])
def test_value_scope_never_promoted(scope, acceptable, outcome):
    assessment = only(analyze((record(scope=scope),), criteria=(criterion(acceptable_scopes=acceptable),)))
    assert assessment.outcome is outcome and assessment.value_scope is scope
    if scope is ValueScope.REPORTED:
        assert any("Reported state" in limitation for limitation in assessment.limitations)


def test_configured_effective_discrepancy_produces_separate_assessments():
    records = (record(1, True, scope=ValueScope.CONFIGURED), record(2, False))
    result = analyze(records, criteria=(criterion(acceptable_scopes=(ValueScope.CONFIGURED, ValueScope.EFFECTIVE)),))
    assert [(a.value_scope, a.outcome) for a in result.assessments] == [
        (ValueScope.CONFIGURED, AssessmentOutcome.NOT_SATISFIED), (ValueScope.EFFECTIVE, AssessmentOutcome.SATISFIED)]
    assert not any(a.outcome is AssessmentOutcome.CONFLICTING for a in result.assessments)


@pytest.mark.parametrize("value,expected", [(True, ApplicabilityOutcome.APPLICABLE), (False, ApplicabilityOutcome.NOT_APPLICABLE), (None, ApplicabilityOutcome.UNKNOWN)])
def test_applicability_separate_from_satisfaction(value, expected):
    policy = criterion(applicability=(ApplicabilityCondition("service_active", True),))
    result = analyze((record(), record(2, value, control="service_active")), criteria=(policy,))
    assessment = only(result)
    assert assessment.applicability_outcome is expected
    assert len(assessment.supporting_record_ids) == 2
    assert assessment.applicability_evaluations[0].supporting_record_ids == ("E9400-A001-R0002",)
    assert result.unassessed_records[0].reason == "applicability_only_no_control_criterion"
    if expected is ApplicabilityOutcome.NOT_APPLICABLE:
        assert assessment.outcome is AssessmentOutcome.NOT_APPLICABLE
    elif expected is ApplicabilityOutcome.UNKNOWN:
        assert assessment.outcome is AssessmentOutcome.UNKNOWN


def test_missing_applicability_is_not_proof_of_nonapplicability_or_service_intention():
    unused = next(c for c in demonstration_criteria() if c.criterion_id == "DEMO-SSH-UNUSED")
    for control in ("service_active", "service_installed"):
        assessment = only(analyze((record(value=False, control=control),), criteria=(unused,)))
        assert assessment.outcome is AssessmentOutcome.UNKNOWN
        assert assessment.applicability_outcome is ApplicabilityOutcome.UNKNOWN


def test_explicit_unused_policy_and_active_alternative_policy():
    policies = demonstration_criteria()
    unused = next(c for c in policies if c.criterion_id == "DEMO-SSH-UNUSED")
    password = next(c for c in policies if c.criterion_id == "DEMO-SSH-PASSWORD")
    records = (record(1, False, control="service_active"),
               record(2, False, control="service_intended", scope=ValueScope.REPORTED))
    assert only(analyze(records, criteria=(unused,))).outcome is AssessmentOutcome.SATISFIED
    active = (record(), record(2, True, control="service_active"),
              record(3, True, control="service_intended", scope=ValueScope.REPORTED),
              record(4, True, control="alternative_authentication_approved", scope=ValueScope.REPORTED))
    assert only(analyze(active, criteria=(password,))).outcome is AssessmentOutcome.SATISFIED
    assert only(analyze(active, criteria=(unused,))).outcome is AssessmentOutcome.NOT_APPLICABLE


def test_conflicting_applicability_and_precedence_over_false_condition():
    policy = criterion(applicability=(ApplicabilityCondition("service_active", True), ApplicabilityCondition("intended", True)))
    records = (record(), record(2, True, control="service_active"), record(3, False, control="service_active"), record(4, False, control="intended"))
    assessment = only(analyze(records, criteria=(policy,)))
    assert assessment.outcome is AssessmentOutcome.CONFLICTING
    assert assessment.applicability_outcome is ApplicabilityOutcome.CONFLICTING
    assert len(assessment.supporting_records) == 4


def test_missing_applicability_dominates_another_false_condition():
    policy = criterion(applicability=(ApplicabilityCondition("service_active", True), ApplicabilityCondition("intended", True)))
    assessment = only(analyze((record(), record(2, False, control="service_active")), criteria=(policy,)))
    assert assessment.outcome is AssessmentOutcome.UNKNOWN


def test_false_applicability_precedes_missing_target_control():
    policy = criterion(applicability=(ApplicabilityCondition("service_active", True),))
    result = analyze((record(value=False, control="service_active"),), criteria=(policy,))
    assessment = only(result)
    assert assessment.outcome is AssessmentOutcome.NOT_APPLICABLE
    assert not assessment.control_record_ids and len(assessment.supporting_records) == 1
    assert result.summaries[0].missing_control_assessments == 1


def test_unknown_alongside_known_value_is_not_silently_discarded():
    assessment = only(analyze((record(), record(2, None))))
    assert assessment.outcome is AssessmentOutcome.UNKNOWN
    assert assessment.reason_code == "unknown_value" and len(assessment.supporting_record_ids) == 2


def test_machine_applicability_values_retained_but_unrelated_values_omitted():
    policy = criterion(applicability=(ApplicabilityCondition("service_active", True),))
    result = analyze((record(), record(2, True, control="service_active"), record(3, "UNRELATED VALUE", control="other")), criteria=(policy,))
    view = configuration_to_dict(result)
    evidence = {r["meta"]["record_id"]: r for r in view["configuration_records"]}
    assert evidence["E9400-A001-R0002"]["observed_value"] is True
    assert "observed_value" not in evidence["E9400-A001-R0003"]
    assert "UNRELATED VALUE" not in json.dumps(view)


def test_applicability_different_scopes_disagree_without_direct_conflict():
    policy = criterion(applicability=(ApplicabilityCondition("service_active", True, (ValueScope.CONFIGURED, ValueScope.EFFECTIVE)),))
    records = (record(), record(2, True, control="service_active", scope=ValueScope.CONFIGURED), record(3, False, control="service_active"))
    assessment = only(analyze(records, criteria=(policy,)))
    assert assessment.outcome is AssessmentOutcome.UNKNOWN
    assert assessment.applicability_evaluations[0].reason == "different_scope_conditions"


@pytest.mark.parametrize("first,second", [(False, True), ("no", "yes")])
def test_compatible_cross_source_conflicts_retain_both_records(first, second):
    records = (record(value=first), record(value=second, source="E9401"))
    assessment = only(analyze(records, criteria=(criterion(expected_value=first),)))
    assert assessment.outcome is AssessmentOutcome.CONFLICTING
    assert assessment.supporting_source_ids == ("E9400", "E9401")
    assert len(assessment.supporting_record_ids) == 2


def test_repeated_matching_values_are_not_claimed_independent_validation():
    records = (record(), record(2), record(source="E9401"))
    assessment = only(analyze(records))
    assert assessment.outcome is AssessmentOutcome.SATISFIED and assessment.observed_values == (False,)
    assert len(assessment.supporting_record_ids) == 3
    assert any("not counted as independent corroboration" in text for text in assessment.limitations)


def test_historical_changes_and_repeated_states_are_retained_in_utc():
    records = (record(1, False), record(2, True, stamp=STAMP + timedelta(hours=1)),
               record(3, True, stamp=STAMP + timedelta(hours=2)))
    result = analyze(tuple(reversed(records)))
    assert [a.outcome for a in result.assessments] == [AssessmentOutcome.SATISFIED, AssessmentOutcome.NOT_SATISFIED, AssessmentOutcome.NOT_SATISFIED]
    assert [a.observation_timestamp for a in result.assessments] == [r.meta.timestamp for r in records]
    offset = tuple(replace(r, meta=replace(r.meta, timestamp=r.meta.timestamp.astimezone(timezone(timedelta(hours=3))))) for r in records)
    assert analyze(offset) == result


def test_unknown_time_is_separate_and_unordered_conflicts_are_retained():
    result = analyze((record(), record(2, True, stamp=None), record(3, False, stamp=None)))
    assert [a.outcome for a in result.assessments] == [AssessmentOutcome.SATISFIED, AssessmentOutcome.CONFLICTING]
    assert result.assessments[-1].observation_timestamp is None
    assert any("cannot be ordered" in text for text in result.assessments[-1].limitations)
    assert only(analyze((record(stamp=None),))).reason_code == "unknown_timestamp"
    assert only(analyze((record(stamp=None),), criteria=(criterion(require_timestamp=False),))).outcome is AssessmentOutcome.SATISFIED


def test_no_carry_forward_of_applicability_across_timestamps():
    policy = criterion(applicability=(ApplicabilityCondition("service_active", True),))
    records = (record(), record(2, True, control="service_active", stamp=STAMP - timedelta(seconds=1)))
    result = analyze(records, criteria=(policy,))
    assert all(a.outcome is AssessmentOutcome.UNKNOWN for a in result.assessments)
    assert len(result.assessments) == 2


@pytest.mark.parametrize("seconds,outcome,reason", [(60, AssessmentOutcome.SATISFIED, "comparison"), (60.000001, AssessmentOutcome.UNKNOWN, "stale_evidence"), (-1, AssessmentOutcome.UNKNOWN, "future_evidence")])
def test_explicit_freshness_boundary(seconds, outcome, reason):
    policy = criterion(max_evidence_age=timedelta(seconds=60))
    assessment = only(analyze((record(),), criteria=(policy,), reference_time=STAMP + timedelta(seconds=seconds)))
    assert assessment.outcome is outcome and assessment.reason_code == reason


def test_freshness_requires_reference_and_never_substitutes_collection_time():
    policy = criterion(max_evidence_age=timedelta(minutes=1))
    with pytest.raises(ValueError):
        analyze((record(),), criteria=(policy,))
    with pytest.raises(ValueError):
        analyze((record(),), reference_time=datetime(2026, 1, 1))
    assert only(analyze((record(stamp=None),), criteria=(policy,), reference_time=STAMP)).observation_timestamp is None


def test_stale_conflict_remains_explicit_without_claiming_fresh_evidence():
    policy = criterion(max_evidence_age=timedelta(seconds=1))
    assessment = only(analyze((record(), record(2, True)), criteria=(policy,), reference_time=STAMP + timedelta(seconds=2)))
    assert assessment.outcome is AssessmentOutcome.CONFLICTING
    assert any("maximum evidence age" in text for text in assessment.limitations)


def test_empty_missing_unknown_unassessed_and_unbound_context():
    empty = analyze(targets=(TARGET,))
    assert only(empty).outcome is AssessmentOutcome.UNKNOWN
    assert only(empty).reason_code == "missing_evidence"
    assert empty.processing_status is AnalysisStatus.INSUFFICIENT_INPUT and empty.input_complete
    assert empty.summaries[0].missing_control_assessments == 1
    unbound = only(analyze())
    assert unbound.target is None and unbound.reason_code == "insufficient_assessment_context"
    no_policy = analyze((record(),), criteria=())
    assert not no_policy.assessments and no_policy.unassessed_records[0].reason == "no_supplied_criterion"


@pytest.mark.parametrize("change", [{"asset": "SECOND"}, {"service": "login"}, {"origin": EvidenceOrigin.OBSERVED}, {"origin": EvidenceOrigin.CONTROLLED}, {"control": "other_control"}])
def test_unrelated_contexts_never_create_a_false_conflict(change):
    result = analyze((record(1, False), record(2, True, **change)))
    assert not any(a.outcome is AssessmentOutcome.CONFLICTING for a in result.assessments)
    first = next(a for a in result.assessments if a.target == TARGET)
    assert first.outcome is AssessmentOutcome.SATISFIED


@pytest.mark.parametrize("kwargs", [{"asset": None}, {"service": None}])
def test_missing_grouping_never_inferred(kwargs):
    result = analyze((record(**kwargs),), targets=(TARGET,))
    assert only(result).outcome is AssessmentOutcome.UNKNOWN
    assert not only(result).supporting_records
    assert result.unassessed_records[0].reason == "missing_asset_or_service"


def test_external_configuration_is_not_internal_state():
    result = analyze((record(origin=EvidenceOrigin.EXTERNAL),), targets=(TARGET,))
    assert only(result).outcome is AssessmentOutcome.UNKNOWN
    assert result.unassessed_records[0].reason == "external_configuration_excluded"
    assert any(s.evidence_origin is EvidenceOrigin.EXTERNAL for s in result.summaries)


def test_explicit_target_selection_retains_unselected_records():
    result = analyze((record(), record(2, True, asset="OTHER")), targets=(TARGET,))
    assert len(result.assessments) == 1 and only(result).outcome is AssessmentOutcome.SATISFIED
    assert result.unassessed_records[0].reason == "outside_requested_targets"


@pytest.mark.parametrize("authority", list(CriterionAuthority))
def test_policy_authority_is_explicit_and_references_remain_unverified(authority):
    policy = criterion(authority=authority, authority_reference="Submitted synthetic reference" if authority in (CriterionAuthority.EXTERNAL, CriterionAuthority.SUPERVISOR) else None)
    assessment = only(analyze((record(),), criteria=(policy,)))
    assert assessment.criterion.authority is authority
    if authority is CriterionAuthority.UNSPECIFIED:
        assert assessment.outcome is AssessmentOutcome.UNKNOWN
    elif authority is CriterionAuthority.EXTERNAL:
        assert any("submitted assertion pending" in text for text in assessment.limitations)
    else:
        assert assessment.outcome is AssessmentOutcome.SATISFIED


def test_partial_failures_and_unattempted_preserved_with_valid_assessment():
    issue = NormalizationIssue("E9400-A001", "E9400", "line:10", "InvalidTimestamp", "PRIVATE DIAGNOSTIC")
    failure = NormalizationFailure("E9401-A001", "E9401", "SyntheticFailure", "PRIVATE FAILURE")
    result = analyze((record(),), issues=(issue,), failures=(failure,), not_attempted=("E9402-A001",))
    assert only(result).outcome is AssessmentOutcome.SATISFIED
    assert result.processing_status is AnalysisStatus.PARTIAL and not result.input_complete
    assert result.inherited_input_issues == (issue,) and result.inherited_input_failures == (failure,)
    assert result.not_attempted_artifact_ids == ("E9402-A001",)
    assert any("incomplete" in text for text in only(result).limitations)
    assert "PRIVATE" not in json.dumps(configuration_to_dict(result))
    failed = analyze(failures=(replace(failure, artifact_id="E9400-A001", source_id="E9400"),), targets=(TARGET,))
    assert failed.processing_status is AnalysisStatus.FAILED


def test_summary_denominators_and_origin_separation():
    records = (record(1, False), record(2, True, stamp=STAMP + timedelta(seconds=1)),
               record(3, None, stamp=STAMP + timedelta(seconds=2)), record(4, False, origin=EvidenceOrigin.OBSERVED),
               record(5, 0, control="retry_limit"))
    result = analyze(records)
    synthetic = next(s for s in result.summaries if s.evidence_origin is EvidenceOrigin.SYNTHETIC)
    assert (synthetic.normalized_records, synthetic.assessments, synthetic.satisfied, synthetic.not_satisfied, synthetic.unknown) == (4, 3, 1, 1, 1)
    assert synthetic.unassessed_records == 1 and synthetic.distinct_assessed_controls == 1
    assert not hasattr(synthetic, "security_score")


def test_non_configuration_categories_and_integrated_observation_identity():
    meta = record().meta
    auth = tuple(AuthenticationEvent(replace(meta, record_id=f"E9400-A001-R{i:04d}", category=RecordCategory.AUTHENTICATION),
                 Outcome.FAILURE, EventType.AUTHENTICATION, "demo", "192.0.2.10") for i in range(2, 7))
    reference = LaboratoryReference(replace(meta, record_id="E9400-A001-R0007", category=RecordCategory.LAB_REFERENCE), "synthetic", ReferenceBasis.EXPECTED, Outcome.SUCCESS)
    claim = ExternalClaim(replace(meta, record_id="E9400-A001-R0008", category=RecordCategory.EXTERNAL_CLAIM, timestamp=None), "synthetic", "Synthetic assertion", "Unverified source")
    batch = context((record(),) + auth + (reference, claim))
    configuration = ConfigurationAnalytics((criterion(),)).analyze(batch)
    authentication = AuthenticationAnalytics().analyze(batch)
    assert configuration.non_configuration_records == 7
    assert len(configuration.assessments) == len(authentication.observations) == 1
    combined = authentication.observations + configuration.observations
    assert len({o.observation_id for o in combined}) == 2
    assert {observation_identity(o)[0] for o in combined} == {ObservationCategory.AUTHENTICATION, ObservationCategory.CONFIGURATION}
    assert only(configuration).observation_id == "OBS-CFG-001"
    assert authentication.observations[0].observation_id == "OBS-001"


def test_model_immutability_reference_consistency_and_machine_view():
    result = analyze((record(),))
    assessment = only(result)
    with pytest.raises(FrozenInstanceError):
        assessment.outcome = AssessmentOutcome.UNKNOWN
    with pytest.raises(ValueError):
        replace(assessment, supporting_records=())
    with pytest.raises(ValueError):
        replace(assessment, target=replace(TARGET, asset_id="OTHER"))
    with pytest.raises(ValueError):
        replace(assessment, observation_timestamp=datetime(2026, 1, 1))
    with pytest.raises(TypeError):
        replace(assessment, observed_values=[])
    view = configuration_to_dict(result)
    assert view["assessments"][0]["criterion_id"] == "DEMO-TEST"
    assert view["assessments"][0]["observation_category"] == "configuration_assessment"
    assert "PRIVATE SYNTHETIC CONTEXT" not in json.dumps(view, allow_nan=False)
    assert view["applied_criteria"][0]["expected_value"] is False
    assert "criterion" not in view["assessments"][0]
    assert result.configuration_records[0].context == "PRIVATE SYNTHETIC CONTEXT"


def test_deterministic_criteria_input_record_and_result_order():
    records = (record(), record(2, True, control="service_active"), record(3, True, source="E9401", stamp=STAMP + timedelta(seconds=1)))
    policies = (criterion(), criterion(criterion_id="DEMO-SECOND", control_id="service_active", expected_value=True))
    first = analyze(records, criteria=policies)
    second = analyze(tuple(reversed(records)), criteria=tuple(reversed(policies)))
    assert first == second
    assert json.dumps(configuration_to_dict(first), sort_keys=True) == json.dumps(configuration_to_dict(second), sort_keys=True)


@pytest.mark.parametrize("value", ["raw.csv", Path("raw.json"), (), [], None])
def test_no_raw_path_or_context_free_boundary(value):
    with pytest.raises(TypeError):
        ConfigurationAnalytics((criterion(),)).analyze(value)


def test_single_result_and_invalid_context_criteria_targets():
    batch = context((record(),))
    assert only(ConfigurationAnalytics((criterion(),)).analyze(batch.results[0])).outcome is AssessmentOutcome.SATISFIED
    with pytest.raises(TypeError):
        ConfigurationAnalytics([criterion()])
    with pytest.raises(ValueError):
        analyze((record(),), targets=(TARGET, TARGET))
    with pytest.raises(TypeError):
        analyze((record(),), targets=[TARGET])
    with pytest.raises(ValueError):
        ConfigurationAnalytics((criterion(),)).analyze(replace(batch.results[0], records=(record(), record())))


@pytest.mark.parametrize("name", ["max_criteria", "max_targets", "max_assessments", "max_evidence_visits"])
def test_explicit_resource_refusal_without_partial_result(name):
    limits = ConfigurationLimits(**{name: 1})
    policies = (criterion(), criterion(criterion_id="DEMO-OTHER"))
    records = (record(), record(2, asset="SECOND"))
    with pytest.raises(AnalyticsLimitError, match=name):
        ConfigurationAnalytics(policies if name == "max_criteria" else (criterion(),), limits=limits).analyze(context(records))


def test_shared_input_record_limit_and_default_capacity():
    with pytest.raises(AnalyticsLimitError, match="max_records"):
        ConfigurationAnalytics((criterion(),), limits=ConfigurationLimits(input_limits=AnalyticsLimits(max_records=1))).analyze(context((record(), record(2))))
    records = tuple(record(i) for i in range(1, 20_001))
    result = analyze(records)
    assert only(result).outcome is AssessmentOutcome.SATISFIED
    assert len(only(result).supporting_records) == 20_000


def test_programming_defects_are_not_silently_hidden(monkeypatch):
    def broken(*args):
        raise RuntimeError("Synthetic programming defect")
    monkeypatch.setattr("cerbi.analytics.configuration.compare_value", broken)
    with pytest.raises(RuntimeError, match="Synthetic programming defect"):
        analyze((record(),))


def test_invalid_timestamp_through_actual_pipeline_remains_unknown(tmp_path):
    path = tmp_path / "synthetic-invalid-time.json"
    path.write_text(json.dumps({"asset_id": TARGET.asset_id, "service": "ssh", "report_type": "authentication_control_status",
                               "timestamp": "invalid-synthetic-time", "value_scope": "effective",
                               "controls": {"password_authentication": False}}), encoding="utf-8")
    source = EvidenceSource("E9404", "Synthetic invalid timestamp", "configuration_v1", str(path), EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL)
    registry = SourceRegistry([source])
    preserved = PreservationService(tmp_path / "preserved", registry)
    artifact, = preserved.preserve_batch(AcquisitionService(registry).acquire(source.source_id)).artifacts
    normalized = NormalizationService(preserved).normalize(NormalizationSpec(artifact.artifact_id, SourceSchema.CONFIGURATION))
    result = ConfigurationAnalytics((criterion(),)).analyze(normalized)
    assert result.inherited_input_issues and not result.input_complete
    assert only(result).observation_timestamp is None and only(result).reason_code == "unknown_timestamp"
    assert only(result).outcome is AssessmentOutcome.UNKNOWN


def test_academic_acquisition_to_configuration_demonstrations(tmp_path, capsys):
    demonstrations = []
    for source_id, filename in (("E9401", "synthetic_lab_report.json"),
                                ("E9402", "synthetic_configuration_analytics.csv"),
                                ("E9403", "synthetic_auth_configuration.csv")):
        path = (FIXTURES / filename).resolve()
        before = path.read_bytes()
        source = EvidenceSource(source_id, "Synthetic configuration assessment", "configuration_v1", str(path),
                                EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL,
                                limitations=("Synthetic demonstration; no actual laboratory findings",))
        registry = SourceRegistry([source])
        acquired = AcquisitionService(registry).acquire(source_id)
        assert not acquired.failures
        preservation = PreservationService(tmp_path / source_id, registry)
        preserved = preservation.preserve_batch(acquired)
        assert not preserved.failures
        artifact, = preserved.artifacts
        manifest = preservation.root / "manifests" / f"{artifact.artifact_id}.json"
        manifest_before = manifest.read_bytes()
        normalized = NormalizationService(preservation).normalize(NormalizationSpec(artifact.artifact_id, SourceSchema.CONFIGURATION))
        analytics = ConfigurationAnalytics(demonstration_criteria())
        result = analytics.analyze(normalized)
        assert result == analytics.analyze(normalized)
        assert path.read_bytes() == (preservation.root / artifact.preserved_path).read_bytes() == before
        assert manifest.read_bytes() == manifest_before
        assert preservation.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
        actual = {r.meta.record_id: r.meta for r in normalized.records}
        assert all(actual[ref.record_id] == ref for a in result.assessments for ref in a.supporting_records)
        if source_id == "E9401":
            assert len(normalized.records) == 1 and normalized.records[0].observed_value is False
            assert normalized.records[0].meta.timestamp is None
            assert normalized.records[0].value_scope is ValueScope.UNKNOWN
            assert result.inherited_input_issues and all(a.outcome is AssessmentOutcome.UNKNOWN for a in result.assessments)
        elif source_id == "E9402":
            assert {a.outcome for a in result.assessments} == set(AssessmentOutcome)
            assert any(a.target.asset_id == "SYNTH-UNUSED" and a.criterion.criterion_id == "DEMO-SSH-UNUSED" and a.outcome is AssessmentOutcome.SATISFIED for a in result.assessments)
            conflict = next(a for a in result.assessments if a.outcome is AssessmentOutcome.CONFLICTING)
            assert len(conflict.control_record_ids) == 2
        else:
            assert len(normalized.records) == 4 and any(r.observed_value == 0 and type(r.observed_value) is int for r in normalized.records)
            assert result.unassessed_records
        demonstrations.append(dict(source_id=source_id, artifact_id=artifact.artifact_id, sha256=artifact.sha256,
                                   normalization_status=normalized.processing_status.value,
                                   normalized_record_ids=list(actual), analysis=configuration_to_dict(result)))
    (tmp_path / "configuration-demonstration.json").write_text(json.dumps(demonstrations, indent=2), encoding="utf-8")
    with capsys.disabled():
        print("CONFIGURATION DEMO " + json.dumps(demonstrations, sort_keys=True))
