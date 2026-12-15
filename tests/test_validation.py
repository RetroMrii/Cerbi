"""Synthetic review invariants and real local source-to-validation demonstrations."""

from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path

import pytest

from cerbi.acquisition import AcquisitionService, SourceRegistry
from cerbi.analytics import (
    ApplicabilityCondition, AuthenticationAnalytics, ConfigurationAnalytics, ControlCriterion,
    CriterionAuthority, ObservationCategory, demonstration_criteria,
)
from cerbi.models import AcquisitionMethod, EvidenceArtifact, EvidenceOrigin, EvidenceSource
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, EventType, LaboratoryReference,
    NormalizationBatch, NormalizationResult, NormalizationService, NormalizationSpec,
    Outcome, RecordCategory, RecordMetadata, ReferenceBasis, SourceSchema, ValueScope,
)
from cerbi.preservation import IntegrityStatus, PreservationService
from cerbi.validation import (
    AnalysisRun, ComparisonOutcome, ComparisonSelection, Confidence, Discrepancy,
    ObservationReference, ReviewOrigin, ReviewSubmission, ValidationDecision,
    ValidationService, ValidationStatus, submission_from_dict, submission_to_dict, validation_to_dict,
)

STAMP = datetime(2026, 2, 1, tzinfo=UTC)
FIXTURES = Path(__file__).parent / "fixtures"


def meta(source="E9501", number=1, category=RecordCategory.CONFIGURATION, **changes):
    return RecordMetadata(f"{source}-A001-R{number:04d}", source, f"{source}-A001", f"synthetic:{number}",
                          EvidenceOrigin.SYNTHETIC, category, **dict(asset_id="SYNTH-TEST", service="ssh", timestamp=STAMP, **changes))


def config_record(source="E9501", number=1, value=False, control="password_authentication", **changes):
    return ConfigurationObservation(meta(source, number), control, value, **dict(value_scope=ValueScope.EFFECTIVE, **changes))


def batch(records):
    aids = sorted({r.meta.artifact_id for r in records})
    return NormalizationBatch(tuple(NormalizationResult(a, tuple(r for r in records if r.meta.artifact_id == a)) for a in aids))


def artifact(source, digest):
    return EvidenceArtifact(f"{source}-A001", source, "synthetic.csv", f"raw/{source}.bin", digest * 64, 10, STAMP)


def criterion(**changes):
    args = dict(criterion_id="DEMO-VALIDATION", criterion_version="1", control_id="password_authentication", service="ssh",
                title="Synthetic protective criterion", description="Demonstration equality", expected_value=False,
                acceptable_scopes=(ValueScope.EFFECTIVE,), rationale="Demonstration only", authority=CriterionAuthority.DEMONSTRATION)
    return ControlCriterion(**(args | changes))


def context_for(primary=None, independent=None, *, policy=None, interval=None):
    primary = (config_record(),) if primary is None else primary
    independent = (config_record("E9502"),) if independent is None else independent
    b = batch(primary)
    analysis = ConfigurationAnalytics((policy or criterion(),)).analyze(b)
    return ValidationService().prepare("SYNTH-INV", (AnalysisRun("config-run", analysis, b),),
        independent_evidence=batch(independent), artifacts=(artifact("E9501", "a"), artifact("E9502", "b")), interval=interval)


def selection(target, primary=None, independent="E9502-A001-R0001", name="CMP-001", **changes):
    args = dict(comparison_id=name, observation_reference=target.reference, snapshot=target.snapshot,
                primary_record_id=primary or target.primary_record_ids[0], independent_record_id=independent,
                verification_method="Simulated separate observation method and exercise context check",
                independent=True, independence_rationale="Simulated separate observer and collection process; not inferred from source IDs")
    return ComparisonSelection(**(args | changes))


def decision(target, comparisons=("CMP-001",), **changes):
    args = dict(validation_id="VAL-001", observation_reference=target.reference, snapshot=target.snapshot,
                reviewer_id="SIMULATED-REVIEWER", reviewed_at=STAMP + timedelta(days=1), status=ValidationStatus.CONFIRMED,
                verification_method="Simulated review of every supporting fact and prerequisite", comparison_ids=comparisons,
                decision_rationale="Accept only the documented analytical proposition, not exploitability or attack attribution",
                coverage_rationale="Every primary record and applicability prerequisite has a separately selected observed counterpart",
                confidence=Confidence.MEDIUM, confidence_rationale="Synthetic relevant corroboration with explicit methodology limitations",
                review_origin=ReviewOrigin.SIMULATED, significant=True, significance_rationale="Demonstration relevant to authentication research",
                limitations=("Entirely simulated engineering example",))
    return ValidationDecision(**(args | changes))


def reviewed(context=None):
    context = context or context_for()
    target = context.review_targets[0]
    return ValidationService().review(context, ReviewSubmission((selection(target),), (decision(target),)))


def auth_context(ref_changes=None):
    events = tuple(AuthenticationEvent(replace(meta("E9501", i, RecordCategory.AUTHENTICATION), timestamp=STAMP + timedelta(seconds=i)),
                     Outcome.FAILURE, EventType.AUTHENTICATION, "demo", "192.0.2.1") for i in range(1, 6))
    refs = tuple(LaboratoryReference(replace(meta("E9502", i, RecordCategory.LAB_REFERENCE), timestamp=e.meta.timestamp),
                 f"synthetic-observer-{i}", ReferenceBasis.OBSERVED, Outcome.FAILURE, "demo") for i, e in enumerate(events, 1))
    if ref_changes:
        refs = (replace(refs[0], **ref_changes),) + refs[1:]
    b = batch(events)
    return ValidationService().prepare("SYNTH-INV", (AnalysisRun("auth-run", AuthenticationAnalytics().analyze(b), b),),
        independent_evidence=batch(refs), artifacts=(artifact("E9501", "a"), artifact("E9502", "b")))


def auth_selections(context):
    t = context.review_targets[0]
    return tuple(selection(t, rid, f"E9502-A001-R{i:04d}", f"CMP-{i:03d}") for i, rid in enumerate(t.primary_record_ids, 1))


def test_complete_configuration_confirmation_provenance_and_immutability():
    result = reviewed()
    f, = result.validated_findings
    assert f.finding_id == "F-001" and f.demonstration_only
    assert f.confidence is Confidence.MEDIUM and f.target.observation.criterion.authority is CriterionAuthority.DEMONSTRATION
    assert {r.record_id for r in f.evidence_references} == {"E9501-A001-R0001", "E9502-A001-R0001"}
    assert result.summary.confirmed == 1 and not result.summary.academic_validation_ready
    with pytest.raises(FrozenInstanceError):
        f.finding_id = "F-999"


@pytest.mark.parametrize("status", [ValidationStatus.PENDING, ValidationStatus.REJECTED, ValidationStatus.INCONCLUSIVE])
def test_nonconfirmed_decisions_never_generate_findings(status):
    c = context_for()
    t = c.review_targets[0]
    args = dict(status=status, comparison_ids=())
    if status is ValidationStatus.PENDING:
        args.update(confidence=None, confidence_rationale=None)
    result = ValidationService().review(c, ReviewSubmission(decisions=(decision(t, **args),)))
    assert not result.validated_findings
    assert getattr(result.summary, status.value) == 1


def test_no_decision_is_pending_and_has_no_confidence():
    result = ValidationService().review(context_for())
    assert result.summary.pending == 1 and not result.review_decisions and not result.validated_findings


@pytest.mark.parametrize("field,value", [("reviewer_id", ""), ("decision_rationale", " "), ("verification_method", ""),
    ("coverage_rationale", ""), ("confidence_rationale", None), ("reviewed_at", datetime(2026, 1, 1)),
    ("status", "confirmed"), ("review_origin", "submitted_human"), ("significant", 1)])
def test_invalid_review_fields(field, value):
    with pytest.raises((TypeError, ValueError)):
        decision(context_for().review_targets[0], **{field: value})


@pytest.mark.parametrize("confidence", list(Confidence))
def test_confidence_is_explicit_qualitative_reviewer_judgment(confidence):
    c = context_for()
    t = c.review_targets[0]
    result = ValidationService().review(c, ReviewSubmission((selection(t),), (decision(t, confidence=confidence),)))
    assert result.validated_findings[0].confidence is confidence
    assert not hasattr(result.validated_findings[0], "severity")


@pytest.mark.parametrize("change,reason", [
    ({"basis": ReferenceBasis.EXPECTED}, "expected_reference_is_not_observed_corroboration"),
    ({"outcome": Outcome.SUCCESS}, "outcome_disagreement"),
    ({"username": None}, "unknown_username"), ({"username": "other"}, "different_username"),
])
def test_authentication_reference_semantics(change, reason):
    c = auth_context(change)
    result = ValidationService().review(c, ReviewSubmission(auth_selections(c)))
    assert reason in result.comparisons[0].reasons and not result.comparisons[0].independent_support


def test_full_authentication_proposition_and_partial_support_rejection():
    c = auth_context()
    ss = auth_selections(c)
    t = c.review_targets[0]
    result = ValidationService().review(c, ReviewSubmission(ss, (decision(t, tuple(s.comparison_id for s in ss)),)))
    assert len(result.validated_findings) == 1 and len(result.validated_findings[0].evidence_references) == 10
    with pytest.raises(ValueError, match="complete proposition"):
        ValidationService().review(c, ReviewSubmission(ss[:1], (decision(t),)))


@pytest.mark.parametrize("seconds,tolerance,justification,expected", [
    (0, None, None, ComparisonOutcome.COMPATIBLE),
    (2, timedelta(seconds=2), "Documented synthetic clock offset", ComparisonOutcome.COMPATIBLE),
    (2, timedelta(seconds=2), None, ComparisonOutcome.INSUFFICIENT),
    (3, timedelta(seconds=2), "Known time difference", ComparisonOutcome.INCOMPATIBLE),
    (-2, timedelta(seconds=2), "Known negative time difference", ComparisonOutcome.COMPATIBLE),
])
def test_timestamp_tolerance_is_explicit_signed_and_inclusive(seconds, tolerance, justification, expected):
    r = config_record("E9502")
    r = replace(r, meta=replace(r.meta, timestamp=STAMP + timedelta(seconds=seconds)))
    c = context_for(independent=(r,))
    s = selection(c.review_targets[0], tolerance=tolerance, temporal_rationale=justification)
    comparison, = ValidationService().review(c, ReviewSubmission((s,))).comparisons
    assert comparison.outcome is expected and comparison.time_difference_microseconds == seconds * 1000000
    assert c.records[-1].meta.timestamp == STAMP + timedelta(seconds=seconds)


@pytest.mark.parametrize("field,value,reason", [("timestamp", None, "unknown_timestamp"), ("asset_id", "OTHER", "different_asset_or_service"),
    ("service", "sudo", "different_asset_or_service"), ("asset_id", None, "missing_asset_or_service"),
    ("origin", EvidenceOrigin.OBSERVED, "synthetic_actual_origin_mismatch")])
def test_missing_or_incompatible_metadata(field, value, reason):
    r = config_record("E9502")
    c = context_for(independent=(replace(r, meta=replace(r.meta, **{field: value})),))
    result = ValidationService().review(c, ReviewSubmission((selection(c.review_targets[0]),)))
    assert reason in result.comparisons[0].reasons and not result.comparisons[0].independent_support


@pytest.mark.parametrize("value,scope,reason", [(True, ValueScope.EFFECTIVE, "value_disagreement"),
    (0, ValueScope.EFFECTIVE, "value_type_disagreement"), (None, ValueScope.EFFECTIVE, "unknown_value"),
    (False, ValueScope.CONFIGURED, "different_value_scope"), (False, ValueScope.UNKNOWN, "unknown_value_scope")])
def test_configuration_types_scopes_and_unknowns(value, scope, reason):
    c = context_for(independent=(replace(config_record("E9502", value=value), value_scope=scope),))
    result = ValidationService().review(c, ReviewSubmission((selection(c.review_targets[0]),)))
    assert reason in result.comparisons[0].reasons
    with pytest.raises(ValueError):
        ValidationService().review(c, ReviewSubmission((selection(c.review_targets[0]),), (decision(c.review_targets[0]),)))


def test_prerequisites_require_independent_coverage():
    p = (config_record(), config_record(number=2, value=True, control="service_active"))
    r = (config_record("E9502"), config_record("E9502", number=2, value=True, control="service_active"))
    c = context_for(p, r, policy=criterion(applicability=(ApplicabilityCondition("service_active", True),)))
    t = c.review_targets[0]
    with pytest.raises(ValueError, match="complete proposition"):
        ValidationService().review(c, ReviewSubmission((selection(t),), (decision(t),)))
    ss = (selection(t), selection(t, t.primary_record_ids[1], "E9502-A001-R0002", "CMP-002"))
    assert ValidationService().review(c, ReviewSubmission(ss, (decision(t, ("CMP-001", "CMP-002")),))).summary.confirmed == 1


def test_duplicate_export_and_additional_source_do_not_prove_independence():
    c = context_for()
    c = ValidationService().prepare(c.investigation_id, c.runs, independent_evidence=c.independent_evidence,
                                    artifacts=(c.artifacts[0], replace(c.artifacts[1], sha256=c.artifacts[0].sha256)))
    result = ValidationService().review(c, ReviewSubmission((selection(c.review_targets[0]),)))
    assert "same_artifact_or_exact_duplicate_export" in result.comparisons[0].reasons
    c = context_for()
    result = ValidationService().review(c, ReviewSubmission((replace(selection(c.review_targets[0]), independent=False),)))
    assert "additional_evidence_not_asserted_independent" in result.comparisons[0].reasons
    with pytest.raises(ValueError):
        selection(c.review_targets[0], independence_rationale=" ")


def test_reference_reuse_is_ambiguous_without_explicit_justification():
    c = auth_context()
    ss = auth_selections(c)
    ss = (ss[0], replace(ss[1], independent_record_id=ss[0].independent_record_id, tolerance=timedelta(seconds=1), temporal_rationale="Synthetic clock precision"))
    result = ValidationService().review(c, ReviewSubmission(ss))
    assert all(x.outcome is ComparisonOutcome.AMBIGUOUS for x in result.comparisons)
    ss = tuple(replace(s, reuse_rationale="Simulated exercise assertion: observer record explicitly covers both attempts") for s in ss)
    assert all(x.independent_support for x in ValidationService().review(c, ReviewSubmission(ss)).comparisons)


def test_discrepancy_resolution_is_retained_and_requires_real_support():
    c = context_for(independent=(config_record("E9502"), config_record("E9502", number=2, value=True)))
    t = c.review_targets[0]
    ss = (selection(t), selection(t, independent="E9502-A001-R0002", name="CMP-002"))
    bad = Discrepancy("Synthetic contradictory verification result", (t.primary_record_ids[0], "E9502-A001-R0002"))
    d = decision(t, ("CMP-001", "CMP-002"), discrepancies=(bad,))
    with pytest.raises(ValueError, match="discrepancy"):
        ValidationService().review(c, ReviewSubmission(ss, (d,)))
    d = replace(d, status=ValidationStatus.INCONCLUSIVE, confidence=Confidence.HIGH)
    with pytest.raises(ValueError, match="high confidence"):
        ValidationService().review(c, ReviewSubmission(ss, (d,)))
    resolved = replace(bad, resolution="Simulated recheck documents second result as transcription error; raw evidence retained",
                       resolution_record_ids=("E9502-A001-R0001",))
    d = decision(t, ("CMP-001", "CMP-002"), discrepancies=(resolved,))
    result = ValidationService().review(c, ReviewSubmission(ss, (d,)))
    assert result.review_decisions[0].discrepancies == (resolved,) and len(result.validated_findings[0].evidence_references) == 3


def test_missing_negative_comparison_cannot_be_hidden():
    c = context_for(independent=(config_record("E9502"), config_record("E9502", number=2, value=True)))
    t = c.review_targets[0]
    ss = (selection(t), selection(t, independent="E9502-A001-R0002", name="CMP-002"))
    with pytest.raises(ValueError, match="retain all"):
        ValidationService().review(c, ReviewSubmission(ss, (decision(t),)))


def test_namespace_separation_binding_and_revision_history():
    c = context_for()
    run = replace(c.runs[0], analysis_run_id="other-run")
    c2 = ValidationService().prepare(c.investigation_id, c.runs + (run,), independent_evidence=c.independent_evidence, artifacts=c.artifacts)
    assert len({t.reference for t in c2.review_targets}) == 2
    t = c.review_targets[0]
    first = decision(t)
    second = replace(first, validation_id="VAL-002", supersedes="VAL-001", status=ValidationStatus.REJECTED,
                     decision_rationale="Simulated reviewer withdraws acceptance", reviewed_at=first.reviewed_at + timedelta(days=1))
    result = ValidationService().review(c, ReviewSubmission((selection(t),), (second, first)))
    assert result.effective_validation_ids == ("VAL-002",) and len(result.review_decisions) == 2 and not result.validated_findings
    with pytest.raises(ValueError, match="simultaneous"):
        ValidationService().review(c, ReviewSubmission((selection(t),), (first, replace(second, supersedes=None))))
    with pytest.raises(ValueError):
        ValidationService().review(c2, ReviewSubmission((selection(t),), (first,)))
    c3 = context_for(policy=criterion(rationale="Changed material policy context"))
    with pytest.raises(ValueError, match="changed observation"):
        ValidationService().review(c3, ReviewSubmission((selection(t),), (first,)))


def test_invalid_context_and_dangling_analytic_reference_rejected():
    c = auth_context()
    a = c.runs[0].analysis
    altered = replace(a, observations=())
    with pytest.raises(ValueError, match="does not match"):
        ValidationService().prepare(c.investigation_id, (replace(c.runs[0], analysis=altered),), independent_evidence=c.independent_evidence, artifacts=c.artifacts)
    with pytest.raises(ValueError):
        ValidationService().review(replace(c, records=()))
    t = c.review_targets[0]
    with pytest.raises(ValueError, match="absent"):
        ValidationService().review(c, ReviewSubmission((replace(selection(t), observation_reference=replace(t.reference, observation_id="OBS-999")),)))


def test_interval_limitation_and_explicit_justification():
    c = context_for(interval=(STAMP + timedelta(days=1), STAMP + timedelta(days=2)))
    s = selection(c.review_targets[0])
    r = ValidationService().review(c, ReviewSubmission((s,)))
    assert "outside_investigation_interval" in r.comparisons[0].reasons and not r.comparisons[0].independent_support
    r = ValidationService().review(c, ReviewSubmission((replace(s, temporal_rationale="Historical baseline deliberately reviewed"),)))
    assert r.comparisons[0].independent_support


def test_serialization_roundtrip_strict_fields_version_and_privacy():
    c = context_for()
    t = c.review_targets[0]
    submission = ReviewSubmission((selection(t, tolerance=timedelta(microseconds=123)),), (decision(t),))
    document = submission_to_dict(submission)
    assert submission_from_dict(json.loads(json.dumps(document))) == submission
    for change in ({"schema_version": 2}, {"schema_version": True}, {"extra": "field"}):
        with pytest.raises((TypeError, ValueError)):
            submission_from_dict(document | change)
    malformed = json.loads(json.dumps(document))
    malformed["submission"]["decisions"][0]["confidence"] = "certain"
    with pytest.raises(ValueError):
        submission_from_dict(malformed)
    output = validation_to_dict(reviewed())
    assert output["summary"]["confirmed"] == 1
    assert "preserved_path" not in json.dumps(output) and "records" not in output


def test_resources_duplicate_ids_and_programming_defects(monkeypatch):
    c = context_for()
    t = c.review_targets[0]
    with pytest.raises(ValueError, match="duplicate comparison"):
        ValidationService().review(c, ReviewSubmission((selection(t), selection(t))))
    with pytest.raises(ValueError, match="item limit"):
        ReviewSubmission(comparisons=(selection(t),) * 20001)
    def broken(*args, **kwargs):
        raise RuntimeError("synthetic programming defect")
    monkeypatch.setattr("cerbi.validation.service.compare_pair", broken)
    with pytest.raises(RuntimeError, match="programming defect"):
        ValidationService().review(c, ReviewSubmission((selection(t),)))


@pytest.mark.parametrize("change", [{"primary_record_id": "E9501-A001-R9999"},
    {"independent_record_id": "E9502-A001-R9999"}, {"independent_record_id": "E9501-A001-R0001"},
    {"snapshot": "0" * 64}])
def test_invalid_comparison_references(change):
    c = context_for()
    with pytest.raises(ValueError):
        ValidationService().review(c, ReviewSubmission((replace(selection(c.review_targets[0]), **change),)))


def test_branch_cycle_and_cross_target_revision_rejected():
    c = context_for()
    t = c.review_targets[0]
    d = decision(t)
    second = replace(d, validation_id="VAL-002", supersedes=d.validation_id)
    branch = replace(d, validation_id="VAL-003", supersedes=d.validation_id)
    with pytest.raises(ValueError, match="branching"):
        ValidationService().review(c, ReviewSubmission((selection(t),), (d, second, branch)))
    with pytest.raises(ValueError, match="root"):
        ValidationService().review(c, ReviewSubmission((selection(t),), (replace(d, supersedes="VAL-002"), second)))
    with pytest.raises(ValueError):
        ValidationService().review(c, ReviewSubmission((selection(t),), (replace(d, supersedes="VAL-MISSING"),)))


def test_submission_types_duration_bounds_and_forged_result():
    t = context_for().review_targets[0]
    for tolerance in (1, timedelta(days=2), timedelta(seconds=-1)):
        with pytest.raises(ValueError):
            selection(t, tolerance=tolerance)
    with pytest.raises(TypeError):
        ReviewSubmission(comparisons=[])
    with pytest.raises(ValueError):
        ValidationService().verify_result(replace(reviewed(), validated_findings=()))


def test_actual_origin_requires_submitted_review_and_no_demo_policy():
    p, r = config_record(), config_record("E9502")
    p, r = replace(p, meta=replace(p.meta, origin=EvidenceOrigin.CONTROLLED)), replace(r, meta=replace(r.meta, origin=EvidenceOrigin.OBSERVED))
    c = context_for((p,), (r,), policy=criterion(authority=CriterionAuthority.SUPERVISOR, authority_reference="SYNTHETIC-TEST-POLICY"))
    t = c.review_targets[0]
    s = selection(t)
    assert not ValidationService().review(c, ReviewSubmission((s,))).comparisons[0].independent_support
    s = replace(s, origin_rationale="Simulated unit test of compatible controlled/observed populations")
    simulated = ValidationService().review(c, ReviewSubmission((s,), (decision(t),)))
    assert simulated.validated_findings[0].demonstration_only
    # Constructed unit input exercises submitted status; it is not a real review.
    d = decision(t, review_origin=ReviewOrigin.SUBMITTED)
    actual = ValidationService().review(c, ReviewSubmission((s,), (d,)))
    assert not actual.validated_findings[0].demonstration_only
    assert actual.summary.actual_significant_validations == 1 and not actual.summary.academic_validation_ready


def test_duplicate_reanalysis_does_not_inflate_academic_readiness():
    p, r = config_record(), config_record("E9502")
    p, r = replace(p, meta=replace(p.meta, origin=EvidenceOrigin.CONTROLLED)), replace(r, meta=replace(r.meta, origin=EvidenceOrigin.CONTROLLED))
    c = context_for((p,), (r,), policy=criterion(authority=CriterionAuthority.SUPERVISOR, authority_reference="SYNTHETIC-TEST-POLICY"))
    c = ValidationService().prepare(c.investigation_id, c.runs + (replace(c.runs[0], analysis_run_id="second-run"),),
                                    independent_evidence=c.independent_evidence, artifacts=c.artifacts)
    ss = tuple(selection(t, name=f"CMP-{i:03d}") for i, t in enumerate(c.review_targets, 1))
    ds = tuple(decision(t, (s.comparison_id,), validation_id=f"VAL-{i:03d}", review_origin=ReviewOrigin.SUBMITTED)
               for i, (s, t) in enumerate(zip(ss, c.review_targets), 1))
    result = ValidationService().review(c, ReviewSubmission(ss, ds))
    assert len(result.validated_findings) == 2 and result.summary.actual_significant_validations == 1


def test_incomplete_input_is_retained_not_fabricated():
    c = context_for()
    independent = replace(c.independent_evidence, not_attempted=("E9599-A001",))
    c = ValidationService().prepare(c.investigation_id, c.runs, independent_evidence=independent, artifacts=c.artifacts)
    assert not c.input_complete and any("unattempted" in s for s in c.inherited_limitations)
    assert ValidationService().review(c).summary.pending == 1


def test_conflicting_or_nonapplicable_configuration_cannot_be_confirmed():
    p = (config_record(), config_record(number=2, value=True))
    r = (config_record("E9502"), config_record("E9502", number=2, value=True))
    c = context_for(p, r)
    t = c.review_targets[0]
    ss = (selection(t), selection(t, t.primary_record_ids[1], "E9502-A001-R0002", "CMP-002"))
    with pytest.raises(ValueError, match="unresolved or non-applicable"):
        ValidationService().review(c, ReviewSubmission(ss, (decision(t, ("CMP-001", "CMP-002")),)))


def pipeline_context(tmp_path):
    """Actual synthetic acquisition/preservation/normalization; reused by DEV-09 tests."""
    inputs = (("E9511", "synthetic_auth_analytics.jsonl", SourceSchema.JOURNAL),
              ("E9512", "synthetic_validation_references.csv", SourceSchema.LAB_REFERENCE),
              ("E9513", "synthetic_configuration_analytics.csv", SourceSchema.CONFIGURATION),
              ("E9514", "synthetic_validation_configuration.csv", SourceSchema.CONFIGURATION))
    sources = tuple(EvidenceSource(sid, "Synthetic validation evidence", schema.value, str((FIXTURES / filename).resolve()),
                                  EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL,
                                  limitations=("Simulated engineering data, not actual laboratory evidence",)) for sid, filename, schema in inputs)
    registry = SourceRegistry(sources)
    store = PreservationService(tmp_path / "preserved", registry)
    normalized, artifacts = [], []
    for source, (_, filename, schema) in zip(sources, inputs):
        raw = (FIXTURES / filename).read_bytes()
        acquired = AcquisitionService(registry).acquire(source.source_id)
        assert not acquired.failures
        preserved = store.preserve_batch(acquired)
        assert not preserved.failures
        a, = preserved.artifacts
        artifacts.append(a)
        assert store.verify(a.artifact_id).status is IntegrityStatus.VERIFIED
        normalized.append(NormalizationService(store).normalize(NormalizationSpec(a.artifact_id, schema)))
        assert raw == (store.root / a.preserved_path).read_bytes() == (FIXTURES / filename).read_bytes()
    runs = (AnalysisRun("synthetic-auth-run", AuthenticationAnalytics().analyze(normalized[0]), normalized[0]),
            AnalysisRun("synthetic-control-run", ConfigurationAnalytics(demonstration_criteria()).analyze(normalized[2]), normalized[2]))
    return ValidationService().prepare("SYNTH-PIPELINE", runs,
        independent_evidence=NormalizationBatch((normalized[1], normalized[3])), artifacts=tuple(artifacts))


def pipeline_review(context):
    selections, decisions = [], []
    for t in context.review_targets:
        o = t.observation
        if t.reference.observation_category is ObservationCategory.AUTHENTICATION:
            if o.rule_id != "AUTH-002":
                continue
            primary = dict(zip((1, 3, 4, 5, 6, 7), range(1, 7)))
            pairs = [(rid, f"E9512-A001-R{primary[int(rid.split('-R')[1])]:04d}") for rid in t.primary_record_ids]
        else:
            if not (o.criterion.control_id == "password_authentication" and t.asset_id in ("SYNTH-ACTIVE", "SYNTH-PASSWORD-ENABLED")):
                continue
            pairs = [(rid, f"E9514-A001-R{int(rid.split('-R')[1])-4:04d}") for rid in t.primary_record_ids]
        own = []
        for rid, independent in pairs:
            s = selection(t, rid, independent, f"CMP-{len(selections)+1:03d}")
            selections.append(s)
            own.append(s.comparison_id)
        decisions.append(decision(t, tuple(own), validation_id=f"VAL-{len(decisions)+1:03d}", reviewed_at=STAMP + timedelta(days=2)))
    # A real generated conflicting assessment remains explicitly inconclusive.
    t = next(t for t in context.review_targets if t.asset_id == "SYNTH-CONFLICT" and t.observation.criterion.control_id == "password_authentication")
    decisions.append(decision(t, (), validation_id="VAL-004", status=ValidationStatus.INCONCLUSIVE, confidence=Confidence.LOW,
        discrepancies=(Discrepancy("Synthetic conflicting primary control reports require independent resolution", t.primary_record_ids),)))
    return ValidationService().review(context, ReviewSubmission(tuple(selections), tuple(decisions)))


def test_academic_validation_demonstrations(tmp_path, capsys):
    context = pipeline_context(tmp_path)
    result = pipeline_review(context)
    assert len(result.validated_findings) == 3
    assert result.summary.inconclusive == 1 and result.summary.pending > 0
    assert not result.summary.academic_validation_ready
    assert all(f.demonstration_only and f.review_origin is ReviewOrigin.SIMULATED for f in result.validated_findings)
    assert result == pipeline_review(context)
    view = validation_to_dict(result)
    summary = dict(artifacts=[a.artifact_id for a in context.artifacts], findings=view["validated_findings"],
                   summary=view["summary"], comparisons=[{"id":c.selection.comparison_id,"outcome":c.outcome.value,
                   "delta_us":c.time_difference_microseconds} for c in result.comparisons])
    with capsys.disabled():
        print("DEV08_DEMO=" + json.dumps(summary, sort_keys=True))
