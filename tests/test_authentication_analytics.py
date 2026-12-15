"""Synthetic, deterministic authentication analytics and complete pipeline checks."""

import json
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from cerbi.acquisition import AcquisitionService, SourceRegistry
from cerbi.analytics import (
    AnalysisStatus, AnalyticsLimitError, AnalyticsLimits, AuthenticationAnalytics,
    AuthenticationRuleConfig, analysis_to_dict,
)
from cerbi.models import AcquisitionMethod, EvidenceOrigin, EvidenceSource
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, DuplicateKind, DuplicateRelation,
    EventType, ExternalClaim, LaboratoryReference, NormalizationBatch, NormalizationFailure,
    NormalizationIssue, NormalizationResult, NormalizationService, NormalizationSpec,
    Outcome, RecordCategory, RecordMetadata, ReferenceBasis, SourceSchema,
)
from cerbi.preservation import IntegrityStatus, PreservationService

STAMP = datetime(2026, 1, 1, tzinfo=UTC)
FIXTURES = Path(__file__).parent / "fixtures"


def event(index=1, seconds=0, *, source="E9300", artifact="A001", origin=EvidenceOrigin.SYNTHETIC,
          asset="SYNTH-ANALYTICS-01", service="ssh", username="demo", address="192.0.2.10",
          outcome=Outcome.FAILURE, kind=EventType.AUTHENTICATION, native=None, timestamp=True):
    aid = f"{source}-{artifact}"
    meta = RecordMetadata(f"{aid}-R{index:04d}", source, aid, f"line:{index}", origin,
                          RecordCategory.AUTHENTICATION, asset, service,
                          STAMP + timedelta(seconds=seconds) if timestamp else None)
    return AuthenticationEvent(meta, outcome, kind, username, address, message="Synthetic private raw text", native_event_id=native)


def failures(count=5, **kwargs):
    return tuple(event(index + 1, index, **kwargs) for index in range(count))


def context(records=(), relations=(), *, issues=(), input_failures=(), not_attempted=()):
    by_artifact = {}
    for record in records:
        by_artifact.setdefault(record.meta.artifact_id, []).append(record)
    for item in issues + input_failures:
        by_artifact.setdefault(item.artifact_id, [])
    if not by_artifact:
        by_artifact["E9300-A001"] = []
    return NormalizationBatch(tuple(NormalizationResult(
        aid, tuple(items), tuple(i for i in issues if i.artifact_id == aid),
        tuple(f for f in input_failures if f.artifact_id == aid),
        tuple(r for r in relations if r.record_id.startswith(aid + "-R")),
    ) for aid, items in by_artifact.items()), not_attempted)


def analyze(records=(), relations=(), *, config=None, **kwargs):
    return AuthenticationAnalytics(config=config).analyze(context(records, relations, **kwargs))


def relation(left, right, kind=DuplicateKind.DUPLICATE):
    return DuplicateRelation(left.meta.record_id, right.meta.record_id, kind)


def rule(result, rid):
    return tuple(o for o in result.observations if o.rule_id == rid)


@pytest.mark.parametrize("outcome", [Outcome.FAILURE, Outcome.SUCCESS])
def test_known_attempt_is_eligible_and_zero_matches_are_successful(outcome):
    result = analyze((event(outcome=outcome),))
    assert result.processing_status is AnalysisStatus.COMPLETE
    assert not result.observations and not result.exclusions
    summary, = result.summaries
    assert summary.authentication_attempts == summary.rule_eligible_records == 1
    assert summary.failure_ratio == (1 if outcome is Outcome.FAILURE else 0)


@pytest.mark.parametrize("kwargs,reason", [
    ({"outcome": Outcome.UNKNOWN}, "unknown_outcome"),
    ({"timestamp": False}, "missing_timestamp"),
    ({"asset": None}, "missing_asset"), ({"service": None}, "missing_service"),
    ({"username": None}, "missing_username"), ({"address": None}, "missing_source_address"),
    ({"address": "unverified-host"}, "invalid_source_address"),
    ({"service": "custom-auth"}, "unsupported_service"),
])
def test_missing_rule_fields_keep_descriptive_attempts(kwargs, reason):
    result = analyze((event(**kwargs),))
    assert result.processing_status is AnalysisStatus.INSUFFICIENT_INPUT
    assert reason in result.exclusions[0].reasons
    assert result.summaries[0].authentication_attempts == 1
    assert result.summaries[0].logical_records == 1
    assert result.summaries[0].rule_excluded_logical_records == 1


@pytest.mark.parametrize("kind,metric", [
    (EventType.SESSION_OPENED, "session_events"), (EventType.SESSION_CLOSED, "session_events"),
    (EventType.AUTHORIZATION, "authorization_events"), (EventType.UNKNOWN, "unknown_event_categories"),
])
def test_non_attempt_categories_are_never_successes(kind, metric):
    result = analyze((event(kind=kind, outcome=Outcome.UNKNOWN),))
    summary, = result.summaries
    assert getattr(summary, metric) == 1
    assert summary.authentication_attempts == 0 and summary.failure_ratio is None
    assert result.exclusions[0].reasons == ("not_authentication_attempt",)


@pytest.mark.parametrize("service", ["sudo", "login"])
def test_local_services_allow_missing_remote_address(service):
    result = analyze(failures(service=service, address=None) + (event(6, 6, service=service, address=None, outcome=Outcome.SUCCESS),))
    assert [o.rule_id for o in result.observations] == ["AUTH-001", "AUTH-002"]
    assert all(o.group.source_address is None for o in result.observations)


def test_non_authentication_canonical_records_do_not_enter_activity_counts():
    meta = event().meta
    records = (
        ConfigurationObservation(replace(meta, category=RecordCategory.CONFIGURATION), "synthetic-control", False),
        LaboratoryReference(replace(meta, record_id="E9300-A001-R0002", category=RecordCategory.LAB_REFERENCE),
                            "synthetic-reference", ReferenceBasis.EXPECTED, Outcome.SUCCESS),
        ExternalClaim(replace(meta, record_id="E9300-A001-R0003", category=RecordCategory.EXTERNAL_CLAIM, timestamp=None),
                      "synthetic-claim", "Synthetic claim", "Synthetic publication"),
    )
    result = analyze(records)
    assert result.non_authentication_records == 3
    assert not result.summaries and not result.observations
    assert len(result.exclusions) == 3 and result.processing_status is AnalysisStatus.INSUFFICIENT_INPUT


def test_duplicates_count_once_and_keep_actual_provenance():
    first = event(native="cursor-1")
    duplicate = replace(first, meta=replace(first.meta, record_id="E9300-A001-R0006", source_locator="line:6"))
    records = (first,) + failures()[1:] + (duplicate, event(7, 6, outcome=Outcome.SUCCESS))
    result = analyze(records, (relation(duplicate, first),))
    summary, = result.summaries
    assert (summary.raw_records, summary.logical_records, summary.known_failures, summary.duplicate_records) == (7, 6, 5, 1)
    assert result.identity_groups[0].representative_record_id == first.meta.record_id
    assert all(o.duplicate_records == (duplicate.meta,) for o in result.observations)
    assert result.observations[0].failure_count == 5


def test_duplicates_cannot_create_a_false_threshold():
    first = event(native="same")
    copies = tuple(replace(first, meta=replace(first.meta, record_id=f"E9300-A001-R{i:04d}")) for i in range(2, 7))
    result = analyze((first,) + copies, tuple(relation(copy, first) for copy in copies))
    assert not result.observations
    assert result.summaries[0].known_failures == 1


def test_repeated_identical_looking_events_without_identity_are_distinct():
    result = analyze(tuple(event(i) for i in range(1, 6)))
    assert result.observations[0].failure_count == 5
    assert result.summaries[0].duplicate_records == 0


def test_transitive_duplicate_conflict_excludes_entire_group_and_no_truth_is_selected():
    first = event(native="native")
    duplicate = replace(first, meta=replace(first.meta, record_id="E9300-A001-R0002"))
    conflict = event(3, native="native", username="other")
    last = replace(conflict, meta=replace(conflict.meta, record_id="E9300-A001-R0004"))
    rels = (relation(duplicate, first), relation(conflict, duplicate, DuplicateKind.CONFLICT), relation(last, conflict))
    result = analyze((first, duplicate, conflict, last) + (event(5),), rels)
    assert result.identity_groups[0].representative_record_id is None
    assert set(result.identity_groups[0].record_ids) == {e.meta.record_id for e in (first, duplicate, conflict, last)}
    assert result.summaries[0].conflict_records == 4
    assert result.summaries[0].known_failures == 1 and result.summaries[0].duplicate_records == 0
    assert result.processing_status is AnalysisStatus.PARTIAL and not result.observations


def test_cross_artifact_duplicate_provenance_and_order_independence():
    first = event(native="native")
    duplicate = event(1, artifact="A002", native="native")
    batch = context((duplicate, first) + failures()[1:], (relation(duplicate, first),))
    result = AuthenticationAnalytics().analyze(batch)
    assert result.observations[0].supporting_artifact_ids == ("E9300-A001", "E9300-A002")
    assert result == AuthenticationAnalytics().analyze(replace(batch, results=tuple(reversed(batch.results))))


@pytest.mark.parametrize("case", ["dangling", "self", "missing_identity", "wrong_source", "wrong_origin", "wrong_content", "missing_relations", "non_auth_endpoint", "wrong_kind", "wrong_owner"])
def test_inconsistent_duplicate_context_is_explicitly_rejected(case):
    first = event(native="native")
    second = event(2, native="native")
    rel = relation(second, first)
    if case == "dangling":
        rel = replace(rel, related_record_id="E9300-A001-R9999")
    elif case == "self":
        rel = relation(second, second)
    elif case == "missing_identity":
        second = replace(second, native_event_id=None)
    elif case == "wrong_source":
        second = event(2, source="E9301", native="native")
        rel = relation(second, first)
    elif case == "wrong_origin":
        second = event(2, origin=EvidenceOrigin.OBSERVED, native="native")
    elif case == "wrong_content":
        second = replace(second, outcome=Outcome.SUCCESS)
    elif case == "non_auth_endpoint":
        second = ConfigurationObservation(replace(second.meta, category=RecordCategory.CONFIGURATION), "control", False)
    elif case == "wrong_kind":
        rel = replace(rel, kind="duplicate")
    elif case == "wrong_owner":
        rel = replace(rel, record_id="E9300-A001-R9999")
    batch = context((first, second), () if case == "missing_relations" else (rel,))
    with pytest.raises((ValueError, TypeError)):
        AuthenticationAnalytics().analyze(batch)


def test_summaries_keep_asset_service_origin_source_populations_separate():
    records = (event(), event(2, 2, outcome=Outcome.SUCCESS), event(3, 3, outcome=Outcome.UNKNOWN),
               event(4, 4, asset="second"), event(5, 5, service="sudo", address=None),
               event(6, 6, origin=EvidenceOrigin.CONTROLLED), event(7, 7, source="E9301"))
    result = analyze(records)
    assert len(result.summaries) == 5
    summary = next(s for s in result.summaries if s.evidence_origin is EvidenceOrigin.SYNTHETIC and s.source_id == "E9300" and s.asset_id == "SYNTH-ANALYTICS-01" and s.service == "ssh")
    assert (summary.known_failures, summary.known_successes, summary.unknown_outcomes) == (1, 1, 1)
    assert summary.failure_ratio == .5
    assert (summary.first_authentication_at, summary.last_authentication_at) == (STAMP, STAMP + timedelta(seconds=3))


def test_external_authentication_never_enters_known_activity_counts():
    result = analyze(failures(origin=EvidenceOrigin.EXTERNAL))
    summary, = result.summaries
    assert summary.raw_records == summary.external_records == 5
    assert summary.logical_records == summary.authentication_attempts == summary.known_failures == 0
    assert not result.observations and summary.failure_ratio is None


@pytest.mark.parametrize("count,expected", [(0, 0), (1, 0), (4, 0), (5, 1), (6, 1), (20, 1)])
def test_failure_threshold_and_one_episode_emission(count, expected):
    result = analyze(failures(count))
    assert len(rule(result, "AUTH-001")) == expected
    if expected:
        assert result.observations[0].failure_count == count


@pytest.mark.parametrize("last_second,expected", [(600, 1), (600.000001, 0), (599.999999, 1)])
def test_failure_window_inclusive_boundary(last_second, expected):
    records = (event(1, 0), event(2, 150), event(3, 300), event(4, 450), event(5, last_second))
    assert len(analyze(records).observations) == expected


def test_sliding_search_discards_old_prefix_before_qualification():
    result = analyze((event(1, -700),) + tuple(event(i + 2, i) for i in range(5)))
    observation, = result.observations
    assert observation.failure_record_ids == tuple(f"E9300-A001-R{i:04d}" for i in range(2, 7))


def test_disjoint_episodes_reset_after_fixed_start_window():
    records = failures(6) + tuple(event(i + 7, 601 + i) for i in range(5))
    result = analyze(records)
    assert [o.failure_count for o in result.observations] == [6, 5]
    assert not set(result.observations[0].supporting_record_ids) & set(result.observations[1].supporting_record_ids)
    assert result == analyze(tuple(reversed(records)))


@pytest.mark.parametrize("different", [
    {"username": "other"}, {"asset": "other"}, {"service": "sudo"}, {"address": "192.0.2.11"},
    {"source": "E9301"}, {"origin": EvidenceOrigin.OBSERVED}, {"origin": EvidenceOrigin.CONTROLLED},
])
def test_different_groups_cannot_combine_to_meet_threshold(different):
    assert not analyze(failures(4) + (event(5, 5, **different),)).observations


def test_equal_timestamps_unsorted_input_utc_and_ids_are_deterministic():
    records = tuple(event(i, 0) for i in range(1, 6))
    altered = tuple(replace(e, meta=replace(e.meta, timestamp=e.meta.timestamp.astimezone(timezone(timedelta(hours=3))))) for e in reversed(records))
    result = analyze(records)
    assert result == analyze(altered)
    assert result.observations[0].observation_id == "OBS-001"
    assert result.observations[0].event_window_start.tzinfo is UTC


@pytest.mark.parametrize("success_second,expected", [(-1, 0), (4, 0), (4.000001, 1), (304, 1), (304.000001, 0)])
def test_follow_up_strict_start_inclusive_end(success_second, expected):
    result = analyze(failures() + (event(6, success_second, outcome=Outcome.SUCCESS),))
    assert len(rule(result, "AUTH-002")) == expected
    if expected:
        observation = rule(result, "AUTH-002")[0]
        assert observation.elapsed_since_last_failure == timedelta(seconds=success_second - 4)
        assert observation.related_observation_ids == ("OBS-001",)
        assert observation.success_record_id == "E9300-A001-R0006"


@pytest.mark.parametrize("different", [
    {"username": "other"}, {"asset": "other"}, {"service": "sudo"}, {"address": "192.0.2.11"},
    {"source": "E9301"}, {"origin": EvidenceOrigin.CONTROLLED},
    {"kind": EventType.SESSION_OPENED, "outcome": Outcome.UNKNOWN},
])
def test_success_requires_same_group_and_authentication_attempt(different):
    kwargs = {"outcome": Outcome.SUCCESS, **different}
    assert not rule(analyze(failures() + (event(6, 6, **kwargs),)), "AUTH-002")


def test_success_requires_qualifying_sequence():
    assert not analyze(failures(4) + (event(5, 6, outcome=Outcome.SUCCESS),)).observations


def test_first_success_only_and_duplicate_success_provenance():
    success = event(6, 6, outcome=Outcome.SUCCESS, native="success")
    duplicate = replace(success, meta=replace(success.meta, record_id="E9300-A001-R0007"))
    result = analyze(failures() + (success, duplicate, event(8, 7, outcome=Outcome.SUCCESS)), (relation(duplicate, success),))
    observation, = rule(result, "AUTH-002")
    assert observation.success_record_id == success.meta.record_id
    assert observation.duplicate_records == (duplicate.meta,)


def test_conflicting_success_cannot_support_follow_up():
    success = event(6, 6, outcome=Outcome.SUCCESS, native="success")
    conflict = event(7, 6, outcome=Outcome.FAILURE, native="success")
    result = analyze(failures() + (success, conflict), (relation(conflict, success, DuplicateKind.CONFLICT),))
    assert len(rule(result, "AUTH-001")) == 1 and not rule(result, "AUTH-002")
    assert result.summaries[0].known_successes == 0


def test_multiple_episodes_use_success_once_in_chronological_episode_order():
    config = AuthenticationRuleConfig(failure_threshold=2, failure_window=timedelta(seconds=10), follow_up_window=timedelta(seconds=30))
    records = (event(1, 0), event(2, 1), event(3, 11), event(4, 12),
               event(5, 13, outcome=Outcome.SUCCESS), event(6, 14, outcome=Outcome.SUCCESS))
    result = analyze(records, config=config)
    assert [o.observation_id for o in result.observations] == ["OBS-001", "OBS-002", "OBS-003", "OBS-004"]
    assert [o.success_record_id for o in rule(result, "AUTH-002")] == [records[4].meta.record_id, records[5].meta.record_id]
    assert result.observations[3].related_observation_ids == ("OBS-003",)


def test_intervening_success_does_not_end_failure_episode():
    result = analyze(failures(6) + (event(7, 4.5, outcome=Outcome.SUCCESS), event(8, 6, outcome=Outcome.SUCCESS)))
    assert rule(result, "AUTH-001")[0].failure_count == 6
    assert rule(result, "AUTH-002")[0].success_record_id.endswith("R0008")


@pytest.mark.parametrize("value,error", [(True, TypeError), (2.0, TypeError), (None, TypeError), (1, ValueError), (0, ValueError), (-1, ValueError)])
def test_invalid_thresholds(value, error):
    with pytest.raises(error):
        AuthenticationRuleConfig(failure_threshold=value)


@pytest.mark.parametrize("field", ["failure_window", "follow_up_window"])
@pytest.mark.parametrize("value", [timedelta(0), timedelta(seconds=-1), True, 10, float("inf"), float("nan"), None])
def test_invalid_intervals(field, value):
    with pytest.raises((ValueError, TypeError)):
        AuthenticationRuleConfig(**{field: value})


def test_effective_custom_parameters_and_observation_immutability():
    config = AuthenticationRuleConfig(2, timedelta(seconds=1), timedelta(seconds=2))
    observation = analyze(failures(2), config=config).observations[0]
    assert observation.rule_parameters == config and observation.failure_count == 2
    with pytest.raises(FrozenInstanceError):
        observation.rule_id = "AUTH-003"
    with pytest.raises(FrozenInstanceError):
        config.failure_threshold = 3
    assert not hasattr(observation, "__dict__")


@pytest.mark.parametrize("changes", [
    {"observation_id": "OBS-000"}, {"observation_id": "AUTH-001"}, {"rule_id": "AUTH-003"},
    {"event_window_start": datetime(2026, 1, 1)}, {"event_window_end": STAMP},
    {"failure_record_ids": ("E9300-A001-R9999",)}, {"supporting_records": ()},
    {"duplicate_records": []}, {"analytical_limitations": ["mutable"]},
])
def test_observation_invariants(changes):
    observation = analyze(failures()).observations[0]
    with pytest.raises((TypeError, ValueError)):
        replace(observation, **changes)


def test_observation_rejects_inconsistent_context_elapsed_and_related_ids():
    first, second = analyze(failures() + (event(6, 6, outcome=Outcome.SUCCESS),)).observations
    with pytest.raises(ValueError):
        replace(first, group=replace(first.group, source_id="E9301"))
    with pytest.raises(ValueError):
        replace(second, elapsed_since_last_failure=timedelta(seconds=3))
    with pytest.raises(ValueError):
        replace(second, related_observation_ids=(second.observation_id,))
    with pytest.raises(ValueError):
        replace(second, supporting_records=second.supporting_records + (second.supporting_records[0],))


def test_machine_output_contains_metrics_parameters_provenance_and_no_raw_text():
    result = analyze(failures() + (event(6, 6, outcome=Outcome.SUCCESS),))
    output = analysis_to_dict(result)
    encoded = json.dumps(output, allow_nan=False, sort_keys=True)
    assert "Synthetic private raw text" not in encoded
    observation = output["observations"][1]
    assert observation["rule_parameters"] == {"failure_threshold": 5, "failure_window": 600.0, "follow_up_window": 300.0}
    assert observation["failure_count"] == 5 and observation["elapsed_since_last_failure"] == 2
    assert observation["supporting_source_ids"] == ["E9300"]
    assert observation["group"]["evidence_origin"] == "synthetic"
    assert observation["supporting_records"][0]["source_locator"] == "line:1"
    assert encoded == json.dumps(analysis_to_dict(analyze(tuple(reversed(failures() + (event(6, 6, outcome=Outcome.SUCCESS),))))), allow_nan=False, sort_keys=True)


def test_inherited_issues_failures_unattempted_and_partial_observations_are_preserved():
    issue = NormalizationIssue("E9300-A001", "E9300", "line:50", "SyntheticIssue", "PRIVATE DIAGNOSTIC")
    failure = NormalizationFailure("E9301-A001", "E9301", "SyntheticFailure", "Synthetic failure")
    result = analyze(failures(), issues=(issue,), input_failures=(failure,), not_attempted=("E9302-A001",))
    assert result.processing_status is AnalysisStatus.PARTIAL and not result.input_complete
    assert result.inherited_input_issues == (issue,)
    assert result.inherited_input_failures == (failure,)
    assert result.not_attempted_artifact_ids == ("E9302-A001",)
    assert result.observations and result.observations[0].analytical_limitations == result.analytical_limitations
    assert "PRIVATE DIAGNOSTIC" not in json.dumps(analysis_to_dict(result))


def test_empty_valid_failed_and_missing_artifact_inputs_are_distinguished():
    empty = analyze()
    assert empty.input_complete and empty.processing_status is AnalysisStatus.INSUFFICIENT_INPUT
    failed = analyze(input_failures=(NormalizationFailure("E9300-A001", "E9300", "Failure", "Synthetic"),))
    assert failed.processing_status is AnalysisStatus.FAILED and not failed.input_complete
    unattempted = AuthenticationAnalytics().analyze(NormalizationBatch((), ("E9300-A001",)))
    assert unattempted.processing_status is AnalysisStatus.INSUFFICIENT_INPUT and not unattempted.input_complete


@pytest.mark.parametrize("value", ["raw.jsonl", Path("raw.jsonl"), [], (), None])
def test_public_boundary_rejects_raw_paths_and_context_free_events(value):
    with pytest.raises(TypeError):
        AuthenticationAnalytics().analyze(value)


def test_single_result_contract_and_malformed_carriers():
    normal = context(failures()).results[0]
    assert AuthenticationAnalytics().analyze(normal).observations
    for value in (replace(normal, records=list(normal.records)),
                  replace(normal, artifact_id="E9301-A001"),
                  replace(normal, records=normal.records + (normal.records[0],)),
                  replace(normal, input_bytes=True),
                  NormalizationBatch((normal, normal)),
                  NormalizationBatch((normal,), (normal.artifact_id,))):
        with pytest.raises((TypeError, ValueError)):
            AuthenticationAnalytics().analyze(value)


@pytest.mark.parametrize("name", ["max_artifacts", "max_records", "max_relationships", "max_diagnostics"])
def test_resource_limits_refuse_whole_analysis_explicitly(name):
    first = event(native="same")
    second = replace(first, meta=replace(first.meta, record_id="E9300-A001-R0002"))
    third = replace(first, meta=replace(first.meta, record_id="E9300-A001-R0003"))
    issues = tuple(NormalizationIssue("E9300-A001", "E9300", f"line:{i}", "Synthetic", "Synthetic") for i in range(2))
    batch = context((first, second, third), (relation(second, first), relation(third, first)), issues=issues, not_attempted=("E9301-A001",))
    with pytest.raises(AnalyticsLimitError, match=name):
        AuthenticationAnalytics(limits=AnalyticsLimits(**{name: 1})).analyze(batch)


@pytest.mark.parametrize("value", [True, 0, -1, 1.5])
def test_limit_configuration_rejects_invalid_values(value):
    with pytest.raises((TypeError, ValueError)):
        AnalyticsLimits(max_records=value)


def test_default_twenty_thousand_record_capacity():
    result = analyze(tuple(event(i) for i in range(1, 20_001)))
    assert result.summaries[0].known_failures == 20_000
    assert len(result.observations) == 1 and result.observations[0].failure_count == 20_000


def test_unexpected_programming_defect_is_not_converted_to_empty_success(monkeypatch):
    def broken(*args):
        raise RuntimeError("Synthetic programming defect")
    monkeypatch.setattr("cerbi.analytics.service.detect", broken)
    with pytest.raises(RuntimeError, match="Synthetic programming defect"):
        analyze(failures())


def test_datetime_extremes_do_not_overflow_window_arithmetic():
    config = AuthenticationRuleConfig(2, timedelta.max, timedelta.max)
    first = replace(event(1), meta=replace(event(1).meta, timestamp=datetime.min.replace(tzinfo=UTC)))
    second = replace(event(2), meta=replace(event(2).meta, timestamp=datetime.max.replace(tzinfo=UTC)))
    result = analyze((first, second), config=config)
    assert result.observations[0].failure_count == 2


def test_conflict_after_duplicate_chain_is_order_independent():
    first = event(native="native")
    duplicate = event(2, native="native")
    conflict = event(3, native="native", username="other")
    relations = (relation(duplicate, first), relation(conflict, duplicate, DuplicateKind.CONFLICT))
    assert analyze((first, duplicate, conflict), relations) == analyze((conflict, duplicate, first), tuple(reversed(relations)))


def test_real_normalization_batch_cross_artifact_duplicate_and_conflict(tmp_path):
    paths = [tmp_path / name for name in ("first.jsonl", "duplicate.jsonl", "conflict.jsonl")]
    first_line = (FIXTURES / "synthetic_auth_analytics.jsonl").read_text(encoding="utf-8").splitlines()[0]
    paths[0].write_text(first_line + "\n", encoding="utf-8")
    paths[1].write_text(first_line + "\n", encoding="utf-8")
    paths[2].write_text(first_line.replace("password for demo", "password for other-demo") + "\n", encoding="utf-8")
    source = EvidenceSource("E9303", "Synthetic overlapping journal exports", "journal_v1", str(tmp_path),
                            EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL)
    registry = SourceRegistry()
    registry.register(source, directory=True)
    acquired = AcquisitionService(registry).acquire(source.source_id)
    assert len(acquired.acquired) == 3 and not acquired.failures
    preservation = PreservationService(tmp_path / "preserved", registry)
    preserved = preservation.preserve_batch(acquired)
    assert len(preserved.artifacts) == 3 and not preserved.failures
    snapshot = {path: path.read_bytes() for path in preservation.root.rglob("*") if path.is_file()}
    # Identify the two identical artifacts before introducing the conflicting one.
    artifacts = {a.original_filename: a for a in preserved.artifacts}
    normalizer = NormalizationService(preservation)
    specs = tuple(NormalizationSpec(artifacts[name].artifact_id, SourceSchema.JOURNAL)
                  for name in ("first.jsonl", "duplicate.jsonl", "conflict.jsonl"))
    duplicate_batch = normalizer.normalize_many(specs[:2])
    result = AuthenticationAnalytics().analyze(duplicate_batch)
    assert result.summaries[0].known_failures == 1 and result.summaries[0].duplicate_records == 1
    assert len(result.identity_groups[0].record_ids) == 2
    conflict_batch = normalizer.normalize_many(specs)
    result = AuthenticationAnalytics().analyze(conflict_batch)
    assert result.summaries[0].known_failures == 0 and result.summaries[0].conflict_records == 3
    assert result.processing_status is AnalysisStatus.INSUFFICIENT_INPUT
    assert {path: path.read_bytes() for path in snapshot} == snapshot
    assert all(preservation.verify(a.artifact_id).status is IntegrityStatus.VERIFIED for a in preserved.artifacts)


def test_academic_acquisition_to_analytics_demonstrations(tmp_path, capsys):
    demonstrations = []
    for source_id, filename in (("E9301", "synthetic_auth_journal.jsonl"), ("E9302", "synthetic_auth_analytics.jsonl")):
        path = (FIXTURES / filename).resolve()
        original = path.read_bytes()
        source = EvidenceSource(source_id, "Synthetic analytics demonstration", "journal_v1", str(path),
                                EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL,
                                limitations=("Synthetic fixture; no actual laboratory activity",))
        registry = SourceRegistry([source])
        acquired = AcquisitionService(registry).acquire(source_id)
        assert not acquired.failures
        preservation = PreservationService(tmp_path / source_id, registry)
        preserved = preservation.preserve_batch(acquired)
        assert not preserved.failures and not preserved.acquisition_failures
        artifact, = preserved.artifacts
        manifest = preservation.root / "manifests" / f"{artifact.artifact_id}.json"
        manifest_before = manifest.read_bytes()
        normalizer = NormalizationService(preservation)
        spec = NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL)
        normalized = normalizer.normalize(spec)
        analytics = AuthenticationAnalytics()
        result = analytics.analyze(normalized)
        assert result == analytics.analyze(normalizer.normalize(spec))
        assert path.read_bytes() == (preservation.root / artifact.preserved_path).read_bytes() == original
        assert manifest.read_bytes() == manifest_before
        assert preservation.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
        available = {r.meta.record_id: r.meta for r in normalized.records}
        for observation in result.observations:
            assert observation.group.evidence_origin is EvidenceOrigin.SYNTHETIC
            assert all(available[ref.record_id] == ref for ref in observation.supporting_records + observation.duplicate_records)
        if source_id == "E9301":
            assert len(normalized.records) == 11 and len(normalized.issues) == 5
            assert len(normalized.duplicates) == 2
            assert sum(s.conflict_records for s in result.summaries) == 3
            assert sum(s.logical_records for s in result.summaries) == 8
            assert sum(s.known_failures for s in result.summaries) == 2
            assert not result.observations and result.processing_status is AnalysisStatus.PARTIAL
        else:
            assert [o.rule_id for o in result.observations] == ["AUTH-001", "AUTH-002"]
            assert result.observations[0].failure_count == 5
            assert result.observations[0].duplicate_records
            assert result.processing_status is AnalysisStatus.COMPLETE
        demonstrations.append(dict(source_id=source_id, artifact_id=artifact.artifact_id, sha256=artifact.sha256,
                                   normalized_record_ids=list(available), normalization_status=normalized.processing_status.value,
                                   normalization_issue_count=len(normalized.issues), analysis=analysis_to_dict(result)))
    (tmp_path / "analytics-demonstration.json").write_text(json.dumps(demonstrations, indent=2), encoding="utf-8")
    with capsys.disabled():
        print("ANALYTICS DEMO " + json.dumps(demonstrations, sort_keys=True))
