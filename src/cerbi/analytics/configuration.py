"""Indexed snapshot assessment against explicit criteria; no raw-file access."""

from collections import defaultdict
from datetime import UTC, datetime

from cerbi.models import EvidenceOrigin, validate_timestamp
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, NormalizationBatch,
    NormalizationResult, ProcessingStatus, ValueScope,
)

from .configuration_models import (
    ApplicabilityEvaluation, ApplicabilityOutcome, AssessmentOutcome, AssessmentTarget,
    ConfigurationAnalysisResult, ConfigurationAssessment, ConfigurationLimits,
    ConfigurationSummary, UnassessedConfiguration,
)
from .criteria import ComparisonOperator, ControlCriterion, CriterionAuthority, Scalar, compare_value
from .eligibility import select_events
from .models import AnalysisStatus, AnalyticsLimitError
from .service import _input_context


LIMITATIONS = (
    "Assessments compare submitted evidence with submitted criteria; they are not independently validated findings or security/compliance scores.",
    "Equal snapshot timestamps establish the chosen comparison context, not source independence, clock accuracy or present system state.",
    "Repeated matching reports are retained as evidence references, not counted as independent corroboration.",
)


def _values(records: list[ConfigurationObservation]) -> tuple[Scalar | None, ...]:
    unique = {(type(record.observed_value).__name__, record.observed_value): record.observed_value for record in records}
    return tuple(value for _, value in sorted(unique.items(), key=lambda item: (item[0][0], repr(item[0][1]))))


def _state(
    records: list[ConfigurationObservation], expected: Scalar, scopes: tuple[ValueScope, ...],
    criterion: ControlCriterion, stamp: datetime | None, reference: datetime | None,
) -> tuple[AssessmentOutcome, str]:
    """Resolve only compatible scopes; scope disagreement is not a direct conflict."""
    if not records:
        return AssessmentOutcome.UNKNOWN, "missing_evidence"
    eligible = [record for record in records if record.value_scope in scopes]
    if not eligible:
        return AssessmentOutcome.UNKNOWN, "insufficient_scope"
    by_scope = defaultdict(list)
    for record in eligible:
        by_scope[record.value_scope].append(record)
    answers = []
    for scope_records in by_scope.values():
        valid = [r for r in scope_records if type(r.observed_value) is type(expected)]
        if len(_values(valid)) > 1:
            return AssessmentOutcome.CONFLICTING, "contradictory_values"
        if any(r.observed_value is None for r in scope_records):
            answers.append((AssessmentOutcome.UNKNOWN, "unknown_value"))
        elif len(valid) != len(scope_records):
            answers.append((AssessmentOutcome.UNKNOWN, "type_mismatch"))
        else:
            matched = compare_value(valid[0].observed_value, expected, ComparisonOperator.EQUALS)
            answers.append((AssessmentOutcome.SATISFIED if matched else AssessmentOutcome.NOT_SATISFIED, "comparison"))
    unknown = sorted(reason for outcome, reason in answers if outcome is AssessmentOutcome.UNKNOWN)
    if unknown:
        return AssessmentOutcome.UNKNOWN, unknown[0]
    if len({outcome for outcome, _ in answers}) > 1:
        return AssessmentOutcome.UNKNOWN, "different_scope_conditions"
    if stamp is None and (criterion.require_timestamp or criterion.max_evidence_age is not None):
        return AssessmentOutcome.UNKNOWN, "unknown_timestamp"
    if stamp is not None and reference is not None:
        if stamp > reference:
            return AssessmentOutcome.UNKNOWN, "future_evidence"
        if criterion.max_evidence_age is not None and reference - stamp > criterion.max_evidence_age:
            return AssessmentOutcome.UNKNOWN, "stale_evidence"
    return answers[0]


def _time_key(stamp: datetime | None) -> tuple:
    return stamp is None, stamp or datetime.min.replace(tzinfo=UTC)


class ConfigurationAnalytics:
    """CTRL-001 under caller-supplied criteria; demo criteria are never automatic."""

    def __init__(self, criteria: tuple[ControlCriterion, ...], *, limits: ConfigurationLimits | None = None) -> None:
        if limits is not None and not isinstance(limits, ConfigurationLimits):
            raise TypeError("limits must be ConfigurationLimits")
        self._limits = limits if limits is not None else ConfigurationLimits()
        if not isinstance(criteria, tuple):
            raise TypeError("criteria must be a tuple")
        if len(criteria) > self._limits.max_criteria:
            raise AnalyticsLimitError("configuration analysis exceeds max_criteria")
        if any(not isinstance(c, ControlCriterion) for c in criteria):
            raise TypeError("criteria must contain ControlCriterion records")
        if len({c.criterion_id for c in criteria}) != len(criteria):
            raise ValueError("criterion IDs must be unique, including across versions")
        self._criteria = tuple(sorted(criteria, key=lambda c: c.criterion_id))

    @property
    def criteria(self) -> tuple[ControlCriterion, ...]:
        return self._criteria

    @property
    def limits(self) -> ConfigurationLimits:
        return self._limits

    def analyze(
        self, value: NormalizationResult | NormalizationBatch, *,
        targets: tuple[AssessmentTarget, ...] | None = None,
        reference_time: datetime | None = None,
    ) -> ConfigurationAnalysisResult:
        """Assess every exact-time/scope snapshot; never silently select latest truth."""
        batch = _input_context(value, self.limits.input_limits)
        if reference_time is not None:
            validate_timestamp(reference_time)
            reference_time = reference_time.astimezone(UTC)
        if reference_time is None and any(c.max_evidence_age is not None for c in self.criteria):
            raise ValueError("freshness criteria require an explicit reference_time")
        if targets is not None:
            if not isinstance(targets, tuple) or any(not isinstance(t, AssessmentTarget) for t in targets):
                raise TypeError("targets must be a tuple of AssessmentTarget")
            if len(set(targets)) != len(targets):
                raise ValueError("assessment targets must be unique")
            if len(targets) > self.limits.max_targets:
                raise AnalyticsLimitError("configuration analysis exceeds max_targets")
        records = tuple(record for item in batch.results for record in item.records)
        configurations = tuple(sorted((r for r in records if isinstance(r, ConfigurationObservation)), key=lambda r: r.meta.record_id))
        relations = tuple(sorted((r for item in batch.results for r in item.duplicates),
                                 key=lambda r: (r.record_id, r.related_record_id, r.kind)))
        # DEV-05 relations describe authentication native identities only. Reuse
        # their validator without applying authentication counts to configurations.
        select_events(tuple(r for r in records if isinstance(r, AuthenticationEvent)), relations)
        index = defaultdict(lambda: defaultdict(list))
        available_targets = set()
        for record in configurations:
            if record.meta.asset_id is None or record.meta.service is None or record.meta.origin is EvidenceOrigin.EXTERNAL:
                continue
            target = AssessmentTarget(record.meta.asset_id, record.meta.service, record.meta.origin)
            available_targets.add(target)
            if len(available_targets) > self.limits.max_targets:
                raise AnalyticsLimitError("configuration input exceeds max_targets")
            index[(target, record.control_id)][(record.meta.timestamp, record.value_scope)].append(record)
        chosen = tuple(sorted(available_targets if targets is None else targets, key=AssessmentTarget.sort_key))
        complete = batch.processing_status is ProcessingStatus.COMPLETE
        limitations = list(LIMITATIONS)
        if not complete:
            limitations.append("Normalization input is incomplete; missing records or artifacts do not prove absent controls.")
        if any(r.meta.origin is EvidenceOrigin.SYNTHETIC for r in configurations) or any(t.evidence_origin is EvidenceOrigin.SYNTHETIC for t in chosen):
            limitations.append("Synthetic evidence demonstrates assessment behavior and is not an actual laboratory finding.")
        if any(r.meta.origin is EvidenceOrigin.EXTERNAL for r in configurations):
            limitations.append("External-origin configuration records are unassessed; external assertions do not establish internal state.")
        assessments = []
        used_controls, used_applicability = set(), set()
        visits = 0

        def charge(count: int) -> None:
            nonlocal visits
            visits += count
            if visits > self.limits.max_evidence_visits:
                raise AnalyticsLimitError("configuration analysis exceeds max_evidence_visits; no result returned")

        for criterion in self.criteria:
            relevant_targets = [t for t in chosen if t.service == criterion.service] or [None]
            for target in relevant_targets:
                control_index = index.get((target, criterion.control_id), {})
                prerequisite_indexes = [index.get((target, c.control_id), {}) for c in criterion.applicability]
                times = {stamp for stamp, _ in control_index}
                for prerequisite_index in prerequisite_indexes:
                    times.update(stamp for stamp, _ in prerequisite_index)
                if not times:
                    times.add(None)
                scopes_at_time = defaultdict(list)
                for stamp, scope in control_index:
                    scopes_at_time[stamp].append(scope)
                for stamp in sorted(times, key=_time_key):
                    for scope in sorted(scopes_at_time[stamp], key=lambda s: s.value) or [None]:
                        if len(assessments) >= self.limits.max_assessments:
                            raise AnalyticsLimitError("configuration analysis exceeds max_assessments; no result returned")
                        control_records = control_index.get((stamp, scope), [])
                        charge(len(control_records))
                        support = {r.meta.record_id: r.meta for r in control_records}
                        used_controls.update(support)
                        applicability = []
                        for condition, prerequisite_index in zip(criterion.applicability, prerequisite_indexes):
                            evidence = [r for candidate_scope in ValueScope for r in prerequisite_index.get((stamp, candidate_scope), [])]
                            charge(len(evidence))
                            support.update((r.meta.record_id, r.meta) for r in evidence)
                            used_applicability.update(r.meta.record_id for r in evidence)
                            answer, reason = _state(evidence, condition.expected_value, condition.acceptable_scopes,
                                                    criterion, stamp, reference_time)
                            applicable = {
                                AssessmentOutcome.SATISFIED: ApplicabilityOutcome.APPLICABLE,
                                AssessmentOutcome.NOT_SATISFIED: ApplicabilityOutcome.NOT_APPLICABLE,
                                AssessmentOutcome.UNKNOWN: ApplicabilityOutcome.UNKNOWN,
                                AssessmentOutcome.CONFLICTING: ApplicabilityOutcome.CONFLICTING,
                            }[answer]
                            applicability.append(ApplicabilityEvaluation(condition, applicable,
                                tuple(sorted(r.meta.record_id for r in evidence)), reason))
                        app_outcome = ApplicabilityOutcome.APPLICABLE
                        for candidate in (ApplicabilityOutcome.CONFLICTING, ApplicabilityOutcome.UNKNOWN, ApplicabilityOutcome.NOT_APPLICABLE):
                            if any(a.outcome is candidate for a in applicability):
                                app_outcome = candidate
                                break
                        if target is None or target.evidence_origin is EvidenceOrigin.EXTERNAL:
                            outcome, reason = AssessmentOutcome.UNKNOWN, "insufficient_assessment_context"
                            app_outcome = ApplicabilityOutcome.UNKNOWN
                        elif criterion.authority is CriterionAuthority.UNSPECIFIED:
                            outcome, reason = AssessmentOutcome.UNKNOWN, "unspecified_policy_authority"
                        elif app_outcome is not ApplicabilityOutcome.APPLICABLE:
                            outcome = {
                                ApplicabilityOutcome.CONFLICTING: AssessmentOutcome.CONFLICTING,
                                ApplicabilityOutcome.UNKNOWN: AssessmentOutcome.UNKNOWN,
                                ApplicabilityOutcome.NOT_APPLICABLE: AssessmentOutcome.NOT_APPLICABLE,
                            }[app_outcome]
                            reason = f"applicability_{app_outcome.value}"
                        else:
                            outcome, reason = _state(control_records, criterion.expected_value, criterion.acceptable_scopes,
                                                     criterion, stamp, reference_time)
                        local_limits = list(limitations) + list(criterion.limitations)
                        if criterion.authority is CriterionAuthority.DEMONSTRATION:
                            local_limits.append("This criterion is demonstration-only and has not been approved as an investigation security requirement.")
                        elif criterion.authority is CriterionAuthority.EXTERNAL:
                            local_limits.append("The external criterion reference is a submitted assertion pending independent verification; no publication was fetched.")
                        elif criterion.authority is CriterionAuthority.SUPERVISOR:
                            local_limits.append("Supervisor authority is submitted policy metadata, not proof of independent evidence validation.")
                        if stamp is None:
                            local_limits.append("Observation time is unknown; values cannot be ordered or claimed simultaneous/current.")
                        elif reference_time is not None:
                            if stamp > reference_time:
                                local_limits.append("This snapshot is later than the explicit assessment reference time.")
                            elif criterion.max_evidence_age is not None and reference_time - stamp > criterion.max_evidence_age:
                                local_limits.append("This snapshot exceeds the criterion's explicit maximum evidence age; retained contradictions do not establish a fresh state.")
                        if any(r.value_scope is ValueScope.REPORTED for r in control_records):
                            local_limits.append("Reported state is submitted information, not independently verified effective state.")
                        values = _values(control_records)
                        reasoning = (
                            f"Control {criterion.control_id}; criterion {criterion.criterion_id} version {criterion.criterion_version}; "
                            f"applicability {app_outcome.value}; scope {scope.value if scope else 'unavailable'}; "
                            f"expected {type(criterion.expected_value).__name__} {criterion.expected_value!r} using exact-type case-sensitive equals; "
                            f"observed values {values!r}; outcome {outcome.value}; reason {reason}. "
                            "This is a criterion assessment requiring independent human validation."
                        )
                        assessments.append(ConfigurationAssessment(
                            f"CFG-{len(assessments) + 1:03d}", criterion, target, stamp, scope, values, outcome, app_outcome,
                            tuple(applicability), tuple(r.meta.record_id for r in control_records),
                            tuple(support[rid] for rid in sorted(support)), reason, reasoning, tuple(local_limits),
                        ))
        unassessed = []
        for record in configurations:
            rid = record.meta.record_id
            if rid in used_controls:
                continue
            if record.meta.asset_id is None or record.meta.service is None:
                reason = "missing_asset_or_service"
            elif record.meta.origin is EvidenceOrigin.EXTERNAL:
                reason = "external_configuration_excluded"
            elif rid in used_applicability:
                reason = "applicability_only_no_control_criterion"
            elif targets is not None and AssessmentTarget(record.meta.asset_id, record.meta.service, record.meta.origin) not in chosen:
                reason = "outside_requested_targets"
            else:
                reason = "no_supplied_criterion"
            unassessed.append(UnassessedConfiguration(record.meta, record.control_id, reason))
        issues = tuple(sorted((i for r in batch.results for i in r.issues), key=lambda i: (i.artifact_id, i.source_locator, i.category, i.field or "", i.message)))
        failures = tuple(sorted((f for r in batch.results for f in r.failures), key=lambda f: (f.artifact_id, f.stage, f.category, f.message)))
        meaningful = any(a.outcome is not AssessmentOutcome.UNKNOWN for a in assessments)
        if failures and not configurations:
            status = AnalysisStatus.FAILED
        elif not meaningful:
            status = AnalysisStatus.INSUFFICIENT_INPUT
        elif not complete or any(a.outcome in (AssessmentOutcome.UNKNOWN, AssessmentOutcome.CONFLICTING) for a in assessments) or any(u.reason == "missing_asset_or_service" for u in unassessed):
            status = AnalysisStatus.PARTIAL
        else:
            status = AnalysisStatus.COMPLETE
        summaries = _summaries(configurations, tuple(assessments), tuple(unassessed), len(self.criteria))
        return ConfigurationAnalysisResult(
            tuple(assessments), summaries, tuple(unassessed), configurations, self.criteria, chosen, reference_time,
            issues, failures, relations, tuple(sorted(r.artifact_id for r in batch.results)),
            tuple(sorted(batch.not_attempted)), complete, len(records) - len(configurations), status, tuple(limitations),
        )


def _summaries(
    records: tuple[ConfigurationObservation, ...], assessments: tuple[ConfigurationAssessment, ...],
    unassessed: tuple[UnassessedConfiguration, ...], criterion_count: int,
) -> tuple[ConfigurationSummary, ...]:
    by_origin, assessed, unassessed_by_origin = defaultdict(list), defaultdict(list), defaultdict(list)
    for record in records:
        by_origin[record.meta.origin].append(record)
    for assessment in assessments:
        assessed[assessment.target.evidence_origin if assessment.target else None].append(assessment)
    for item in unassessed:
        unassessed_by_origin[item.meta.origin].append(item)
    origins = set(by_origin) | set(assessed)
    summaries = []
    for origin in sorted(origins, key=lambda o: o.value if o else ""):
        population = assessed[origin]
        counts = {outcome: sum(a.outcome is outcome for a in population) for outcome in AssessmentOutcome}
        summaries.append(ConfigurationSummary(
            origin, len(by_origin[origin]), criterion_count, len(population),
            len({a.criterion.control_id for a in population}), *(counts[outcome] for outcome in AssessmentOutcome),
            len(unassessed_by_origin[origin]), sum(not a.control_record_ids for a in population),
            sum(bool(a.control_record_ids) and a.value_scope not in a.criterion.acceptable_scopes for a in population),
        ))
    return tuple(summaries)
