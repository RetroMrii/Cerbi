"""Normalization-context boundary, summaries and deterministic rule orchestration."""

from collections import defaultdict

from cerbi.models import EvidenceOrigin
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, DuplicateRelation, EventType,
    ExternalClaim, LaboratoryReference, NormalizationBatch, NormalizationFailure,
    NormalizationIssue, NormalizationResult, Outcome, ProcessingStatus,
)
from cerbi.normalization.models import artifact_id

from .authentication import detect
from .eligibility import Selection, rule_eligibility, select_events
from .models import (
    AnalysisStatus, AnalyticsLimitError, AnalyticsLimits, AuthenticationAnalysisResult,
    AuthenticationRuleConfig, AuthenticationSummary, RecordExclusion,
)


BASE_LIMITATIONS = (
    "Counts describe supplied eligible evidence, not complete system activity; no match does not establish absence of threats.",
    "Observations require independent human validation and do not establish an attack, compromise or control weakness.",
    "Duplicate coverage is limited to supplied DEV-05 native-identity relationships; separate sources remain separate populations.",
    "Rule thresholds are provisional engineering demonstration parameters, not validated security assessment criteria.",
)


def _check_tuple(value: object, expected: type | tuple[type, ...], name: str) -> None:
    if not isinstance(value, tuple) or any(not isinstance(item, expected) for item in value):
        raise TypeError(f"{name} must be a tuple of the declared record type")


def _input_context(value: NormalizationResult | NormalizationBatch, limits: AnalyticsLimits) -> NormalizationBatch:
    if isinstance(value, NormalizationResult):
        batch = NormalizationBatch((value,))
    elif isinstance(value, NormalizationBatch):
        batch = value
    else:
        raise TypeError("analysis requires NormalizationResult or NormalizationBatch")
    _check_tuple(batch.results, NormalizationResult, "results")
    _check_tuple(batch.not_attempted, str, "not_attempted")
    if len(batch.results) + len(batch.not_attempted) > limits.max_artifacts:
        raise AnalyticsLimitError("analysis exceeds max_artifacts; nothing was analyzed")
    for result in batch.results:
        for name in ("records", "duplicates", "issues", "failures"):
            if not isinstance(getattr(result, name), tuple):
                raise TypeError("normalization collections must be tuples")
    counts = {
        "max_records": sum(len(r.records) for r in batch.results),
        "max_relationships": sum(len(r.duplicates) for r in batch.results),
        "max_diagnostics": sum(len(r.issues) + len(r.failures) for r in batch.results),
    }
    for name, count in counts.items():
        if count > getattr(limits, name):
            raise AnalyticsLimitError(f"analysis exceeds {name}; nothing was analyzed")
    artifact_ids = [result.artifact_id for result in batch.results] + list(batch.not_attempted)
    for aid in artifact_ids:
        artifact_id(aid)
    if len(set(artifact_ids)) != len(artifact_ids):
        raise ValueError("attempted and unattempted artifact identifiers must be unique")
    seen = set()
    for result in batch.results:
        _check_tuple(result.records, (AuthenticationEvent, ConfigurationObservation, LaboratoryReference, ExternalClaim), "records")
        _check_tuple(result.duplicates, DuplicateRelation, "duplicates")
        _check_tuple(result.issues, NormalizationIssue, "issues")
        _check_tuple(result.failures, NormalizationFailure, "failures")
        if type(result.input_bytes) is not int or result.input_bytes < 0:
            raise ValueError("input_bytes must be a nonnegative integer excluding bool")
        own_ids = set()
        for record in result.records:
            if record.meta.artifact_id != result.artifact_id or record.meta.record_id in seen:
                raise ValueError("record provenance must match its result and be unique")
            seen.add(record.meta.record_id)
            own_ids.add(record.meta.record_id)
        for relation in result.duplicates:
            if not isinstance(relation.record_id, str) or relation.record_id not in own_ids:
                raise ValueError("relationship record must belong to its normalization result")
        for diagnostic in result.issues + result.failures:
            if diagnostic.artifact_id != result.artifact_id or diagnostic.source_id not in (None, result.artifact_id.split("-")[0]):
                raise ValueError("normalization diagnostic provenance differs from its result")
    return batch


def _summary_key(event: AuthenticationEvent) -> tuple:
    return event.meta.source_id, event.meta.origin, event.meta.asset_id, event.meta.service


def _summary_sort(key: tuple) -> tuple:
    return key[0], key[1].value, key[2] or "", key[3] or ""


def summarize(
    events: tuple[AuthenticationEvent, ...], selection: Selection, eligible_ids: set[str],
) -> tuple[AuthenticationSummary, ...]:
    populations = defaultdict(list)
    logical = defaultdict(list)
    for event in events:
        populations[_summary_key(event)].append(event)
    for event in selection.logical:
        if event.meta.origin is not EvidenceOrigin.EXTERNAL:
            logical[_summary_key(event)].append(event)
    summaries = []
    for key in sorted(populations, key=_summary_sort):
        raw, retained = populations[key], logical[key]
        attempts = [event for event in retained if event.event_type is EventType.AUTHENTICATION]
        times = [event.meta.timestamp for event in attempts if event.meta.timestamp is not None]
        eligible = sum(event.meta.record_id in eligible_ids for event in retained)
        summaries.append(AuthenticationSummary(
            *key, len(raw), len(retained), len(attempts),
            sum(event.outcome is Outcome.SUCCESS for event in attempts),
            sum(event.outcome is Outcome.FAILURE for event in attempts),
            sum(event.outcome is Outcome.UNKNOWN for event in attempts),
            sum(event.event_type in (EventType.SESSION_OPENED, EventType.SESSION_CLOSED) for event in retained),
            sum(event.event_type is EventType.AUTHORIZATION for event in retained),
            sum(event.event_type is EventType.UNKNOWN for event in retained),
            sum(event.meta.record_id in selection.duplicate_ids for event in raw),
            sum(event.meta.record_id in selection.conflict_ids for event in raw),
            len(raw) if key[1] is EvidenceOrigin.EXTERNAL else 0,
            eligible, len(retained) - eligible, min(times) if times else None, max(times) if times else None,
        ))
    return tuple(summaries)


class AuthenticationAnalytics:
    """Offline analysis of DEV-05 results; never reads artifacts or calls the network."""

    def __init__(self, *, config: AuthenticationRuleConfig | None = None, limits: AnalyticsLimits | None = None) -> None:
        if config is not None and not isinstance(config, AuthenticationRuleConfig):
            raise TypeError("config must be AuthenticationRuleConfig")
        if limits is not None and not isinstance(limits, AnalyticsLimits):
            raise TypeError("limits must be AnalyticsLimits")
        self._config = config if config is not None else AuthenticationRuleConfig()
        self._limits = limits if limits is not None else AnalyticsLimits()

    @property
    def config(self) -> AuthenticationRuleConfig:
        return self._config

    @property
    def limits(self) -> AnalyticsLimits:
        return self._limits

    def analyze(self, value: NormalizationResult | NormalizationBatch) -> AuthenticationAnalysisResult:
        """Return complete/partial/insufficient/failed analysis, or reject invalid input."""
        batch = _input_context(value, self.limits)
        records = tuple(record for result in batch.results for record in result.records)
        events = tuple(record for record in records if isinstance(record, AuthenticationEvent))
        relations = tuple(sorted((relation for result in batch.results for relation in result.duplicates),
                                 key=lambda item: (item.record_id, item.related_record_id, item.kind)))
        selection = select_events(events, relations)
        exclusions = list(selection.exclusions)
        groups = defaultdict(list)
        eligible_ids = set()
        limited_authentication = False
        for event in selection.logical:
            group, reasons = rule_eligibility(event)
            if reasons:
                exclusions.append(RecordExclusion((event.meta.record_id,), reasons))
                if event.event_type is EventType.AUTHENTICATION:
                    limited_authentication = True
            else:
                groups[group].append(event)
                eligible_ids.add(event.meta.record_id)
        for record in records:
            if not isinstance(record, AuthenticationEvent):
                exclusions.append(RecordExclusion((record.meta.record_id,), ("non_authentication_record",)))
        issues = tuple(sorted((issue for result in batch.results for issue in result.issues),
                              key=lambda item: (item.artifact_id, item.source_locator, item.category, item.field or "", item.message)))
        failures = tuple(sorted((failure for result in batch.results for failure in result.failures),
                                key=lambda item: (item.artifact_id, item.stage, item.category, item.message)))
        complete = batch.processing_status is ProcessingStatus.COMPLETE
        limitations = list(BASE_LIMITATIONS)
        if not complete:
            limitations.append("Normalization input is incomplete; issues, failures or unattempted artifacts may hide relevant activity.")
        if selection.conflict_ids:
            limitations.append("Entire conflicting native-identity groups are excluded from logical counts and rules; no version is selected as true.")
        if limited_authentication:
            limitations.append("Some authentication attempts cannot enter rules because outcomes, required grouping/time fields or service/origin eligibility are unavailable.")
        if any(event.meta.origin is EvidenceOrigin.EXTERNAL for event in events):
            limitations.append("External-origin authentication records are reported only as excluded raw records; they do not contribute to activity metrics or thresholds.")
        if any(event.meta.origin is EvidenceOrigin.SYNTHETIC for event in events):
            limitations.append("Synthetic populations demonstrate analytical behavior and are not actual laboratory findings.")
        if not eligible_ids:
            limitations.append("No rule-eligible authentication evidence is available; no-match results are analytically insufficient.")
            status = AnalysisStatus.FAILED if failures and not records else AnalysisStatus.INSUFFICIENT_INPUT
        elif not complete or selection.conflict_ids or limited_authentication:
            status = AnalysisStatus.PARTIAL
        else:
            status = AnalysisStatus.COMPLETE
        limitations = tuple(limitations)
        return AuthenticationAnalysisResult(
            summarize(events, selection, eligible_ids),
            detect(groups, selection.duplicates_by_representative, self.config, limitations),
            tuple(sorted(exclusions, key=lambda item: (item.record_ids, item.reasons))),
            selection.identities, relations, issues, failures, tuple(sorted(batch.not_attempted)),
            tuple(sorted(result.artifact_id for result in batch.results)), complete,
            len(records) - len(events), self.config, status, limitations,
        )
