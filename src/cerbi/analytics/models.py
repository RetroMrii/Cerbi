"""Immutable authentication analysis contracts; observations are not findings."""

import re
from dataclasses import dataclass, fields, is_dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from cerbi.models import EvidenceOrigin, validate_timestamp
from cerbi.normalization import (
    DuplicateRelation, NormalizationFailure, NormalizationIssue, RecordMetadata,
)


class AnalysisStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    INSUFFICIENT_INPUT = "insufficient_input"
    FAILED = "failed"


class AnalyticsLimitError(ValueError):
    """The whole analysis was refused before selection; no events were truncated."""


@dataclass(frozen=True, slots=True)
class AuthenticationRuleConfig:
    """Provisional demonstration settings, not validated security criteria."""

    failure_threshold: int = 5
    failure_window: timedelta = timedelta(minutes=10)
    follow_up_window: timedelta = timedelta(minutes=5)

    def __post_init__(self) -> None:
        if type(self.failure_threshold) is not int:
            raise TypeError("failure_threshold must be an integer excluding bool")
        if self.failure_threshold < 2:
            raise ValueError("failure_threshold must be at least two")
        for value in (self.failure_window, self.follow_up_window):
            if not isinstance(value, timedelta):
                raise TypeError("rule windows must be timedelta values")
            if value <= timedelta(0):
                raise ValueError("rule windows must be positive")


@dataclass(frozen=True, slots=True)
class AnalyticsLimits:
    max_artifacts: int = 16
    max_records: int = 20_000
    max_relationships: int = 40_000
    max_diagnostics: int = 40_000

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int:
                raise TypeError("analytics limits must be integers excluding bool")
            if value < 1:
                raise ValueError("analytics limits must be positive")


@dataclass(frozen=True, slots=True)
class AuthenticationGroup:
    source_id: str
    evidence_origin: EvidenceOrigin
    asset_id: str
    service: str
    username: str
    source_address: str | None

    def __post_init__(self) -> None:
        if not isinstance(self.source_id, str) or re.fullmatch(r"E[0-9]{2,}", self.source_id) is None:
            raise ValueError("invalid group source identifier")
        if not isinstance(self.evidence_origin, EvidenceOrigin):
            raise TypeError("evidence_origin must be EvidenceOrigin")
        for value in (self.asset_id, self.service, self.username):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("group identities must be nonblank strings")
        if self.source_address is not None and (
            not isinstance(self.source_address, str) or not self.source_address.strip()
        ):
            raise ValueError("source_address must be nonblank or None")

    def sort_key(self) -> tuple[str, ...]:
        return (self.source_id, self.evidence_origin.value, self.asset_id, self.service,
                self.username, self.source_address or "")


@dataclass(frozen=True, slots=True)
class RecordExclusion:
    """Record references and controlled reasons; no copied raw messages."""

    record_ids: tuple[str, ...]
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class IdentityGroup:
    representative_record_id: str | None
    record_ids: tuple[str, ...]
    conflicted: bool


@dataclass(frozen=True, slots=True)
class AuthenticationSummary:
    """One source/origin/asset/service population; see docs for denominators."""

    source_id: str
    evidence_origin: EvidenceOrigin
    asset_id: str | None
    service: str | None
    raw_records: int
    logical_records: int
    authentication_attempts: int
    known_successes: int
    known_failures: int
    unknown_outcomes: int
    session_events: int
    authorization_events: int
    unknown_event_categories: int
    duplicate_records: int
    conflict_records: int
    external_records: int
    rule_eligible_records: int
    rule_excluded_logical_records: int
    first_authentication_at: datetime | None
    last_authentication_at: datetime | None

    @property
    def failure_ratio(self) -> float | None:
        denominator = self.known_failures + self.known_successes
        return self.known_failures / denominator if denominator else None


@dataclass(frozen=True, slots=True)
class SecurityObservation:
    """Run-scoped, evidence-linked authentication observation requiring review."""

    observation_id: str
    rule_id: str
    group: AuthenticationGroup
    event_window_start: datetime
    event_window_end: datetime
    supporting_records: tuple[RecordMetadata, ...]
    duplicate_records: tuple[RecordMetadata, ...]
    failure_record_ids: tuple[str, ...]
    rule_parameters: AuthenticationRuleConfig
    analytical_limitations: tuple[str, ...]
    success_record_id: str | None = None
    elapsed_since_last_failure: timedelta | None = None
    related_observation_ids: tuple[str, ...] = ()
    rule_version: str = "1"

    def __post_init__(self) -> None:
        if not isinstance(self.observation_id, str) or re.fullmatch(r"OBS-[0-9]{3,}", self.observation_id) is None:
            raise ValueError("invalid observation identifier")
        if int(self.observation_id[4:]) < 1:
            raise ValueError("observation sequence must be positive")
        if self.rule_id not in ("AUTH-001", "AUTH-002") or self.rule_version != "1":
            raise ValueError("unsupported authentication rule/version")
        if not isinstance(self.group, AuthenticationGroup) or not isinstance(self.rule_parameters, AuthenticationRuleConfig):
            raise TypeError("typed group and rule parameters are required")
        for name in ("supporting_records", "duplicate_records", "failure_record_ids",
                     "analytical_limitations", "related_observation_ids"):
            if not isinstance(getattr(self, name), tuple):
                raise TypeError("observation collections must be tuples")
        for name in ("event_window_start", "event_window_end"):
            validate_timestamp(getattr(self, name))
            object.__setattr__(self, name, getattr(self, name).astimezone(UTC))
        references = self.supporting_records + self.duplicate_records
        if not references or any(not isinstance(ref, RecordMetadata) for ref in references):
            raise TypeError("supporting evidence must use RecordMetadata")
        ids = [ref.record_id for ref in references]
        if len(set(ids)) != len(ids):
            raise ValueError("evidence references must be unique")
        for ref in references:
            if (ref.source_id, ref.origin, ref.asset_id, ref.service) != (
                self.group.source_id, self.group.evidence_origin, self.group.asset_id, self.group.service
            ) or ref.timestamp is None or ref.category.value != "authentication_event":
                raise ValueError("evidence reference context differs from observation")
        supporting = {ref.record_id: ref for ref in self.supporting_records}
        if any(not isinstance(rid, str) or rid not in supporting for rid in self.failure_record_ids):
            raise ValueError("failure references must be supporting records")
        if len(set(self.failure_record_ids)) != len(self.failure_record_ids):
            raise ValueError("failure references must be unique")
        if self.failure_count < self.rule_parameters.failure_threshold:
            raise ValueError("observation must meet its failure threshold")
        failure_times = [supporting[rid].timestamp for rid in self.failure_record_ids]
        if max(failure_times) - min(failure_times) > self.rule_parameters.failure_window:
            raise ValueError("failures exceed their configured window")
        expected_ids = set(self.failure_record_ids)
        if self.rule_id == "AUTH-001":
            if self.success_record_id is not None or self.elapsed_since_last_failure is not None or self.related_observation_ids:
                raise ValueError("AUTH-001 has no success or preceding observation")
        else:
            if self.success_record_id not in supporting or self.success_record_id in expected_ids:
                raise ValueError("AUTH-002 requires a separate supporting success")
            expected_ids.add(self.success_record_id)
            elapsed = supporting[self.success_record_id].timestamp - max(failure_times)
            if not timedelta(0) < elapsed <= self.rule_parameters.follow_up_window:
                raise ValueError("success must strictly follow failures within the configured interval")
            if not isinstance(self.elapsed_since_last_failure, timedelta) or self.elapsed_since_last_failure != elapsed:
                raise ValueError("elapsed time must match evidence timestamps")
            if len(self.related_observation_ids) != 1:
                raise ValueError("AUTH-002 requires its AUTH-001 observation reference")
        if set(supporting) != expected_ids:
            raise ValueError("unexpected supporting evidence")
        times = [ref.timestamp for ref in self.supporting_records]
        if self.event_window_start != min(times) or self.event_window_end != max(times):
            raise ValueError("observation interval must match supporting records")
        for rid in self.related_observation_ids:
            if not isinstance(rid, str) or re.fullmatch(r"OBS-[0-9]{3,}", rid) is None or rid == self.observation_id or int(rid[4:]) < 1:
                raise ValueError("invalid related observation identifier")
        if any(not isinstance(value, str) or not value.strip() for value in self.analytical_limitations):
            raise ValueError("limitations must be nonblank strings")

    @property
    def failure_count(self) -> int:
        return len(self.failure_record_ids)

    @property
    def title(self) -> str:
        return ("Concentrated authentication failures" if self.rule_id == "AUTH-001" else
                "Successful authentication following concentrated failures")

    @property
    def description(self) -> str:
        text = f"{self.failure_count} eligible failures occurred in one source, origin, asset, service and account/address group within the configured failure window."
        if self.rule_id == "AUTH-002":
            text += " The first available eligible success strictly after this episode followed within the configured follow-up window."
        return text + " This analytical observation requires independent human validation."

    @property
    def supporting_record_ids(self) -> tuple[str, ...]:
        return tuple(ref.record_id for ref in self.supporting_records)

    @property
    def supporting_artifact_ids(self) -> tuple[str, ...]:
        return tuple(sorted({ref.artifact_id for ref in self.supporting_records + self.duplicate_records}))

    @property
    def supporting_source_ids(self) -> tuple[str, ...]:
        return tuple(sorted({ref.source_id for ref in self.supporting_records + self.duplicate_records}))


@dataclass(frozen=True, slots=True)
class AuthenticationAnalysisResult:
    summaries: tuple[AuthenticationSummary, ...]
    observations: tuple[SecurityObservation, ...]
    exclusions: tuple[RecordExclusion, ...]
    identity_groups: tuple[IdentityGroup, ...]
    duplicate_relationships: tuple[DuplicateRelation, ...]
    inherited_input_issues: tuple[NormalizationIssue, ...]
    inherited_input_failures: tuple[NormalizationFailure, ...]
    not_attempted_artifact_ids: tuple[str, ...]
    input_artifact_ids: tuple[str, ...]
    input_complete: bool
    non_authentication_records: int
    rule_configuration: AuthenticationRuleConfig
    processing_status: AnalysisStatus
    analytical_limitations: tuple[str, ...]


def analysis_to_dict(result: AuthenticationAnalysisResult) -> dict:
    """Explicit JSON-compatible view; no persistence or raw authentication messages."""
    if not isinstance(result, AuthenticationAnalysisResult):
        raise TypeError("result must be AuthenticationAnalysisResult")

    def encode(value: object) -> object:
        if isinstance(value, StrEnum):
            return value.value
        if isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, timedelta):
            return value.total_seconds()
        if isinstance(value, tuple):
            return [encode(item) for item in value]
        if is_dataclass(value):
            return {field.name: encode(getattr(value, field.name)) for field in fields(value)}
        return value

    output = encode(result)
    for target, summary in zip(output["summaries"], result.summaries):
        target["failure_ratio"] = summary.failure_ratio
    for target, observation in zip(output["observations"], result.observations):
        target.update(title=observation.title, description=observation.description,
                      failure_count=observation.failure_count,
                      supporting_record_ids=list(observation.supporting_record_ids),
                      supporting_artifact_ids=list(observation.supporting_artifact_ids),
                      supporting_source_ids=list(observation.supporting_source_ids))
    # Retain upstream diagnostics in the typed result. The ordinary export uses
    # controlled categories/locators rather than arbitrary upstream message text.
    for collection in (output["inherited_input_issues"], output["inherited_input_failures"]):
        for diagnostic in collection:
            diagnostic.pop("message", None)
    return output
