"""Explicit submitted criteria, not a compliance standard or executable policy language."""

import math
import re
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum

from cerbi.normalization import ValueScope

Scalar = str | bool | int | float


class CriterionAuthority(StrEnum):
    DEMONSTRATION = "demonstration"
    SUPERVISOR = "supervisor"
    EXTERNAL = "external"
    UNSPECIFIED = "unspecified"


class ComparisonOperator(StrEnum):
    EQUALS = "equals"


def _text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a nonblank string")


def _control(value: str) -> None:
    if not isinstance(value, str) or re.fullmatch(r"[a-z][a-z0-9_]*", value) is None:
        raise ValueError("control_id must be a lowercase snake_case identifier")


def _expected(value: Scalar) -> None:
    if type(value) not in (str, bool, int, float):
        raise TypeError("expected values must be known scalar values")
    if isinstance(value, str):
        _text(value, "expected_value")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("expected numbers must be finite")


def _scopes(values: tuple[ValueScope, ...]) -> None:
    if not isinstance(values, tuple) or not values or any(not isinstance(v, ValueScope) for v in values):
        raise TypeError("acceptable_scopes must be a nonempty tuple of ValueScope members")
    if ValueScope.UNKNOWN in values or len(set(values)) != len(values):
        raise ValueError("acceptable scopes must be known and unique")


@dataclass(frozen=True, slots=True)
class ApplicabilityCondition:
    """Same-context control prerequisite; conditions combine using explicit AND."""

    control_id: str
    expected_value: Scalar
    acceptable_scopes: tuple[ValueScope, ...] = (ValueScope.EFFECTIVE,)

    def __post_init__(self) -> None:
        _control(self.control_id)
        _expected(self.expected_value)
        _scopes(self.acceptable_scopes)


@dataclass(frozen=True, slots=True)
class ControlCriterion:
    criterion_id: str
    criterion_version: str
    control_id: str
    service: str
    title: str
    description: str
    expected_value: Scalar
    acceptable_scopes: tuple[ValueScope, ...]
    rationale: str
    authority: CriterionAuthority
    applicability: tuple[ApplicabilityCondition, ...] = ()
    comparison_operator: ComparisonOperator = ComparisonOperator.EQUALS
    authority_reference: str | None = None
    require_timestamp: bool = True
    max_evidence_age: timedelta | None = None
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.criterion_id, str) or re.fullmatch(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+", self.criterion_id) is None:
            raise ValueError("criterion_id must be a stable uppercase hyphenated identifier")
        if not isinstance(self.criterion_version, str) or re.fullmatch(r"[1-9][0-9]*(?:\.[0-9]+)*", self.criterion_version) is None:
            raise ValueError("criterion_version must be a positive version string")
        _control(self.control_id)
        for name in ("service", "title", "description", "rationale"):
            _text(getattr(self, name), name)
        _expected(self.expected_value)
        _scopes(self.acceptable_scopes)
        if not isinstance(self.comparison_operator, ComparisonOperator):
            raise TypeError("comparison_operator must be ComparisonOperator")
        if not isinstance(self.authority, CriterionAuthority):
            raise TypeError("authority must be CriterionAuthority")
        if self.authority_reference is not None:
            _text(self.authority_reference, "authority_reference")
        if self.authority in (CriterionAuthority.SUPERVISOR, CriterionAuthority.EXTERNAL) and self.authority_reference is None:
            raise ValueError("supervisor/external criteria require a submitted authority reference")
        if type(self.require_timestamp) is not bool:
            raise TypeError("require_timestamp must be bool")
        if self.max_evidence_age is not None:
            if not isinstance(self.max_evidence_age, timedelta):
                raise TypeError("max_evidence_age must be timedelta or None")
            if self.max_evidence_age <= timedelta(0):
                raise ValueError("max_evidence_age must be positive")
        if not isinstance(self.applicability, tuple) or any(not isinstance(c, ApplicabilityCondition) for c in self.applicability):
            raise TypeError("applicability must be a tuple of ApplicabilityCondition")
        if len(self.applicability) > 8 or len({c.control_id for c in self.applicability}) != len(self.applicability):
            raise ValueError("use at most eight distinct prerequisite controls")
        if any(c.control_id == self.control_id for c in self.applicability):
            raise ValueError("a criterion must not use its assessed control as its own prerequisite")
        if not isinstance(self.limitations, tuple):
            raise TypeError("limitations must be a tuple")
        for limitation in self.limitations:
            _text(limitation, "limitation")


def compare_value(observed: Scalar | None, expected: Scalar, operator: ComparisonOperator) -> bool | None:
    """Exact-type, case-sensitive equality; None means unavailable/incompatible."""
    _expected(expected)
    if not isinstance(operator, ComparisonOperator):
        raise TypeError("unsupported comparison operator")
    if observed is None or type(observed) is not type(expected):
        return None
    if isinstance(observed, float) and not math.isfinite(observed):
        return None
    return observed == expected


def demonstration_criteria() -> tuple[ControlCriterion, ...]:
    """Synthetic examples only; never implicitly installed as investigation policy."""
    reported = (ValueScope.REPORTED,)
    effective = (ValueScope.EFFECTIVE,)
    limits = ("Synthetic demonstration policy; not a validated security standard or investigation finding.",)
    return (
        ControlCriterion(
            "DEMO-SSH-UNUSED", "1", "service_active", "ssh", "Intentionally unused SSH service",
            "Compare effective service activity with an explicit unused-service intention.", False, effective,
            "This demonstration expects an intentionally unused SSH service to be inactive.", CriterionAuthority.DEMONSTRATION,
            (ApplicabilityCondition("service_intended", False, reported),), limitations=limits,
        ),
        ControlCriterion(
            "DEMO-SSH-PASSWORD", "1", "password_authentication", "ssh", "Alternative SSH authentication policy",
            "Compare effective password authentication with the supplied alternative-authentication policy.", False, effective,
            "This demonstration disables passwords only for active, intended SSH with an explicitly approved alternative.",
            CriterionAuthority.DEMONSTRATION,
            (ApplicabilityCondition("service_active", True),
             ApplicabilityCondition("service_intended", True, reported),
             ApplicabilityCondition("alternative_authentication_approved", True, reported)), limitations=limits,
        ),
        ControlCriterion(
            "DEMO-JOURNAL-PERSISTENCE", "1", "journal_persistence", "journald", "Journal persistence condition",
            "Compare the supplied effective journal persistence state with this demonstration requirement.", True, effective,
            "This example requests persistence; it makes no claim about monitoring completeness.",
            CriterionAuthority.DEMONSTRATION, limitations=limits,
        ),
    )
