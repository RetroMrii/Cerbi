"""Explicit evidence comparisons and human-submitted validation decisions."""

from .models import (
    AnalysisRun, ComparisonOutcome, ComparisonSelection, Confidence, Discrepancy,
    EvidenceComparison, ObservationReference, ReviewOrigin, ReviewSubmission,
    ReviewTarget, ValidatedFinding, ValidationContext, ValidationDecision,
    ValidationResult, ValidationStatus, ValidationSummary,
)
from .serialization import submission_from_dict, submission_to_dict, validation_to_dict
from .service import ValidationService

__all__ = [
    "AnalysisRun", "ComparisonOutcome", "ComparisonSelection", "Confidence", "Discrepancy",
    "EvidenceComparison", "ObservationReference", "ReviewOrigin", "ReviewSubmission", "ReviewTarget",
    "ValidatedFinding", "ValidationContext", "ValidationDecision", "ValidationResult", "ValidationStatus",
    "ValidationSummary", "ValidationService", "submission_from_dict", "submission_to_dict", "validation_to_dict",
]
