"""Canonical extracted evidence facts from verified preserved artifacts."""

from .models import (
    AuthenticationEvent, ConfigurationObservation, DuplicateKind, DuplicateRelation,
    EventType, ExternalClaim, InputFormat, LaboratoryReference, NormalizationBatch,
    NormalizationFailure, NormalizationIssue, NormalizationLimits, NormalizationResult,
    NormalizationSpec, NormalizedRecord, Outcome, ProcessingStatus, RecordCategory,
    RecordMetadata, ReferenceBasis, SourceSchema, ValueScope, record_to_dict,
)
from .service import NormalizationService

__all__ = [
    "AuthenticationEvent", "ConfigurationObservation", "DuplicateKind", "DuplicateRelation",
    "EventType", "ExternalClaim", "InputFormat", "LaboratoryReference", "NormalizationBatch",
    "NormalizationFailure", "NormalizationIssue", "NormalizationLimits", "NormalizationResult",
    "NormalizationService", "NormalizationSpec", "NormalizedRecord", "Outcome", "ProcessingStatus",
    "RecordCategory", "RecordMetadata", "ReferenceBasis", "SourceSchema", "ValueScope", "record_to_dict",
]
