"""Controlled acquisition of explicitly approved evidence sources."""

from .registry import SourceRegistry
from .service import AcquisitionService
from .types import AcquiredEvidence, AcquisitionBatch, AcquisitionError, AcquisitionLimits

__all__ = [
    "AcquiredEvidence", "AcquisitionBatch", "AcquisitionError", "AcquisitionLimits",
    "AcquisitionService", "SourceRegistry",
]
