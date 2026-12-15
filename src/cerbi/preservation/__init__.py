"""Persistent, traceable raw evidence and SHA-256 consistency verification."""

from .manifest import DiscoveryResult, PreservedRecord
from .service import PreservationService
from .types import IntegrityResult, IntegrityStatus, PreservationBatch, PreservationError, PreservationFailure

__all__ = [
    "DiscoveryResult", "PreservedRecord", "PreservationService", "IntegrityResult",
    "IntegrityStatus", "PreservationBatch", "PreservationError", "PreservationFailure",
]
