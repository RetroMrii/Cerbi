"""Sequential orchestration with explicit failures and independent source isolation."""

import re
from collections.abc import Sequence
from pathlib import Path

from cerbi.models import AcquisitionFailure, AcquisitionMethod, utc_now

from .http import _download
from .local import _directory_files, _read_file
from .registry import SourceRegistry
from .types import AcquiredEvidence, AcquisitionBatch, AcquisitionError, AcquisitionLimits, validate_source_id

DEFAULT_EXTENSIONS = (".csv", ".json", ".jsonl", ".log", ".txt")


def _failure(source_id: str, location: str, error: AcquisitionError | OSError) -> AcquisitionFailure:
    if isinstance(error, AcquisitionError):
        category, message = error.category, str(error)
    elif isinstance(error, FileNotFoundError):
        category, message = "MissingFile", "The approved path does not exist."
    elif isinstance(error, PermissionError):
        category, message = "PermissionDenied", "Access to the approved path was denied."
    elif isinstance(error, (IsADirectoryError, NotADirectoryError)):
        category, message = "InvalidTargetType", "The approved path has an invalid target type."
    else:
        category, message = "LocalIOError", "The approved path could not be read."
    return AcquisitionFailure(source_id, location, category, message, utc_now())


class AcquisitionService:
    """Acquire only by registered ID; results retain request and filename order."""

    def __init__(
        self, registry: SourceRegistry, *, limits: AcquisitionLimits | None = None,
        extensions: tuple[str, ...] = DEFAULT_EXTENSIONS,
    ) -> None:
        if not isinstance(registry, SourceRegistry):
            raise TypeError("registry must be a SourceRegistry")
        if limits is not None and not isinstance(limits, AcquisitionLimits):
            raise TypeError("limits must be AcquisitionLimits")
        if not isinstance(extensions, tuple) or any(
            not isinstance(ext, str) or re.fullmatch(r"\.[a-z0-9]+", ext) is None
            for ext in extensions
        ):
            raise ValueError("extensions must be an explicit tuple of lowercase dotted extensions")
        self._registry = registry
        self._limits = limits if limits is not None else AcquisitionLimits()
        self._extensions = extensions

    def acquire(self, source_id: str) -> AcquisitionBatch:
        return self.acquire_many((source_id,))

    def acquire_many(self, source_ids: Sequence[str] | None = None) -> AcquisitionBatch:
        """Use caller order, or registration order; invalid ID syntax rejects the request."""
        if source_ids is None:
            source_ids = self._registry.source_ids
        if isinstance(source_ids, (str, bytes)) or not isinstance(source_ids, Sequence):
            raise TypeError("source_ids must be an ordered sequence of identifiers")
        requested = tuple(source_ids)
        # Reject an unrepresentable request before any acquisition takes place.
        for source_id in requested:
            validate_source_id(source_id)
        acquired: list[AcquiredEvidence] = []
        failures: list[AcquisitionFailure] = []
        for source_id in requested:
            location = "<unregistered>"
            try:
                approval = self._registry._approval(source_id)
                location = approval.failure_location
                if approval.source.acquisition_method is AcquisitionMethod.HTTP:
                    acquired.append(_download(approval, self._limits))
                elif approval.source.acquisition_method is AcquisitionMethod.LOCAL:
                    if approval.directory:
                        for candidate in _directory_files(approval, self._extensions):
                            try:
                                acquired.append(_read_file(approval, candidate, self._limits))
                            except (AcquisitionError, OSError) as error:
                                failures.append(_failure(source_id, str(candidate), error))
                    else:
                        acquired.append(_read_file(approval, Path(approval.location), self._limits))
                else:
                    raise AcquisitionError("UnsupportedMethod", "The acquisition method is unsupported.")
            except (AcquisitionError, OSError) as error:
                failures.append(_failure(source_id, location, error))
        return AcquisitionBatch(tuple(acquired), tuple(failures))
