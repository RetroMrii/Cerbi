"""Bounded, binary local acquisition with explicit path boundary checks."""

import os
import stat
from pathlib import Path

from cerbi.models import utc_now

from .registry import _Approval
from .types import AcquiredEvidence, AcquisitionError, AcquisitionLimits


def _checked_path(approval: _Approval, candidate: Path) -> Path:
    root = Path(approval.location)
    if ".." in candidate.parts or not candidate.is_absolute():
        raise AcquisitionError("PathAuthorizationFailure", "Path traversal is not allowed.")
    if approval.directory:
        if candidate != root and candidate.parent != root:
            raise AcquisitionError("PathAuthorizationFailure", "Path is outside the approved directory.")
    elif candidate != root:
        raise AcquisitionError("PathAuthorizationFailure", "Path is not the approved file.")
    # lstat each component before resolve so links/junctions cannot hide redirection.
    for component in (*reversed(candidate.parents), candidate):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise AcquisitionError("PathAuthorizationFailure", "Filesystem redirections are not allowed.")
    resolved = candidate.resolve(strict=True)
    approved = root.resolve(strict=True)
    if (approval.directory and not resolved.is_relative_to(approved)) or (
        not approval.directory and resolved != approved
    ):
        raise AcquisitionError("PathAuthorizationFailure", "Resolved path escapes the approval.")
    return resolved


def _read_file(approval: _Approval, candidate: Path, limits: AcquisitionLimits) -> AcquiredEvidence:
    path = _checked_path(approval, candidate)
    initial = path.stat()
    if not stat.S_ISREG(initial.st_mode):
        raise AcquisitionError("InvalidTargetType", "The target must be a regular file.")
    if initial.st_size > limits.max_artifact_size:
        raise AcquisitionError("OversizedEvidence", "The file exceeds the artifact size limit.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(initial, opened):
            raise AcquisitionError("PathAuthorizationFailure", "The target changed during acquisition.")
        content = bytearray()
        while chunk := handle.read(min(64 * 1024, limits.max_artifact_size - len(content) + 1)):
            if len(content) + len(chunk) > limits.max_artifact_size:
                raise AcquisitionError("OversizedEvidence", "The file exceeds the artifact size limit.")
            content.extend(chunk)
    return AcquiredEvidence(approval.source.source_id, path.name, str(path), bytes(content), utc_now())


def _directory_files(approval: _Approval, extensions: tuple[str, ...]) -> tuple[Path, ...]:
    root = _checked_path(approval, Path(approval.location))
    if not root.is_dir():
        raise AcquisitionError("InvalidTargetType", "The approved target must be a directory.")
    # Do not inspect unsupported children or descend into subdirectories.
    return tuple(sorted(
        (child for child in root.iterdir() if child.suffix.lower() in extensions),
        key=lambda child: child.name,
    ))
