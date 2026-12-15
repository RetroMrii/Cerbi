"""Read-only, chunked SHA-256 verification against validated artifact metadata."""

import hashlib

from cerbi.models import EvidenceArtifact

from .storage import Storage
from .types import IntegrityResult, IntegrityStatus, PreservationError


def disk_digest(storage: Storage, relative: str) -> tuple[int, str]:
    size = 0
    digest = hashlib.sha256()
    with storage.open(relative, "rb") as handle:
        while chunk := handle.read(64 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def verify_content(storage: Storage, artifact: EvidenceArtifact) -> IntegrityResult:
    try:
        size, digest = disk_digest(storage, artifact.preserved_path)
    except FileNotFoundError:
        status, message = IntegrityStatus.MISSING_ARTIFACT, "The preserved raw artifact is missing."
    except PreservationError as error:
        status = (IntegrityStatus.PATH_AUTHORIZATION_FAILURE if error.category == "UnauthorizedDestination"
                  else IntegrityStatus.INVALID_FILE_TYPE)
        message = str(error)
    except OSError:
        status, message = IntegrityStatus.UNREADABLE_ARTIFACT, "The raw artifact could not be read."
    else:
        if size != artifact.size_bytes:
            status, message = IntegrityStatus.SIZE_MISMATCH, "Recorded and actual byte counts differ."
        elif digest != artifact.sha256:
            status, message = IntegrityStatus.CHECKSUM_MISMATCH, "Recorded and actual SHA-256 digests differ."
        else:
            status, message = IntegrityStatus.VERIFIED, "Artifact size and SHA-256 match the manifest."
    return IntegrityResult(artifact.artifact_id, status, message)
