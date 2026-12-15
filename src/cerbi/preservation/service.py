"""Preservation orchestration, restart-safe loading, and explicit batch failures."""

import hashlib
from pathlib import Path

from cerbi.acquisition import AcquiredEvidence, AcquisitionBatch, AcquisitionError, SourceRegistry
from cerbi.models import EvidenceArtifact, utc_now

from .integrity import disk_digest, verify_content
from .manifest import (
    MAX_MANIFEST_BYTES, DiscoveryResult, PreservedRecord, deserialize, serialize,
    validate_filename, validate_provenance,
)
from .storage import OwnedFile, Storage, io_error
from .types import (
    IntegrityResult, IntegrityStatus, PreservationBatch, PreservationError,
    PreservationFailure, artifact_parts,
)


class PreservationService:
    """Single-writer preservation. Registry is needed for writes, not for reloads."""

    def __init__(self, root: str | Path, registry: SourceRegistry | None = None) -> None:
        if registry is not None and not isinstance(registry, SourceRegistry):
            raise TypeError("registry must be a SourceRegistry or None")
        self._storage = Storage(root)
        self._registry = registry

    @property
    def root(self) -> Path:
        return self._storage.root

    def preserve(self, acquired: AcquiredEvidence) -> EvidenceArtifact:
        if not isinstance(acquired, AcquiredEvidence):
            raise TypeError("preserve requires an AcquiredEvidence record")
        owned: list[OwnedFile] = []
        artifact_id = None
        failure = None
        pending: tuple[str, ...] = ()
        try:
            self._storage.check_layout()
            if self._registry is None:
                raise PreservationError("MissingRegisteredSource", "A registered source is required for preservation.")
            try:
                source = self._registry.get(acquired.source_id)
            except AcquisitionError:
                raise PreservationError("MissingRegisteredSource", "The acquired source is unavailable in the registry.") from None
            if source.source_id != acquired.source_id:
                raise PreservationError("SourceMismatch", "Registered and acquired source identifiers differ.")
            validate_filename(acquired.original_filename)
            validate_provenance(source, acquired.acquired_from)
            artifact_id = self._storage.reserve(acquired.source_id)
            artifact = EvidenceArtifact(
                artifact_id, acquired.source_id, acquired.original_filename,
                f"raw/{acquired.source_id}/{artifact_id}.bin",
                hashlib.sha256(acquired.content).hexdigest(), acquired.size_bytes, acquired.collected_at,
            )
            record = PreservedRecord(artifact, source, acquired.acquired_from, utc_now())
            metadata = serialize(record)
            # Validate our explicit schema before publishing anything.
            deserialize(metadata, artifact_id)
            self._storage.path(f"raw/{acquired.source_id}").mkdir(exist_ok=True)
            raw_stage = f"staging/{artifact_id}.raw.tmp"
            manifest_stage = f"staging/{artifact_id}.manifest.tmp"
            self._storage.write_stage(raw_stage, acquired.content, owned)
            if disk_digest(self._storage, raw_stage) != (artifact.size_bytes, artifact.sha256):
                raise PreservationError("IntegrityVerificationFailure", "Staged raw bytes did not match the acquired evidence.")
            self._storage.write_stage(manifest_stage, metadata, owned)
            # Detect incomplete/altered metadata writes before finalization.
            with self._storage.open(manifest_stage, "rb") as handle:
                if handle.read(MAX_MANIFEST_BYTES + 1) != metadata:
                    raise PreservationError("ManifestWriteFailure", "Staged manifest differs from serialized metadata.")
            self._storage.publish(raw_stage, artifact.preserved_path)
            self._storage.publish(manifest_stage, f"manifests/{artifact_id}.json")
        except (PreservationError, OSError) as error:
            failure = error if isinstance(error, PreservationError) else io_error(error, artifact_id=artifact_id)
            if failure.source_id is None:
                failure.source_id = acquired.source_id
            if failure.artifact_id is None:
                failure.artifact_id = artifact_id
            raise failure from None
        finally:
            pending = self._storage.cleanup(owned)
            if failure is not None:
                failure.cleanup_pending = pending
        if pending:
            error = PreservationError("CleanupFailure", "Staged files remain; inspect the incomplete operation.",
                                      source_id=acquired.source_id, artifact_id=artifact_id, fatal=True)
            error.cleanup_pending = pending
            raise error
        result = self.verify(artifact_id)
        if result.status is not IntegrityStatus.VERIFIED:
            raise PreservationError("IntegrityVerificationFailure", result.message,
                                    source_id=acquired.source_id, artifact_id=artifact_id)
        return artifact

    def preserve_batch(self, batch: AcquisitionBatch) -> PreservationBatch:
        if not isinstance(batch, AcquisitionBatch):
            raise TypeError("preserve_batch requires the DEV-03 AcquisitionBatch")
        artifacts, failures = [], []
        not_attempted: tuple[int, ...] = ()
        for index, acquired in enumerate(batch.acquired):
            try:
                artifacts.append(self.preserve(acquired))
            except PreservationError as error:
                failures.append(error.as_failure())
                if error.fatal:
                    not_attempted = tuple(range(index + 1, len(batch.acquired)))
                    break
        return PreservationBatch(tuple(artifacts), tuple(failures), batch.failures, not_attempted)

    def load(self, artifact_id: str) -> PreservedRecord:
        """Load validated metadata only; neither raw existence nor integrity is implied."""
        artifact_parts(artifact_id)
        self._storage.check_layout()
        try:
            with self._storage.open(f"manifests/{artifact_id}.json", "rb") as handle:
                data = handle.read(MAX_MANIFEST_BYTES + 1)
            return deserialize(data, artifact_id)
        except FileNotFoundError:
            raise PreservationError("MissingManifest", "Artifact manifest is missing.", artifact_id=artifact_id) from None
        except OSError:
            raise PreservationError("UnreadableManifest", "Artifact manifest could not be read.", artifact_id=artifact_id) from None
        except PreservationError as error:
            if error.category == "InvalidFileType":
                raise PreservationError("InvalidManifest", "Manifest must be a regular file.", artifact_id=artifact_id) from None
            raise

    def _has_stages(self, artifact_id: str) -> bool:
        present = False
        for kind in ("raw", "manifest"):
            path = self._storage.path(f"staging/{artifact_id}.{kind}.tmp")
            try:
                path.lstat()
                present = True
            except FileNotFoundError:
                pass
        return present

    def verify(self, artifact_id: str) -> IntegrityResult:
        """Verify metadata, completion state, and raw content without modifying storage."""
        artifact_parts(artifact_id)
        try:
            record = self.load(artifact_id)
            if self._has_stages(artifact_id):
                return IntegrityResult(artifact_id, IntegrityStatus.INCOMPLETE_ARTIFACT,
                                       "Staged files remain for this artifact.")
        except PreservationError as error:
            if error.category == "UnauthorizedDestination":
                status = IntegrityStatus.PATH_AUTHORIZATION_FAILURE
            elif error.category == "InvalidRoot":
                status = IntegrityStatus.UNREADABLE_ARTIFACT
            else:
                status = IntegrityStatus.INVALID_MANIFEST
            return IntegrityResult(artifact_id, status, str(error))
        except OSError:
            return IntegrityResult(artifact_id, IntegrityStatus.UNREADABLE_ARTIFACT,
                                   "Storage could not be inspected.")
        return verify_content(self._storage, record.artifact)

    def discover(self) -> DiscoveryResult:
        """List validated metadata and structurally complete IDs, reporting corruption."""
        records, complete, issues = [], [], []
        try:
            inventory = self._storage.inventory()
        except (PreservationError, OSError) as error:
            problem = error if isinstance(error, PreservationError) else io_error(error)
            return DiscoveryResult(issues=(problem.as_failure(),))
        for artifact_id in sorted(inventory, key=lambda key: (*artifact_parts(key), key)):
            state = inventory[artifact_id]
            source_id, _ = artifact_parts(artifact_id)
            if "manifest" in state:
                try:
                    records.append(self.load(artifact_id))
                except PreservationError as error:
                    issues.append(PreservationFailure(error.category, str(error), source_id, artifact_id))
                    continue
            if "manifest" in state and "raw" in state and not state.intersection({"raw_stage", "manifest_stage"}):
                complete.append(artifact_id)
            else:
                issues.append(PreservationFailure("IncompleteArtifact", "Reservation, raw file, manifest, or staged files form an incomplete operation.",
                                                  source_id, artifact_id))
        return DiscoveryResult(tuple(records), tuple(complete), tuple(issues))
