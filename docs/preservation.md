# Evidence preservation (DEV-04)

DEV-04 consumes DEV-03 `AcquiredEvidence` records and persists exact raw bytes,
source snapshots, and SHA-256 metadata. It returns the existing DEV-02
`EvidenceArtifact`. It does not acquire evidence, parse evidence content,
authenticate sources, normalize records, or produce findings. DEV-05 will own
normalization and references back to preserved artifacts.

## Public API

Import from `cerbi.preservation`:

| API | Behavior |
| --- | --- |
| `PreservationService(root, registry=None)` | Select and initialize a storage root. Writes require the DEV-03 `SourceRegistry`; reads use persisted source snapshots. |
| `service.preserve(acquired)` | Preserve one `AcquiredEvidence`; return a verified `EvidenceArtifact` or raise `PreservationError`. |
| `service.preserve_batch(batch)` | Consume the DEV-03 `AcquisitionBatch` in its existing order; return `PreservationBatch`. |
| `service.load(artifact_id)` | Return validated `PreservedRecord` metadata without checking raw content. |
| `service.discover()` | Return `DiscoveryResult` with metadata records, structurally complete IDs, and explicit issues. |
| `service.verify(artifact_id)` | Return an `IntegrityResult`; do not repair content or metadata. |
| `service.root` | Absolute, pinned `pathlib.Path` for the selected root. |

`PreservedRecord` contains `artifact`, `source`, `acquired_from`, and
`preserved_at`. Result records are frozen, slotted dataclasses. API misuse such
as an invalid lookup ID or wrong argument type raises `ValueError` or `TypeError`;
anticipated operational failures use `PreservationError`. Unexpected programming
defects propagate.

`PreservationBatch` retains `artifacts`, preservation `failures`, the original
`acquisition_failures`, and `not_attempted_indices`. The last field contains
zero-based indices into the input batch's `acquired` tuple after a fatal storage
failure. Failed acquisitions are never preserved. Individual artifact failures
can leave sequence gaps while independent records continue.

## Storage and allocation

The caller explicitly chooses the root. There is no implicit evidence directory.
Tests and demonstrations use temporary roots only.

```text
selected-root/
  raw/E01/E01-A001.bin
  manifests/E01-A001.json
  reservations/E01-A001.reserved
  staging/                         # empty after a successful operation
```

Raw destinations use validated IDs and a fixed `.bin` suffix, regardless of the
original content format. The safe original basename is retained separately in
metadata. No filename or source location controls destination directories.
The four controlled directories must contain only the documented names and file
types. Unknown entries, redirections, or misplaced artifacts block allocation
and are exposed as discovery issues; they are never silently removed.

Allocation scans raw files, manifests, permanent reservations, and stages. For
the exact source ID, it selects the largest persisted positive sequence plus
one, starting at 1 and formatting with at least three digits. Thus `E01-A999`
is followed by `E01-A1000`; `E01` and `E001` have independent sequences. Empty
reservation files are created exclusively and retained even when preservation
fails. They form a persistent allocation ledger without a separate mutable
counter. Allocation is tested across new instances and a separate Python process.

Deleting a raw file and manifest does not make its ID reusable while its
reservation remains. If someone removes every trace of a high sequence,
including its reservation, this implementation cannot remember that identity.
Retain reservations and back up the entire root. No deletion, compaction,
automatic recovery, or deduplication service is provided. Identical bytes from
repeated acquisitions or different sources remain separate artifacts.

The root is resolved at construction and remains independent of later working
directory changes. Stored artifact paths use forward slashes and are relative
to the root, allowing the entire directory to be relocated. Absolute source
locations remain historical provenance; relocating the store does not rewrite
them. Symbolic links and Windows reparse points, including junctions, are rejected
in checked storage paths. Existing hard links are not an authenticity boundary.

## Manifest schema 1

Each UTF-8 JSON manifest has exactly these top-level fields. All keys are
mandatory, including fields whose value may be `null` or an empty array.

| Field | Contents |
| --- | --- |
| `schema_version` | Integer `1`, excluding booleans. |
| `artifact` | `artifact_id`, `source_id`, `original_filename`, `preserved_path`, `sha256`, `size_bytes`, `collected_at`. |
| `source` | `source_id`, `name`, `source_type`, `location`, `origin`, `acquisition_method`, `publisher`, `report_date`, `limitations`. |
| `acquired_from` | Actual location supplied by the acquired record. |
| `preserved_at` | Separate preservation-start timestamp. |

`preserved_path` must equal `raw/{source_id}/{artifact_id}.bin` exactly. The
manifest filename, artifact ID, source snapshot, and artifact source ID must
agree. SHA-256 values are 64 lowercase hexadecimal characters. Sizes are
nonnegative integers excluding booleans. Source and artifact data are
reconstructed through the existing validated domain models.

Timestamps are emitted as timezone-aware ISO 8601 strings with `+00:00` UTC
offsets. Loading also accepts aware offsets and normalizes them to UTC; naive
timestamps are rejected. `collected_at` remains the original acquisition time;
`preserved_at` records the start of this preservation attempt, not a durable
transaction commit time. Unknown publishers and report dates remain `null`.
Enums serialize their string values; limitations serialize as arrays and reload
as tuples. JSON keys are sorted. Duplicate, missing, or extra keys, unsupported
versions, malformed metadata, and unsafe paths are rejected. Manifest reads and
writes are limited to 1 MiB. No schema migration is implemented.

## Provenance and privacy

The service looks up the acquired source ID through `SourceRegistry.get()` and
snapshots its metadata. It does not invent unavailable provenance or modify the
registered source. The actual local acquisition path can differ from a registered
directory location. For HTTP acquisition, the actual URL must equal the
registered URL, consistent with DEV-03's no-redirect policy.

V1 rejects HTTP(S) URLs containing user information, any query delimiter
(including benign or empty queries), or fragments in either registered or actual
locations. It never strips parameters and substitutes a different provenance
location. Such acquisitions require a supervisor-approved source location that
is safe to retain; callers must not falsify an already acquired record's URL.
Invalid URL syntax and control characters in locations are also rejected.

**Caller contract:** register and supply only metadata approved for persistent
storage. Paths, filenames, source names, publishers, and free-text limitations
may contain sensitive information; they are not subjected to heuristic secret
detection or redaction. Reject or appropriately arrange the source before
acquisition if full-fidelity metadata cannot safely be retained. Credential
headers have no manifest field. Raw bytes are intentionally not scanned or
redacted and may themselves be sensitive; protect the selected root accordingly.
Controlled failure messages omit source locations and OS exception details.
Snapshotting metadata does not establish authorization or authenticity.

## Completion, failures, and publication

One writer may use a root at a time. Within an attempt:

1. Validate source metadata, reserve an ID, and serialize/validate its manifest.
2. Exclusively write `staging/{id}.raw.tmp`; flush and `fsync`; reread it in
   64 KiB chunks to compare byte count and SHA-256 with the acquired bytes.
3. Exclusively write `staging/{id}.manifest.tmp`; flush, `fsync`, and read back
   the exact serialized metadata.
4. Publish raw content, then the manifest, using same-filesystem hard links that
   fail if a destination already exists. No replacing rename is used.
5. Remove only stages whose filesystem identity still matches this attempt's
   created file. Verify the final artifact before returning success.

Hard-link support is required (for example, NTFS or a supporting POSIX
filesystem). Unsupported filesystems fail explicitly; there is no fallback that
risks overwriting evidence. Neither raw final files, final manifests, permanent
reservations, nor pre-existing stages are removed during failure cleanup.
Unremovable current stages are reported in `cleanup_pending`.

The three relevant states are distinct:

- **Loaded metadata:** schema and metadata validation succeeded. Raw content
  might be missing or modified.
- **Structurally complete:** a valid manifest and regular raw file exist at
  expected locations with no corresponding stages. This does not check hashes.
- **Verified:** completion prerequisites and a fresh size/SHA-256 comparison
  succeeded. Successful `preserve()` requires this state.

Discovery sorts by exact source ID, numerical artifact sequence, then ID text.
It reports invalid manifests and incomplete reservations/raw/manifest/stage
combinations. A valid manifest with missing raw content remains loadable but
is not listed as complete. An unexpected namespace entry or unsafe filesystem
layout produces a root-level issue rather than a partial list claiming success.

Two final files cannot be published as a single transaction. Interruption can
leave reservation-only, raw-only, or staged states; discovery reports them.
Interruption after final publication and stage cleanup may leave complete
evidence even if the caller never received success. No automatic repair occurs.
File data is flushed, but directory-entry durability and sudden power-loss
recovery are not guaranteed. Backups and supervisor-led recovery remain needed.

Expected failure categories include `InvalidRoot`, `UnauthorizedDestination`,
`MissingRegisteredSource`, `SourceMismatch`, `UnsafeFilename`, `UnsafeProvenance`,
`ArtifactCollision`, `InvalidStorageState`, `StoragePermissionFailure`,
`StorageIOFailure`, `ManifestSerializationFailure`, `ManifestWriteFailure`,
`InvalidManifest`, `MissingManifest`, `UnreadableManifest`, `InvalidFileType`,
`IntegrityVerificationFailure`, `IncompleteArtifact`, and `CleanupFailure`.
Failures include source/artifact IDs when available, a UTC occurrence timestamp,
and unresolved cleanup paths. Before choosing an ID, failures have no artifact
ID; a reservation failure can identify the candidate that could not be reserved.

Batch processing stops after root/layout/containment/collision failures,
allocation inventory or reservation failures, disk-full/quota errors, unsupported
or cross-filesystem publication, or a successful-publication cleanup failure.
Other anticipated per-artifact failures
are recorded and independent items continue. An error detected during service
construction raises immediately, before any batch can run.

## Integrity semantics and limits

`verify()` reports `verified`, `missing_artifact`, `size_mismatch`,
`checksum_mismatch`, `invalid_manifest`, `path_authorization_failure`,
`unreadable_artifact`, `invalid_file_type`, or `incomplete_artifact`. Missing or
unreadable manifests are reported as `invalid_manifest`; unavailable root layout
is `unreadable_artifact`. Stage remnants prevent verification success. After
reading the raw file, size mismatch takes precedence over checksum mismatch if
both differ. A legitimate zero-byte file is valid when its recorded digest and
size agree. Verification never updates the manifest or repairs the raw file.

SHA-256 establishes consistency with the recorded digest, not original source
authenticity or factual correctness. A person able to replace both raw content
and its manifest can replace that reference digest. This is not forensic-grade
immutability, signed evidence, or legal chain-of-custody compliance.

Path checks reduce accidental escapes but do not provide race-free containment
against a hostile process replacing directories between checks. Multiple writers,
malicious local modification, network-filesystem guarantees, and power-loss
recovery are outside V1 guarantees. No administrator privilege is needed for
ordinary preservation. Symlink/junction tests depend on platform support.

DEV-03 holds each acquired payload and its successful batch in memory; preservation
does not duplicate the batch or stream acquisition. Raw hashing uses the existing
bytes and bounded disk reads, but there is no aggregate memory or disk quota.
Allocation scans all persisted names on each attempt; the reservation ledger and
per-artifact manifests grow with acquisition count. Verification reads the whole
artifact. These choices suit the controlled single-user laboratory scope.

## Executed synthetic academic example

The tests `test_academic_local_acquisition_preservation_reload_and_tamper` and
`test_academic_lab_http_download_to_preservation` in `tests/test_preservation.py`
are executable examples using the unchanged `synthetic_lab_report.json` fixture.
They register demonstration-only sources, acquire through DEV-03, preserve into
pytest temporary roots, reload manifests, and verify exact content. The HTTP
example reuses DEV-03's isolated `127.0.0.1` server with a dynamically assigned
port. It does not contact an external endpoint.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from cerbi.acquisition import AcquisitionService, SourceRegistry
from cerbi.models import AcquisitionMethod, EvidenceOrigin, EvidenceSource
from cerbi.preservation import IntegrityStatus, PreservationService

fixture = Path("tests/fixtures/synthetic_lab_report.json").resolve()
source = EvidenceSource(
    source_id="E9001", name="Synthetic laboratory report",
    source_type="laboratory_report", location=str(fixture),
    origin=EvidenceOrigin.SYNTHETIC, acquisition_method=AcquisitionMethod.LOCAL,
    limitations=("Synthetic fixture; not actual Kali laboratory evidence.",),
)
registry = SourceRegistry([source])
acquired = AcquisitionService(registry).acquire("E9001")
assert not acquired.failures
with TemporaryDirectory() as directory:
    writer = PreservationService(Path(directory) / "store", registry)
    result = writer.preserve_batch(acquired)
    assert not result.failures
    artifact, = result.artifacts
    reader = PreservationService(writer.root)
    assert reader.load(artifact.artifact_id).artifact == artifact
    assert reader.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
    raw = reader.root / artifact.preserved_path
    changed = bytearray(raw.read_bytes())
    changed[0] ^= 1                  # deliberate change to this temporary copy
    raw.write_bytes(changed)
    assert reader.verify(artifact.artifact_id).status is IntegrityStatus.CHECKSUM_MISMATCH
    print(artifact.artifact_id, artifact.size_bytes, artifact.sha256)
```

Executed test results: local `E9001-A001` and loopback HTTP `E9002-A001`, each
180 bytes with SHA-256
`cb90a2bdca12317965a6823c56012931732241bdadb8caa3790ecd4bd703a648`.
Both verified; the deliberately modified local copy then returned
`checksum_mismatch`. The original fixture remained unchanged. These IDs are not
entries in an actual investigation register. Source limitations and optional
unknown metadata remain visible in the manifest. No normalized records, security
conclusions, or SWOT classifications are produced.
