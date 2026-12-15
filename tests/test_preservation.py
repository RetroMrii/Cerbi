"""Synthetic storage, fault injection, and acquisition-to-preservation demonstrations."""

import errno
import hashlib
import json
import os
import shutil
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from cerbi.acquisition import AcquiredEvidence, AcquisitionBatch, AcquisitionService, SourceRegistry
from cerbi.models import AcquisitionFailure, AcquisitionMethod, EvidenceArtifact, EvidenceOrigin, EvidenceSource
from cerbi.preservation import IntegrityStatus, PreservationError, PreservationService
from cerbi.preservation import manifest
from cerbi.preservation.storage import Storage
from test_acquisition import laboratory_endpoint  # Reuse the isolated DEV-03 server fixture.

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_lab_report.json"
STAMP = datetime(2026, 1, 2, 3, 4, 5, 6789, tzinfo=UTC)


def make_source(source_id="E01", location="synthetic/report.json", method=AcquisitionMethod.LOCAL):
    return EvidenceSource(source_id, "Synthetic report", "lab_report", str(location),
                          EvidenceOrigin.SYNTHETIC, method, publisher="Synthetic lab",
                          report_date=STAMP, limitations=("Synthetic data only", "No verified control findings"))


def acquired(source_id="E01", content=b"abc", location="synthetic/report.json"):
    return AcquiredEvidence(source_id, "report.json", str(location), content, STAMP)


@pytest.fixture
def registry():
    return SourceRegistry([make_source(), make_source("E02"), make_source("E001")])


@pytest.fixture
def service(tmp_path, registry):
    return PreservationService(tmp_path / "store", registry)


def manifest_path(service, artifact):
    return service.root / "manifests" / f"{artifact.artifact_id}.json"


def document(service, artifact):
    return json.loads(manifest_path(service, artifact).read_text(encoding="utf-8"))


def assert_error(category, operation):
    with pytest.raises(PreservationError) as exc:
        operation()
    assert exc.value.category == category
    assert "secret-value" not in str(exc.value)
    return exc.value


@pytest.mark.parametrize("content", [b"abc", b"\x00\xff\xfe\r\n\x80", b""])
def test_preserve_exact_bytes_metadata_and_verified_content(service, content):
    event = acquired(content=content)
    artifact = service.preserve(event)
    assert isinstance(artifact, EvidenceArtifact)
    assert artifact.artifact_id == "E01-A001" and artifact.source_id == "E01"
    assert artifact.preserved_path == "raw/E01/E01-A001.bin"
    assert (service.root / artifact.preserved_path).read_bytes() == content
    assert artifact.size_bytes == len(content)
    assert artifact.sha256 == hashlib.sha256(content).hexdigest()
    if content == b"abc":
        assert artifact.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert artifact.collected_at == event.collected_at
    record = service.load(artifact.artifact_id)
    assert record.artifact == artifact
    assert record.preserved_at.tzinfo is UTC and record.preserved_at != event.collected_at
    assert service.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
    assert list((service.root / "staging").iterdir()) == []
    assert (service.root / "reservations" / "E01-A001.reserved").is_file()


def test_manifest_full_snapshot_and_reload_without_registry(service, registry):
    artifact = service.preserve(acquired(location="synthetic/directory/actual.json"))
    data = document(service, artifact)
    assert data["schema_version"] == 1
    assert set(data) == {"schema_version", "artifact", "source", "acquired_from", "preserved_at"}
    assert data["artifact"]["collected_at"] == STAMP.isoformat()
    assert data["artifact"]["size_bytes"] == 3
    assert data["source"] == {
        "source_id": "E01", "name": "Synthetic report", "source_type": "lab_report",
        "location": "synthetic/report.json", "origin": "synthetic", "acquisition_method": "local",
        "publisher": "Synthetic lab", "report_date": STAMP.isoformat(),
        "limitations": ["Synthetic data only", "No verified control findings"],
    }
    assert data["acquired_from"] == "synthetic/directory/actual.json"
    reopened = PreservationService(service.root)
    assert reopened.load(artifact.artifact_id).source == registry.get("E01")
    assert reopened.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
    assert_error("MissingRegisteredSource", lambda: reopened.preserve(acquired()))
    with pytest.raises(FrozenInstanceError):
        reopened.load(artifact.artifact_id).acquired_from = "modified"


def test_optional_source_metadata_and_utc_round_trip(tmp_path):
    source = replace(make_source(), publisher=None, report_date=None, limitations=())
    service = PreservationService(tmp_path / "store", SourceRegistry([source]))
    event = replace(acquired(), collected_at=STAMP.astimezone(timezone(timedelta(hours=5.5))))
    artifact = service.preserve(event)
    loaded = service.load(artifact.artifact_id)
    assert loaded.source == source
    assert loaded.artifact.collected_at == STAMP and loaded.artifact.collected_at.tzinfo is UTC


def test_independent_sequences_exact_padding_and_duplicate_content(service):
    ids = [service.preserve(acquired(source_id)).artifact_id for source_id in ("E01", "E02", "E001", "E01")]
    assert ids == ["E01-A001", "E02-A001", "E001-A001", "E01-A002"]
    records = service.discover().records
    assert len({r.artifact.sha256 for r in records}) == 1
    assert [r.artifact.artifact_id for r in records] == ["E001-A001", "E01-A001", "E01-A002", "E02-A001"]
    later = replace(acquired(), collected_at=STAMP + timedelta(days=1))
    artifact = service.preserve(later)
    assert artifact.artifact_id == "E01-A003" and artifact.collected_at == later.collected_at


def test_identifier_survives_instances_and_process_restart(service, registry):
    first = service.preserve(acquired())
    assert PreservationService(service.root, registry).preserve(acquired()).artifact_id == "E01-A002"
    code = """
import sys
from datetime import UTC, datetime
from cerbi.acquisition import AcquiredEvidence, SourceRegistry
from cerbi.models import EvidenceSource, EvidenceOrigin, AcquisitionMethod
from cerbi.preservation import PreservationService
source = EvidenceSource('E01', 'Synthetic', 'report', 'synthetic/report.json',
                        EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL)
service = PreservationService(sys.argv[1], SourceRegistry([source]))
print(service.preserve(AcquiredEvidence('E01', 'report.json', source.location, b'abc', datetime.now(UTC))).artifact_id)
"""
    completed = subprocess.run([sys.executable, "-c", code, str(service.root)],
                               capture_output=True, text=True, check=True, timeout=15)
    assert completed.stdout.strip() == "E01-A003"
    assert service.verify(first.artifact_id).status is IntegrityStatus.VERIFIED


def test_reservations_survive_deleted_artifacts_and_wide_sequences(service):
    artifact = service.preserve(acquired())
    (service.root / artifact.preserved_path).unlink()
    manifest_path(service, artifact).unlink()
    assert service.preserve(acquired()).artifact_id == "E01-A002"
    (service.root / "reservations" / "E01-A999.reserved").touch()
    assert service.preserve(acquired()).artifact_id == "E01-A1000"
    issues = service.discover().issues
    assert {i.artifact_id for i in issues} == {"E01-A001", "E01-A999"}
    assert all(i.category == "IncompleteArtifact" for i in issues)


def test_existing_orphans_manifests_and_stages_reserve_identity(service):
    raw = service.root / "raw" / "E01"
    raw.mkdir()
    orphan = raw / "E01-A005.bin"
    orphan.write_bytes(b"existing raw")
    malformed = service.root / "manifests" / "E01-A009.json"
    malformed.write_bytes(b"not json")
    old_stage = service.root / "staging" / "E01-A010.raw.tmp"
    old_stage.write_bytes(b"pre-existing partial data")
    assert service.preserve(acquired()).artifact_id == "E01-A011"
    found = service.discover()
    assert found.complete_artifact_ids == ("E01-A011",)
    assert {(i.artifact_id, i.category) for i in found.issues} == {
        ("E01-A005", "IncompleteArtifact"), ("E01-A009", "InvalidManifest"), ("E01-A010", "IncompleteArtifact"),
    }
    assert orphan.read_bytes() == b"existing raw"
    assert malformed.read_bytes() == b"not json" and old_stage.read_bytes() == b"pre-existing partial data"


@pytest.mark.parametrize("destination", ["reservation", "raw", "manifest", "stage"])
def test_exclusive_creation_never_overwrites_unexpected_destination(service, monkeypatch, destination):
    sentinel = b"pre-existing evidence"
    paths = []
    original_open, original_publish, original_stage = Storage.open, Storage.publish, Storage.write_stage

    @contextmanager
    def collide_reservation(storage, relative, mode):
        if relative.endswith(".reserved") and mode == "xb":
            path = storage.path(relative)
            path.write_bytes(sentinel)
            paths.append(path)
        with original_open(storage, relative, mode) as handle:
            yield handle

    def collide_final(storage, staged, final):
        if (destination == "raw" and final.endswith(".bin")) or (destination == "manifest" and final.endswith(".json")):
            path = storage.path(final)
            path.write_bytes(sentinel)
            paths.append(path)
        original_publish(storage, staged, final)

    def collide_stage(storage, relative, data, owned):
        path = storage.path(relative)
        path.write_bytes(sentinel)
        paths.append(path)
        original_stage(storage, relative, data, owned)

    if destination == "reservation":
        monkeypatch.setattr(Storage, "open", collide_reservation)
    elif destination == "stage":
        monkeypatch.setattr(Storage, "write_stage", collide_stage)
    else:
        monkeypatch.setattr(Storage, "publish", collide_final)
    error = assert_error("ArtifactCollision", lambda: service.preserve(acquired()))
    assert error.source_id == "E01" and error.artifact_id == "E01-A001"
    assert paths and all(path.read_bytes() == sentinel for path in paths)


@pytest.mark.parametrize("field,value", [
    (("schema_version",), 2), (("schema_version",), True), (("schema_version",), 1.0),
    (("artifact", "artifact_id"), "E01-A002"), (("artifact", "artifact_id"), "E01-A000"),
    (("artifact", "source_id"), "E02"), (("artifact", "sha256"), "F" * 64),
    (("artifact", "sha256"), "f" * 63), (("artifact", "size_bytes"), True),
    (("artifact", "size_bytes"), -1), (("artifact", "size_bytes"), 3.0),
    (("artifact", "size_bytes"), "3"), (("artifact", "collected_at"), "2026-01-01T01:02:03"),
    (("artifact", "collected_at"), None), (("artifact", "original_filename"), "../unsafe"),
    (("source", "source_id"), "E02"), (("source", "name"), " "),
    (("source", "publisher"), []), (("source", "origin"), "unknown"),
    (("source", "acquisition_method"), 12), (("source", "limitations"), "text"),
    (("source", "limitations"), [None]), (("source", "report_date"), "2026-01-01"),
    (("preserved_at",), "invalid"), (("preserved_at",), "2026-01-01T00:00:00"),
    (("acquired_from",), None), (("acquired_from",), "https://host/report?token=secret-value"),
])
def test_invalid_manifest_metadata_rejected(service, field, value):
    artifact = service.preserve(acquired())
    data = document(service, artifact)
    target = data
    for key in field[:-1]:
        target = target[key]
    target[field[-1]] = value
    manifest_path(service, artifact).write_text(json.dumps(data), encoding="utf-8")
    assert_error("InvalidManifest", lambda: service.load(artifact.artifact_id))
    assert service.verify(artifact.artifact_id).status is IntegrityStatus.INVALID_MANIFEST
    discovery = service.discover()
    assert discovery.records == () and discovery.issues[0].category == "InvalidManifest"


@pytest.mark.parametrize("path", ["../outside", "/absolute.bin", "C:/outside.bin", "raw/E02/E01-A001.bin", "raw\\E01\\E01-A001.bin", "raw/E01/../E01/E01-A001.bin"])
def test_unsafe_stored_paths_rejected_without_access(service, path):
    artifact = service.preserve(acquired())
    data = document(service, artifact)
    data["artifact"]["preserved_path"] = path
    manifest_path(service, artifact).write_text(json.dumps(data), encoding="utf-8")
    assert_error("UnauthorizedDestination", lambda: service.load(artifact.artifact_id))
    assert service.verify(artifact.artifact_id).status is IntegrityStatus.PATH_AUTHORIZATION_FAILURE


@pytest.mark.parametrize("change", ["missing", "extra", "duplicate", "malformed", "too_large", "wrong_root_type"])
def test_manifest_contract_is_explicit(service, change):
    artifact = service.preserve(acquired())
    data = document(service, artifact)
    if change == "missing":
        del data["source"]["publisher"]
    elif change == "extra":
        data["authorization_header"] = "secret-value"
    if change == "duplicate":
        content = '{"schema_version": 1, "schema_version": 1}'
    elif change == "malformed":
        content = "{not json"
    elif change == "too_large":
        content = " " * (manifest.MAX_MANIFEST_BYTES + 1)
    elif change == "wrong_root_type":
        content = "[]"
    else:
        content = json.dumps(data)
    manifest_path(service, artifact).write_text(content, encoding="utf-8")
    assert_error("InvalidManifest", lambda: service.load(artifact.artifact_id))


@pytest.mark.parametrize("filename", ["../escape.txt", "C:\\escape.txt", "/escape.txt", "a/b.txt", "a:b.txt", "NUL.txt", "trailing.", "a\nfile"])
def test_unsafe_filename_rejected_before_allocation(service, filename):
    assert_error("UnsafeFilename", lambda: service.preserve(replace(acquired(), original_filename=filename)))
    assert list((service.root / "reservations").iterdir()) == []


def test_missing_or_mismatched_source_is_not_invented(service, registry, monkeypatch):
    error = assert_error("MissingRegisteredSource", lambda: service.preserve(acquired("E99")))
    assert error.source_id == "E99" and error.artifact_id is None
    monkeypatch.setattr(registry, "get", lambda source_id: make_source("E02"))
    assert_error("SourceMismatch", lambda: service.preserve(acquired()))
    assert list((service.root / "reservations").iterdir()) == []


@pytest.mark.parametrize("location", [
    "https://example.test/report?token=secret-value", "https://example.test/report?public=1",
    "https://example.test/report#fragment", "https://user:secret-value@example.test/report",
])
def test_actual_secret_bearing_url_is_rejected_not_redacted(service, location):
    assert_error("UnsafeProvenance", lambda: service.preserve(acquired(location=location)))
    assert service.discover().records == ()
    assert list((service.root / "reservations").iterdir()) == []


def test_registered_query_url_rejected_and_safe_http_location_retained(tmp_path):
    url = "https://publication.example/report.pdf?edition=1"
    registry = SourceRegistry([make_source(location=url, method=AcquisitionMethod.HTTP)])
    service = PreservationService(tmp_path / "store", registry)
    assert_error("UnsafeProvenance", lambda: service.preserve(acquired(location=url)))
    safe = "https://publication.example/report.pdf"
    safe_registry = SourceRegistry([make_source(location=safe, method=AcquisitionMethod.HTTP)])
    service = PreservationService(service.root, safe_registry)
    assert_error("SourceMismatch", lambda: service.preserve(acquired(location="https://different.example/report")))
    artifact = service.preserve(acquired(location=safe))
    assert service.load(artifact.artifact_id).acquired_from == safe
    assert service.load(artifact.artifact_id).source.location == safe


def test_root_pinned_and_complete_store_relocatable(tmp_path, registry, monkeypatch):
    monkeypatch.chdir(tmp_path)
    service = PreservationService("store", registry)
    artifact = service.preserve(acquired())
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    assert service.preserve(acquired()).artifact_id == "E01-A002"
    moved = tmp_path / "relocated"
    shutil.copytree(service.root, moved)
    reopened = PreservationService(moved, registry)
    assert reopened.load(artifact.artifact_id).artifact == artifact
    assert reopened.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
    assert reopened.preserve(acquired()).artifact_id == "E01-A003"


def test_invalid_root_types_and_traversal(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b"existing")
    assert_error("InvalidRoot", lambda: PreservationService(path))
    assert_error("InvalidRoot", lambda: PreservationService(tmp_path / ".." / "escape"))
    assert_error("InvalidRoot", lambda: PreservationService(""))
    with pytest.raises(TypeError):
        PreservationService(None)
    assert path.read_bytes() == b"existing"


@pytest.mark.parametrize("target", ["root", "raw", "raw_file", "manifest_file"])
def test_symbolic_links_are_rejected(tmp_path, registry, target):
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "sentinel"
    sentinel.write_bytes(b"unchanged")
    root = tmp_path / "store"
    if target == "root":
        link, destination = root, outside
    else:
        service = PreservationService(root, registry)
        if target == "raw":
            link, destination = root / "raw", outside
            link.rmdir()
        else:
            artifact = service.preserve(acquired())
            link = root / artifact.preserved_path if target == "raw_file" else manifest_path(service, artifact)
            link.unlink()
            destination = sentinel
    try:
        link.symlink_to(destination, target_is_directory=destination.is_dir())
    except OSError as error:
        if os.name == "nt" and error.winerror == 1314:
            pytest.skip("Windows does not grant symlink creation privilege")
        raise
    if target == "root":
        assert_error("UnauthorizedDestination", lambda: PreservationService(root, registry))
    elif target == "raw":
        assert_error("UnauthorizedDestination", lambda: service.preserve(acquired()))
    else:
        assert service.verify(artifact.artifact_id).status is IntegrityStatus.PATH_AUTHORIZATION_FAILURE
        assert service.discover().issues[0].category == "UnauthorizedDestination"
    assert sentinel.read_bytes() == b"unchanged"


@pytest.mark.skipif(os.name != "nt", reason="Windows junction integration")
def test_windows_junction_rejected(tmp_path):
    outside, junction = tmp_path / "outside", tmp_path / "junction"
    outside.mkdir()
    quote = lambda path: "'" + str(path).replace("'", "''") + "'"
    command = f"New-Item -ItemType Junction -Path {quote(junction)} -Target {quote(outside)} -ErrorAction Stop | Out-Null"
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                   capture_output=True, check=True, timeout=15)
    assert_error("UnauthorizedDestination", lambda: PreservationService(junction))
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("mutation,status", [
    ("missing", IntegrityStatus.MISSING_ARTIFACT), ("size", IntegrityStatus.SIZE_MISMATCH),
    ("same_size", IntegrityStatus.CHECKSUM_MISMATCH), ("directory", IntegrityStatus.INVALID_FILE_TYPE),
])
def test_integrity_failure_is_explicit_and_does_not_repair(service, mutation, status):
    artifact = service.preserve(acquired())
    raw = service.root / artifact.preserved_path
    if mutation == "missing":
        raw.unlink()
    elif mutation == "directory":
        raw.unlink()
        raw.mkdir()
    else:
        raw.write_bytes(b"modified" if mutation == "size" else b"xyz")
    before_manifest = manifest_path(service, artifact).read_bytes()
    before_raw = raw.read_bytes() if raw.is_file() else None
    assert service.load(artifact.artifact_id).artifact == artifact
    assert service.verify(artifact.artifact_id).status is status
    assert manifest_path(service, artifact).read_bytes() == before_manifest
    if before_raw is not None:
        assert raw.read_bytes() == before_raw
    if mutation == "missing":
        found = service.discover()
        assert len(found.records) == 1 and found.complete_artifact_ids == ()
        assert found.issues[0].category == "IncompleteArtifact"


def test_integrity_unreadable_and_chunked_reads(service, monkeypatch):
    artifact = service.preserve(acquired(content=b"a" * (150 * 1024)))
    original = Storage.open
    sizes = []

    class Reader:
        def __init__(self, handle):
            self.handle = handle

        def read(self, size=-1):
            sizes.append(size)
            assert 0 < size <= 64 * 1024
            return self.handle.read(size)

    @contextmanager
    def track(storage, relative, mode):
        with original(storage, relative, mode) as handle:
            yield Reader(handle) if relative.endswith(".bin") else handle

    monkeypatch.setattr(Storage, "open", track)
    assert service.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
    assert len(sizes) >= 3

    @contextmanager
    def deny(storage, relative, mode):
        if relative.endswith(".bin"):
            raise PermissionError("secret-value")
        with original(storage, relative, mode) as handle:
            yield handle

    monkeypatch.setattr(Storage, "open", deny)
    result = service.verify(artifact.artifact_id)
    assert result.status is IntegrityStatus.UNREADABLE_ARTIFACT and "secret-value" not in result.message


@pytest.mark.parametrize("phase", ["raw", "manifest", "finalize", "raw_verify"])
def test_failed_operations_cleanup_own_stages_and_keep_existing_evidence(service, monkeypatch, phase):
    existing = service.preserve(acquired())
    old_raw = (service.root / existing.preserved_path).read_bytes()
    old_manifest = manifest_path(service, existing).read_bytes()
    original_write, original_publish = Storage.write_stage, Storage.publish

    def fail_write(storage, relative, data, owned):
        if phase == "raw_verify" and relative.endswith(".raw.tmp"):
            original_write(storage, relative, b"wrong", owned)
        elif (phase == "raw" and relative.endswith(".raw.tmp")) or (phase == "manifest" and relative.endswith(".manifest.tmp")):
            original_write(storage, relative, data[:1], owned)
            raise OSError(errno.EIO, "secret-value")
        else:
            original_write(storage, relative, data, owned)

    def fail_publish(storage, staged, final):
        if phase == "finalize" and final.startswith("manifests/"):
            raise OSError(errno.EIO, "secret-value")
        original_publish(storage, staged, final)

    monkeypatch.setattr(Storage, "write_stage", fail_write)
    monkeypatch.setattr(Storage, "publish", fail_publish)
    category = "IntegrityVerificationFailure" if phase == "raw_verify" else "StorageIOFailure"
    error = assert_error(category, lambda: service.preserve(acquired()))
    assert error.artifact_id == "E01-A002" and error.cleanup_pending == ()
    assert list((service.root / "staging").iterdir()) == []
    assert (service.root / existing.preserved_path).read_bytes() == old_raw
    assert manifest_path(service, existing).read_bytes() == old_manifest
    found = service.discover()
    assert found.complete_artifact_ids == (existing.artifact_id,)
    assert found.issues[0].artifact_id == "E01-A002"
    assert found.issues[0].category == "IncompleteArtifact"


def test_serialization_failure_and_unexpected_defects(service, monkeypatch):
    original = manifest.json.dumps
    monkeypatch.setattr(manifest.json, "dumps", lambda *args, **kwargs: (_ for _ in ()).throw(TypeError("secret-value")))
    assert_error("ManifestSerializationFailure", lambda: service.preserve(acquired()))
    monkeypatch.setattr(manifest.json, "dumps", original)
    monkeypatch.setattr(Storage, "write_stage", lambda *args: (_ for _ in ()).throw(RuntimeError("programming defect")))
    with pytest.raises(RuntimeError, match="programming defect"):
        service.preserve(acquired())
    assert service.discover().complete_artifact_ids == ()


def test_cleanup_failure_is_visible_and_blocks_completion(service, monkeypatch):
    original_unlink = Path.unlink

    def deny_stage(path, *args, **kwargs):
        if path.name.endswith(".tmp"):
            raise PermissionError("secret-value")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", deny_stage)
    error = assert_error("CleanupFailure", lambda: service.preserve(acquired()))
    assert len(error.cleanup_pending) == 2
    assert service.discover().complete_artifact_ids == ()
    assert service.verify("E01-A001").status is IntegrityStatus.INCOMPLETE_ARTIFACT


def test_batch_retains_acquisition_failures_and_isolates_operational_failure(service, monkeypatch):
    original = Storage.write_stage
    failed = False

    def fail_once(storage, relative, data, owned):
        nonlocal failed
        if not failed:
            failed = True
            raise PermissionError("secret-value")
        original(storage, relative, data, owned)

    monkeypatch.setattr(Storage, "write_stage", fail_once)
    acquisition_failure = AcquisitionFailure("E99", "synthetic/missing", "MissingFile", "Synthetic missing report", STAMP)
    batch = AcquisitionBatch((acquired(), acquired("E02"), acquired()), (acquisition_failure,))
    result = service.preserve_batch(batch)
    assert [a.artifact_id for a in result.artifacts] == ["E02-A001", "E01-A002"]
    assert len(result.failures) == 1 and result.failures[0].category == "StoragePermissionFailure"
    assert result.failures[0].source_id == "E01" and result.failures[0].artifact_id == "E01-A001"
    assert result.failures[0].occurred_at.tzinfo is UTC
    assert result.acquisition_failures is batch.failures
    assert result.not_attempted_indices == ()


def test_root_failure_stops_batch_without_repeated_writes(service):
    (service.root / "manifests").rmdir()
    (service.root / "manifests").write_bytes(b"wrong type")
    result = service.preserve_batch(AcquisitionBatch((acquired(), acquired("E02"), acquired())))
    assert result.artifacts == () and len(result.failures) == 1
    assert result.failures[0].category == "InvalidRoot"
    assert result.not_attempted_indices == (1, 2)
    assert list((service.root / "reservations").iterdir()) == []


def test_unrecognized_storage_entry_blocks_writes(service):
    unknown = service.root / "staging" / "unknown.tmp"
    unknown.write_bytes(b"pre-existing")
    assert_error("InvalidStorageState", lambda: service.preserve(acquired()))
    assert service.discover().issues[0].category == "InvalidStorageState"
    assert unknown.read_bytes() == b"pre-existing"


@pytest.mark.parametrize("phase", ["inventory", "reservation", "disk_full"])
def test_shared_storage_failure_stops_batch(service, monkeypatch, phase):
    if phase == "inventory":
        def unreadable(storage):
            raise PermissionError("secret-value")
        monkeypatch.setattr(Storage, "inventory", unreadable)
    elif phase == "reservation":
        original = Storage.open

        @contextmanager
        def denied(storage, relative, mode):
            if relative.startswith("reservations/"):
                raise PermissionError("secret-value")
            with original(storage, relative, mode) as handle:
                yield handle
        monkeypatch.setattr(Storage, "open", denied)
    else:
        def full(*args):
            raise OSError(errno.ENOSPC, "secret-value")
        monkeypatch.setattr(Storage, "write_stage", full)
    result = service.preserve_batch(AcquisitionBatch((acquired(), acquired("E02"))))
    assert result.artifacts == () and result.not_attempted_indices == (1,)
    failure, = result.failures
    assert failure.source_id == "E01" and "secret-value" not in failure.message
    assert failure.artifact_id == (None if phase == "inventory" else "E01-A001")
    assert failure.category == ("StorageIOFailure" if phase == "disk_full" else "StoragePermissionFailure")


def test_unsupported_publication_fails_without_success_or_lost_bytes(service, monkeypatch):
    def unsupported(*args, **kwargs):
        raise OSError(errno.ENOTSUP, "unsupported hard links")
    monkeypatch.setattr(os, "link", unsupported)
    result = service.preserve_batch(AcquisitionBatch((acquired(), acquired("E02"))))
    assert result.artifacts == () and result.not_attempted_indices == (1,)
    assert result.failures[0].category == "StorageIOFailure"
    assert list((service.root / "staging").iterdir()) == []
    found = service.discover()
    assert found.complete_artifact_ids == ()
    assert found.issues[0].artifact_id == "E01-A001"


@pytest.mark.parametrize("identifier", ["../escape", "E1-A001", "E01-A000", "E01-A01"])
def test_invalid_lookup_ids_rejected_without_filesystem_use(service, identifier):
    for operation in (service.load, service.verify):
        with pytest.raises(ValueError):
            operation(identifier)


def test_academic_local_acquisition_preservation_reload_and_tamper(tmp_path, capsys):
    original = FIXTURE.read_bytes()
    registry = SourceRegistry([make_source("E9001", FIXTURE.resolve())])
    acquired_batch = AcquisitionService(registry).acquire("E9001")
    assert acquired_batch.failures == ()
    service = PreservationService(tmp_path / "demonstration", registry)
    batch = service.preserve_batch(acquired_batch)
    assert batch.failures == ()
    artifact, = batch.artifacts
    reader = PreservationService(service.root)
    assert reader.load(artifact.artifact_id).artifact == artifact
    before = reader.verify(artifact.artifact_id)
    assert before.status is IntegrityStatus.VERIFIED
    raw = reader.root / artifact.preserved_path
    modified = bytearray(raw.read_bytes())
    modified[0] ^= 1
    raw.write_bytes(modified)
    after = reader.verify(artifact.artifact_id)
    assert after.status is IntegrityStatus.CHECKSUM_MISMATCH
    assert FIXTURE.read_bytes() == original
    print(json.dumps(dict(demonstration="synthetic local", artifact_id=artifact.artifact_id,
                         size_bytes=artifact.size_bytes, sha256=artifact.sha256,
                         before=before.status.value, after=after.status.value)))
    assert artifact.artifact_id == "E9001-A001"
    with capsys.disabled():
        print(f"LOCAL DEMO {artifact.artifact_id} {artifact.size_bytes} {artifact.sha256} verified -> checksum_mismatch")


def test_academic_lab_http_download_to_preservation(tmp_path, laboratory_endpoint, capsys):
    base, content, received = laboratory_endpoint
    url = base + "/report.json"
    registry = SourceRegistry([make_source("E9002", url, AcquisitionMethod.HTTP)])
    batch = AcquisitionService(registry).acquire("E9002")
    service = PreservationService(tmp_path / "download-demo", registry)
    result = service.preserve_batch(batch)
    artifact, = result.artifacts
    assert result.failures == result.acquisition_failures == ()
    record = PreservationService(service.root).load(artifact.artifact_id)
    assert record.acquired_from == record.source.location == url
    assert (service.root / artifact.preserved_path).read_bytes() == content
    assert service.verify(artifact.artifact_id).status is IntegrityStatus.VERIFIED
    assert received == ["/report.json"] and artifact.artifact_id == "E9002-A001"
    with capsys.disabled():
        print(f"HTTP DEMO {artifact.artifact_id} {artifact.size_bytes} {artifact.sha256} verified")
