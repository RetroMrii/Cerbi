"""Synthetic normalization contracts, integrity boundaries, and academic examples."""

import csv
import json
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from cerbi.acquisition import AcquiredEvidence, AcquisitionService, SourceRegistry
from cerbi.models import AcquisitionMethod, EvidenceOrigin, EvidenceSource
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, DuplicateKind, EventType,
    ExternalClaim, InputFormat, LaboratoryReference, NormalizationLimits,
    NormalizationService, NormalizationSpec, Outcome, ProcessingStatus,
    RecordCategory, RecordMetadata, ReferenceBasis, SourceSchema, ValueScope, record_to_dict,
)
from cerbi.preservation import IntegrityStatus, PreservationService
from cerbi.normalization import service as service_module

FIXTURES = Path(__file__).parent / "fixtures"
STAMP = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
JOURNAL = {
    "__REALTIME_TIMESTAMP": "1700000000123456", "__CURSOR": "synthetic-cursor",
    "_HOSTNAME": "SYNTH-LAB", "SYSLOG_IDENTIFIER": "sshd", "_PID": "123",
    "MESSAGE": "Failed password for demo from 192.0.2.10 port 50022 ssh2",
}


def lines(*items):
    return ("\n".join(json.dumps(item) if not isinstance(item, str) else item for item in items) + "\n").encode()


@pytest.fixture
def store(tmp_path):
    registry = SourceRegistry()
    preservation = PreservationService(tmp_path / "preserved", registry)

    def put(content, filename="journal.jsonl", source_id="E9101", source_type="synthetic_test", origin=EvidenceOrigin.SYNTHETIC):
        if source_id not in registry.source_ids:
            registry.register(EvidenceSource(source_id, "Synthetic input", source_type, "synthetic/input",
                                             origin, AcquisitionMethod.LOCAL, limitations=("Synthetic tests only",)))
        if isinstance(content, str):
            content = content.encode()
        return preservation.preserve(AcquiredEvidence(source_id, filename, "synthetic/input", content, STAMP))

    return preservation, NormalizationService(preservation), put


def normalize(store, data, *, filename="journal.jsonl", schema=SourceSchema.JOURNAL, fmt=None, **put_options):
    preservation, normalizer, put = store
    artifact = put(data, filename, **put_options)
    return artifact, normalizer.normalize(NormalizationSpec(artifact.artifact_id, schema, fmt))


def categories(result):
    return {issue.category for issue in result.issues} | {failure.category for failure in result.failures}


def test_verified_journal_typed_metadata_and_non_mutation(store):
    preservation, normalizer, put = store
    artifact = put(lines(JOURNAL), source_id="E001")
    raw = preservation.root / artifact.preserved_path
    manifest = preservation.root / "manifests" / f"{artifact.artifact_id}.json"
    before = raw.read_bytes(), manifest.read_bytes()
    spec = NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL)
    result = normalizer.normalize(spec)
    assert result == normalizer.normalize(spec)
    assert result.processing_status is ProcessingStatus.COMPLETE
    event, = result.records
    assert isinstance(event, AuthenticationEvent)
    assert event.meta.record_id == "E001-A001-R0001" and event.meta.source_id == "E001"
    assert event.meta.artifact_id == artifact.artifact_id and event.meta.source_locator == "line:1"
    assert event.meta.origin is EvidenceOrigin.SYNTHETIC and event.meta.service == "ssh"
    assert event.meta.asset_id == "SYNTH-LAB" and event.native_event_id == "synthetic-cursor"
    assert event.meta.timestamp == datetime(2023, 11, 14, 22, 13, 20, 123456, tzinfo=UTC)
    assert event.outcome is Outcome.FAILURE and event.event_type is EventType.AUTHENTICATION
    assert event.username == "demo" and event.source_address == "192.0.2.10" and event.process_id == 123
    assert (raw.read_bytes(), manifest.read_bytes()) == before
    assert "message" not in record_to_dict(event)
    assert record_to_dict(event, include_message=True)["message"] == JOURNAL["MESSAGE"]
    json.dumps(record_to_dict(event), allow_nan=False)
    assert not hasattr(event, "__dict__")
    with pytest.raises(FrozenInstanceError):
        event.username = "changed"


@pytest.mark.parametrize("damage,status", [
    ("missing", IntegrityStatus.MISSING_ARTIFACT), ("size", IntegrityStatus.SIZE_MISMATCH),
    ("same_size", IntegrityStatus.CHECKSUM_MISMATCH), ("manifest", IntegrityStatus.INVALID_MANIFEST),
    ("stage", IntegrityStatus.INCOMPLETE_ARTIFACT), ("path", IntegrityStatus.PATH_AUTHORIZATION_FAILURE),
    ("directory", IntegrityStatus.INVALID_FILE_TYPE),
])
def test_integrity_failure_never_reaches_parser(store, monkeypatch, damage, status):
    preservation, normalizer, put = store
    artifact = put(lines(JOURNAL))
    raw = preservation.root / artifact.preserved_path
    manifest = preservation.root / "manifests" / f"{artifact.artifact_id}.json"
    if damage == "missing":
        raw.unlink()
    elif damage == "size":
        raw.write_bytes(b"changed")
    elif damage == "same_size":
        content = bytearray(raw.read_bytes())
        content[0] ^= 1
        raw.write_bytes(content)
    elif damage == "manifest":
        manifest.write_bytes(b"invalid")
    elif damage == "stage":
        (preservation.root / "staging" / f"{artifact.artifact_id}.raw.tmp").touch()
    elif damage == "path":
        document = json.loads(manifest.read_bytes())
        document["artifact"]["preserved_path"] = "../outside"
        manifest.write_text(json.dumps(document))
    else:
        raw.unlink()
        raw.mkdir()
    def forbidden(*args):
        pytest.fail("parser must not run for corrupt/incomplete evidence")
    monkeypatch.setattr(service_module, "journal", forbidden)
    result = normalizer.normalize(NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL))
    assert not result.records and result.processing_status is ProcessingStatus.FAILED
    failure, = result.failures
    assert failure.artifact_id == artifact.artifact_id and failure.integrity_status is status
    assert failure.stage == "integrity"


@pytest.mark.parametrize("change", ["bytes", "size", "manifest", "symlink"])
def test_snapshot_checked_again_after_initial_verification(store, monkeypatch, tmp_path, change):
    preservation, normalizer, put = store
    artifact = put(lines(JOURNAL))
    raw = preservation.root / artifact.preserved_path
    original = preservation.verify
    def race(identifier):
        result = original(identifier)
        if change == "bytes":
            raw.write_bytes(raw.read_bytes().replace(b"demo", b"test"))
        elif change == "size":
            raw.write_bytes(b"short")
        elif change == "manifest":
            path = preservation.root / "manifests" / f"{identifier}.json"
            data = json.loads(path.read_bytes())
            data["source"]["name"] = "changed metadata"
            path.write_text(json.dumps(data))
        else:
            outside = tmp_path / "outside.jsonl"
            outside.write_bytes(raw.read_bytes())
            raw.unlink()
            try:
                raw.symlink_to(outside)
            except OSError as error:
                if getattr(error, "winerror", None) == 1314:
                    pytest.skip("symlink privilege unavailable")
                raise
        return result
    monkeypatch.setattr(preservation, "verify", race)
    result = normalizer.normalize(NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL))
    assert not result.records and result.failures[0].stage == "integrity"
    assert result.failures[0].category in {"SnapshotChecksumMismatch", "SnapshotSizeMismatch", "MetadataChanged", "UnauthorizedSnapshot"}


@pytest.mark.parametrize("filename,fmt,expected", [
    ("report.json", InputFormat.JSON_LINES, "FormatConflict"),
    ("report.data", None, "UnsupportedFormat"),
    ("report.json", InputFormat.JSON, "SchemaFormatConflict"),
])
def test_format_conflicts_are_explicit(store, filename, fmt, expected):
    _, result = normalize(store, lines(JOURNAL), filename=filename, fmt=fmt)
    assert not result.records and expected in categories(result)


def test_explicit_format_and_schema_tags_and_bin_metadata(store):
    _, result = normalize(store, lines(JOURNAL), filename="original.bin", fmt=InputFormat.JSON_LINES)
    assert len(result.records) == 1
    _, conflict = normalize(store, lines(JOURNAL), source_id="E9102", source_type="configuration_v1")
    assert "SchemaConflict" in categories(conflict)
    for schema, fmt in (("guessed", InputFormat.JSON), (SourceSchema.JOURNAL, "yaml")):
        with pytest.raises(TypeError):
            NormalizationSpec("E01-A001", schema, fmt)
    with pytest.raises(TypeError):
        store[1].normalize(Path("arbitrary.jsonl"))


@pytest.mark.parametrize("message,service,event_type,outcome,username", [
    ("Failed password for invalid user demo from 192.0.2.10 port 12 ssh2", "sshd", EventType.AUTHENTICATION, Outcome.FAILURE, "demo"),
    ("Accepted publickey for demo from 2001:db8::1 port 12 ssh2: ED25519 example", "sshd", EventType.AUTHENTICATION, Outcome.SUCCESS, "demo"),
    ("pam_unix(sshd:auth): authentication failure; rhost=192.0.2.10 user=demo", "sshd", EventType.AUTHENTICATION, Outcome.FAILURE, "demo"),
    ("pam_unix(sudo:auth): authentication failure; rhost= user=", "sudo", EventType.AUTHENTICATION, Outcome.FAILURE, None),
    ("pam_unix(sshd:session): session opened for user demo(uid=1000) by (uid=0)", "sshd", EventType.SESSION_OPENED, Outcome.UNKNOWN, "demo"),
    ("pam_unix(sshd:session): session closed for user demo", "sshd", EventType.SESSION_CLOSED, Outcome.UNKNOWN, "demo"),
    ("demo : TTY=pts/0 ; PWD=/home/demo ; USER=root ; COMMAND=/usr/bin/id", "sudo", EventType.AUTHORIZATION, Outcome.UNKNOWN, "demo"),
    ("pam_unix(sudo:account): account validation complete", "sudo", EventType.UNKNOWN, Outcome.UNKNOWN, None),
    ("Authentication failed maybe", "sshd", EventType.UNKNOWN, Outcome.UNKNOWN, None),
    ("Accepted password for demo from 192.0.2.10 port 12 ssh2", "unrelated", EventType.UNKNOWN, Outcome.UNKNOWN, None),
    ("Accepted password for invalid user demo from 192.0.2.10 port 12 ssh2", "sshd", EventType.UNKNOWN, Outcome.UNKNOWN, None),
    ("Failed password for demo from 192.0.2.10 port 99999 ssh2", "sshd", EventType.UNKNOWN, Outcome.UNKNOWN, None),
])
def test_authentication_semantics_are_narrow(store, message, service, event_type, outcome, username):
    _, result = normalize(store, lines(dict(JOURNAL, MESSAGE=message, SYSLOG_IDENTIFIER=service)))
    event, = result.records
    assert (event.event_type, event.outcome, event.username) == (event_type, outcome, username)


@pytest.mark.parametrize("field,value", [
    ("_HOSTNAME", []), ("__CURSOR", ["binary"]), ("_PID", 123),
    ("SYSLOG_IDENTIFIER", {"name": "sshd"}), ("_COMM", [1, 2]),
    ("_SYSTEMD_UNIT", False), ("__REALTIME_TIMESTAMP", 1700000000123456),
])
def test_unexpected_journal_field_representations_are_issues(store, field, value):
    _, result = normalize(store, lines(dict(JOURNAL, **{field: value})))
    assert len(result.records) == 1 and "UnexpectedFieldType" in categories(result)
    assert any(issue.field == field for issue in result.issues)


@pytest.mark.parametrize("message", [None, [], "", 123])
def test_unusable_message_does_not_create_a_semantic_record(store, message):
    _, result = normalize(store, lines(dict(JOURNAL, MESSAGE=message)))
    assert result.records == () and result.issues


@pytest.mark.parametrize("timestamp", ["", None, "-1", "1.2", "not-time", "99999999999999999999"])
def test_missing_or_invalid_journal_timestamp_never_uses_collection_time(store, timestamp):
    _, result = normalize(store, lines(dict(JOURNAL, __REALTIME_TIMESTAMP=timestamp)))
    assert result.records[0].meta.timestamp is None and result.issues


def test_journal_field_precedence_missing_values_and_origin(store):
    row = {"MESSAGE": "ambiguous", "_COMM": "sshd", "_SYSTEMD_UNIT": "ignored.service", "evidence_origin": "observed"}
    _, result = normalize(store, lines(row))
    event, = result.records
    assert event.meta.asset_id is event.username is event.source_address is event.meta.timestamp is None
    assert event.meta.origin is EvidenceOrigin.SYNTHETIC and event.meta.service == "ssh"
    assert "OriginConflict" in categories(result)
    _, unit_result = normalize(store, lines({"MESSAGE": "unknown", "_SYSTEMD_UNIT": "ssh.service"}))
    assert unit_result.records[0].meta.service == "ssh"
    _, pid_result = normalize(store, lines(dict(JOURNAL, _PID="invalid")))
    assert pid_result.records[0].process_id is None and "InvalidProcessID" in categories(pid_result)
    _, address_result = normalize(store, lines(dict(JOURNAL, MESSAGE=JOURNAL["MESSAGE"].replace("192.0.2.10", "not-an-ip"))))
    assert address_result.records[0].source_address is None and "InvalidAddress" in categories(address_result)


def config_report(controls, **extra):
    return json.dumps(dict(asset_id="SYNTH-LAB", service="ssh", report_type="authentication_control_status",
                           controls=controls, timestamp="2026-01-02T03:04:05Z", **extra))


def test_configuration_json_multiple_controls_scalar_types_and_locators(store):
    data = config_report({"z": False, "a/b~c": {"value": True, "value_scope": "configured", "context": "test file"},
                          "zero": 0, "null": None, "missing": {}, "invalid": [False]})
    artifact, result = normalize(store, data, filename="config.json", schema=SourceSchema.CONFIGURATION)
    assert len(result.records) == 5
    by_control = {r.control_id: r for r in result.records}
    assert by_control["a/b~c"].meta.source_locator == "json:/controls/a~1b~0c"
    assert by_control["a/b~c"].meta.record_id.endswith("-R0001")
    assert by_control["a/b~c"].value_scope is ValueScope.CONFIGURED
    assert by_control["z"].observed_value is False
    assert by_control["zero"].observed_value == 0 and type(by_control["zero"].observed_value) is int
    assert by_control["missing"].observed_value is by_control["null"].observed_value is None
    assert [r.meta.record_id for r in result.records] == [f"{artifact.artifact_id}-R{i:04d}" for i in (1, 3, 4, 5, 6)]
    assert "UnsupportedValue" in categories(result) and "UnknownValue" in categories(result)
    assert by_control["z"].value_scope is ValueScope.UNKNOWN


def test_configuration_csv_typed_values_and_context(store):
    _, result = normalize(store, (FIXTURES / "synthetic_auth_configuration.csv").read_bytes(),
                          filename="controls.csv", schema=SourceSchema.CONFIGURATION, fmt=InputFormat.CSV)
    assert len(result.records) == 4 and not result.failures
    inactive, password, zero, unknown = result.records
    assert inactive.observed_value is False and inactive.value_scope is ValueScope.EFFECTIVE
    assert password.observed_value is True and password.value_scope is ValueScope.CONFIGURED
    assert type(zero.observed_value) is int and zero.observed_value == 0
    assert unknown.observed_value is None and result.processing_status is ProcessingStatus.PARTIAL
    assert all(r.meta.asset_id == "SYNTH-LAB-01" and r.context for r in result.records)
    assert inactive.meta.source_locator == "csv:row:1;end_line:2"


@pytest.mark.parametrize("value,kind", [("yes", "bool"), ("nan", "number"), ("1.2", "int"), ("x", "unknown"), ("true", "")])
def test_invalid_csv_control_values_are_not_coerced(store, value, kind):
    data = f"control_id,value,value_type\ncontrol,{value},{kind}\nvalid,false,bool\n"
    artifact, result = normalize(store, data, filename="controls.csv", schema=SourceSchema.CONFIGURATION)
    assert len(result.records) == 1 and result.records[0].observed_value is False
    assert result.records[0].meta.record_id == f"{artifact.artifact_id}-R0002"
    assert "InvalidValue" in categories(result)


@pytest.mark.parametrize("data,category", [
    ({"controls": {"a": True}}, "SchemaConflict"),
    ({"report_type": "authentication_control_status", "controls": []}, "InvalidDocument"),
    ({"report_type": "authentication_control_status", "controls": {}}, "InvalidDocument"),
    ({"report_type": "authentication_control_status", "controls": {"a": {"value": True, "adequate": True}}}, "InvalidControl"),
    ({"report_type": "authentication_control_status", "controls": {"a": {"value": False, "value_scope": "adequate"}}}, "InvalidControl"),
])
def test_invalid_configuration_structure_and_control_metadata(store, data, category):
    _, result = normalize(store, json.dumps(data), filename="config.json", schema=SourceSchema.CONFIGURATION)
    assert not result.records and category in categories(result)


@pytest.mark.parametrize("timestamp,expected", [
    ("2026-01-02T03:04:05.123456+02:00", datetime(2026, 1, 2, 1, 4, 5, 123456, tzinfo=UTC)),
    ("2026-01-02T03:04:05-03:30", datetime(2026, 1, 2, 6, 34, 5, tzinfo=UTC)),
    ("2026-01-02T03:04:05Z", STAMP),
    ("2026-01-02T03:04:05", None), ("2026-01-02", None),
    ("2026-01-02T03:04:05.1234567Z", None), ("invalid", None), (None, None),
])
def test_timestamp_semantics(store, timestamp, expected):
    data = json.loads(config_report({"value": False}))
    data["timestamp"] = timestamp
    _, result = normalize(store, json.dumps(data), filename="config.json", schema=SourceSchema.CONFIGURATION)
    assert result.records[0].meta.timestamp == expected
    assert bool(result.issues) == (expected is None)


def test_laboratory_expected_and_independent_references_remain_separate(store):
    artifact, result = normalize(store, (FIXTURES / "synthetic_lab_reference.csv").read_bytes(),
                                 filename="reference.csv", schema=SourceSchema.LAB_REFERENCE)
    expected, observed = result.records
    assert isinstance(expected, LaboratoryReference) and not isinstance(expected, AuthenticationEvent)
    assert expected.basis is ReferenceBasis.EXPECTED and expected.outcome is Outcome.FAILURE
    assert observed.basis is ReferenceBasis.OBSERVED and observed.outcome is Outcome.SUCCESS
    assert expected.meta.timestamp == datetime(2026, 1, 2, 1, 4, 5, tzinfo=UTC)
    assert expected.meta.artifact_id == artifact.artifact_id and expected.meta.category is RecordCategory.LAB_REFERENCE
    assert result.processing_status is ProcessingStatus.COMPLETE


@pytest.mark.parametrize("row,record_count,category", [
    ("id,expected,,,", 1, "UnknownValue"),
    (",expected,success,,", 0, "MissingField"),
    ("id,,success,,", 0, "MissingField"),
    ("id,actual,success,,", 0, "InvalidReference"),
    ("id,independently_observed,success,not-time,", 1, "InvalidTimestamp"),
])
def test_reference_missing_invalid_and_unknown_fields(store, row, record_count, category):
    _, result = normalize(store, "reference_id,basis,outcome,timestamp,username\n" + row + "\n",
                          filename="reference.csv", schema=SourceSchema.LAB_REFERENCE)
    assert len(result.records) == record_count and category in categories(result)


def test_external_claim_dates_limitations_and_unvalidated_publication_reference(store):
    data = json.loads((FIXTURES / "synthetic_external_claims.json").read_bytes())
    data[0]["publication_artifact_id"] = "E9999-A001"
    _, result = normalize(store, json.dumps(data), filename="claims.json", schema=SourceSchema.EXTERNAL_CLAIMS)
    first, second = result.records
    assert isinstance(first, ExternalClaim) and first.publication_date == date(2026, 1, 2)
    assert first.publication_artifact_id == "E9999-A001"
    assert first.meta.timestamp is None and second.publication_date is None
    assert first.meta.origin is EvidenceOrigin.SYNTHETIC
    assert first.applicability_limitations == tuple(data[0]["applicability_limitations"])
    assert first.publication_reference == data[0]["publication_reference"]
    assert result.processing_status is ProcessingStatus.COMPLETE


@pytest.mark.parametrize("field,value,count", [
    ("claim_text", "", 0), ("publication_reference", None, 0),
    ("applicability_limitations", "text", 0), ("applicability_limitations", [None], 0),
    ("publication_date", "2026-01-02T00:00:00Z", 1),
    ("publication_date", "2026-02-30", 1), ("publication_artifact_id", "../x", 0),
])
def test_invalid_claims_and_date_precision(store, field, value, count):
    data = {"claim_id": "test", "claim_text": "Synthetic claim", "publication_reference": "Synthetic placeholder", field: value}
    _, result = normalize(store, json.dumps([data]), filename="claims.json", schema=SourceSchema.EXTERNAL_CLAIMS)
    assert len(result.records) == count and result.issues
    if count:
        assert result.records[0].publication_date is None


def test_duplicate_policy_retains_every_record_and_provenance(store):
    no_cursor = {key: value for key, value in JOURNAL.items() if key != "__CURSOR"}
    conflict = dict(JOURNAL, MESSAGE=JOURNAL["MESSAGE"].replace("demo", "other"))
    data = lines(JOURNAL, JOURNAL, no_cursor, no_cursor, conflict)
    artifact, result = normalize(store, data)
    assert len(result.records) == 5 and len(result.duplicates) == 2
    duplicate, conflicting = result.duplicates
    assert duplicate.kind is DuplicateKind.DUPLICATE and conflicting.kind is DuplicateKind.CONFLICT
    assert duplicate.related_record_id == conflicting.related_record_id == f"{artifact.artifact_id}-R0001"
    assert conflicting.record_id == f"{artifact.artifact_id}-R0005"
    assert "ConflictingNativeIdentity" in categories(result)
    assert [r.meta.source_locator for r in result.records] == [f"line:{n}" for n in range(1, 6)]
    assert store[1].normalize(NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL)) == result


def test_cross_artifact_duplicate_scope_and_independent_calls(store):
    preservation, normalizer, put = store
    artifacts = [put(lines(JOURNAL)), put(lines(JOURNAL)), put(lines(JOURNAL), source_id="E9102"),
                 put(lines(dict(JOURNAL, _HOSTNAME="different-host"))),
                 put(lines({key: value for key, value in JOURNAL.items() if key != "_HOSTNAME"}))]
    specs = [NormalizationSpec(a.artifact_id, SourceSchema.JOURNAL) for a in artifacts]
    batch = normalizer.normalize_many(specs)
    assert [r.artifact_id for r in batch.results] == [a.artifact_id for a in artifacts]
    assert [len(r.duplicates) for r in batch.results] == [0, 1, 0, 0, 0]
    assert normalizer.normalize(specs[1]).duplicates == ()
    assert batch == normalizer.normalize_many(specs)
    with pytest.raises(ValueError, match="only once"):
        normalizer.normalize_many((specs[0], specs[0]))


def test_configuration_observations_at_different_times_are_not_deduplicated(store):
    data = "control_id,value,value_type,timestamp\na,false,bool,2026-01-02T03:04:05Z\na,false,bool,2026-01-02T03:04:06Z\n"
    _, result = normalize(store, data, filename="config.csv", schema=SourceSchema.CONFIGURATION)
    assert len(result.records) == 2 and not result.duplicates
    assert result.records[0].meta.timestamp != result.records[1].meta.timestamp


@pytest.mark.parametrize("bad", ['{"MESSAGE":', '{"MESSAGE":"one","MESSAGE":"two"}', '{"x":NaN}', '{"x":Infinity}', '{"x":1e999}', '[]', 'null', ''])
def test_bad_independent_json_lines_keep_positions_and_later_records(store, bad):
    artifact, result = normalize(store, lines(JOURNAL, bad, JOURNAL))
    assert len(result.records) == 2
    assert [r.meta.record_id for r in result.records] == [f"{artifact.artifact_id}-R0001", f"{artifact.artifact_id}-R0003"]
    assert result.issues[0].source_locator == "line:2" and result.processing_status is ProcessingStatus.PARTIAL


@pytest.mark.parametrize("data", ['[{', '[{"claim_id":"a","claim_id":"b"}]', '[NaN]', '[Infinity]', '[1e999]', '{}'])
def test_bad_json_documents_are_artifact_failures(store, data):
    _, result = normalize(store, data, filename="claims.json", schema=SourceSchema.EXTERNAL_CLAIMS)
    assert not result.records and result.failures and result.processing_status is ProcessingStatus.FAILED


def test_independent_json_array_items_retain_positions(store):
    claim = {"claim_id": "synthetic", "claim_text": "Synthetic example", "publication_reference": "Not a real publication"}
    artifact, result = normalize(store, json.dumps([claim, None, claim]), filename="claims.json", schema=SourceSchema.EXTERNAL_CLAIMS)
    assert len(result.records) == 2 and result.records[1].meta.source_locator == "json:/2"
    assert result.records[1].meta.record_id == f"{artifact.artifact_id}-R0003"


@pytest.mark.parametrize("header", ["control_id,value", "control_id,value,value_type,value", "control_id,value,value_type,unapproved", ""])
def test_invalid_csv_headers_are_rejected(store, header):
    _, result = normalize(store, header + "\n", filename="config.csv", schema=SourceSchema.CONFIGURATION)
    assert result.records == () and "InvalidCSVHeader" in categories(result)


def test_csv_independent_bad_rows_and_unsafe_quoting(store):
    header = "reference_id,basis,outcome,description\n"
    data = header + 'a,expected,success,"two\nphysical lines"\nb,expected\nc,independently_observed,failure,valid\n'
    artifact, result = normalize(store, data, filename="reference.csv", schema=SourceSchema.LAB_REFERENCE)
    assert len(result.records) == 2 and "InvalidCSVRow" in categories(result)
    assert result.records[0].meta.source_locator == "csv:row:1;end_line:3"
    assert result.records[1].meta.record_id == f"{artifact.artifact_id}-R0003"
    unsafe = header + 'a,expected,success,first\nb,expected,success,"unterminated\n'
    _, failed = normalize(store, unsafe, filename="reference.csv", schema=SourceSchema.LAB_REFERENCE)
    assert failed.records == () and "InvalidCSVStructure" in categories(failed)


@pytest.mark.parametrize("content", [b"\xffinvalid", '{"MESSAGE":"x"}'.encode("utf-16")])
def test_unsupported_encoding_is_explicit(store, content):
    _, result = normalize(store, content)
    assert not result.records and "InvalidEncoding" in categories(result)


def test_utf8_bom_is_supported(store):
    _, result = normalize(store, b"\xef\xbb\xbf" + lines(JOURNAL))
    assert len(result.records) == 1 and not result.failures


def test_input_and_record_limits_are_explicit_and_partial(store):
    preservation, _, put = store
    artifact = put(lines(JOURNAL, JOURNAL, JOURNAL))
    spec = NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL)
    limited = NormalizationService(preservation, limits=NormalizationLimits(max_input_bytes=10))
    result = limited.normalize(spec)
    assert not result.records and "ResourceLimit" in categories(result)
    limited = NormalizationService(preservation, limits=NormalizationLimits(max_records=2))
    result = limited.normalize(spec)
    assert len(result.records) == 2 and result.failures[0].category == "ResourceLimit"
    assert result.processing_status is ProcessingStatus.PARTIAL
    exact = NormalizationService(preservation, limits=NormalizationLimits(max_input_bytes=artifact.size_bytes, max_records=3))
    assert exact.normalize(spec).processing_status is ProcessingStatus.COMPLETE


@pytest.mark.parametrize("content,limits,filename,schema", [
    (lines(JOURNAL), NormalizationLimits(max_record_chars=50), "journal.jsonl", SourceSchema.JOURNAL),
    ('[[[[[1]]]]]', NormalizationLimits(max_json_depth=3), "claims.json", SourceSchema.EXTERNAL_CLAIMS),
    ('[1,2,3,4,5]', NormalizationLimits(max_json_nodes=3), "claims.json", SourceSchema.EXTERNAL_CLAIMS),
    (json.dumps([{"claim_text": "x" * 40}]), NormalizationLimits(max_field_chars=32), "claims.json", SourceSchema.EXTERNAL_CLAIMS),
    ("control_id,value,value_type\na," + "x" * 40 + ",string\n", NormalizationLimits(max_field_chars=32), "config.csv", SourceSchema.CONFIGURATION),
    ("control_id,value,value_type\na," + "x" * 40 + ",string\n", NormalizationLimits(max_record_chars=20), "config.csv", SourceSchema.CONFIGURATION),
])
def test_line_field_and_json_complexity_limits(store, content, limits, filename, schema):
    preservation, _, put = store
    artifact = put(content, filename)
    before_csv_limit = csv.field_size_limit()
    result = NormalizationService(preservation, limits=limits).normalize(NormalizationSpec(artifact.artifact_id, schema))
    assert not result.records and categories(result) & {"ResourceLimit", "InvalidCSVStructure"}
    assert result.processing_status is not ProcessingStatus.COMPLETE
    assert csv.field_size_limit() == before_csv_limit


def test_extended_record_numbers_and_position_preservation(store):
    preservation, _, put = store
    content = lines({"MESSAGE": "unclassified", "__REALTIME_TIMESTAMP": "1"}) * 10_001
    artifact = put(content)
    result = NormalizationService(preservation, limits=NormalizationLimits(max_records=10_001)).normalize(
        NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL))
    assert len(result.records) == 10_001
    assert result.records[-1].meta.record_id == f"{artifact.artifact_id}-R10001"
    assert result.records[-1].meta.source_locator == "line:10001"


def test_batch_isolation_order_and_total_budgets(store):
    preservation, normalizer, put = store
    first, damaged, last = [put(lines(JOURNAL)) for _ in range(3)]
    (preservation.root / damaged.preserved_path).write_bytes(b"damaged")
    specs = [NormalizationSpec(a.artifact_id, SourceSchema.JOURNAL) for a in (first, damaged, last)]
    batch = normalizer.normalize_many(specs)
    assert [r.artifact_id for r in batch.results] == [a.artifact_id for a in (first, damaged, last)]
    assert [len(r.records) for r in batch.results] == [1, 0, 1]
    assert batch.results[1].failures[0].stage == "integrity" and batch.processing_status is ProcessingStatus.PARTIAL
    for limits in (NormalizationLimits(max_batch_records=1), NormalizationLimits(max_batch_input_bytes=first.size_bytes)):
        bounded = NormalizationService(preservation, limits=limits).normalize_many(specs)
        assert len(bounded.results) == 1 and bounded.not_attempted == (damaged.artifact_id, last.artifact_id)
        assert bounded.processing_status is ProcessingStatus.PARTIAL
    with pytest.raises(ValueError, match="max_batch_artifacts"):
        NormalizationService(preservation, limits=NormalizationLimits(max_batch_artifacts=2)).normalize_many(specs)


def test_unexpected_programming_errors_propagate(store, monkeypatch):
    def defect(*args):
        raise RuntimeError("synthetic programming defect")
    monkeypatch.setattr(service_module, "journal", defect)
    with pytest.raises(RuntimeError, match="programming defect"):
        normalize(store, lines(JOURNAL))


def test_safe_diagnostics_and_unreadable_snapshot(store, monkeypatch):
    preservation, normalizer, put = store
    artifact = put(lines(JOURNAL))
    def unreadable(*args):
        raise PermissionError("secret-value")
    monkeypatch.setattr(normalizer, "_snapshot", unreadable)
    result = normalizer.normalize(NormalizationSpec(artifact.artifact_id, SourceSchema.JOURNAL))
    assert not result.records and result.failures[0].integrity_status is IntegrityStatus.UNREADABLE_ARTIFACT
    assert "secret-value" not in str(result.failures)


@pytest.fixture
def meta():
    return RecordMetadata("E001-A001-R0001", "E001", "E001-A001", "line:1", EvidenceOrigin.SYNTHETIC,
                          RecordCategory.AUTHENTICATION, timestamp=STAMP)


@pytest.mark.parametrize("field,value,error", [
    ("record_id", "E001-A001-R0000", ValueError), ("record_id", "E001-A001-R001", ValueError),
    ("record_id", "E01-A001-R0001", ValueError), ("source_id", "E01", ValueError),
    ("artifact_id", "../file", ValueError), ("origin", "synthetic", TypeError),
    ("category", "authentication_event", TypeError), ("timestamp", datetime(2026, 1, 1), ValueError),
    ("timestamp", "2026-01-01", TypeError), ("asset_id", 3, TypeError), ("service", " ", ValueError),
])
def test_normalized_metadata_runtime_invariants(meta, field, value, error):
    with pytest.raises(error):
        replace(meta, **{field: value})


def test_canonical_record_runtime_validation(meta):
    assert replace(meta, timestamp=STAMP.astimezone(timezone(timedelta(hours=3)))).timestamp.tzinfo is UTC
    assert replace(meta, record_id="E001-A001-R10001").record_id.endswith("10001")
    with pytest.raises(ValueError):
        AuthenticationEvent(meta, outcome=Outcome.SUCCESS, event_type=EventType.SESSION_OPENED)
    with pytest.raises(TypeError):
        AuthenticationEvent(meta, process_id=True)
    with pytest.raises(TypeError):
        AuthenticationEvent(meta, outcome="failure")
    with pytest.raises(ValueError):
        ConfigurationObservation(meta, "control", False)
    config_meta = replace(meta, category=RecordCategory.CONFIGURATION)
    for value, error in (([], TypeError), (float("nan"), ValueError), ("", ValueError)):
        with pytest.raises(error):
            ConfigurationObservation(config_meta, "control", value)
    for value in (True, False, 0, 1.5, "configured", None):
        assert ConfigurationObservation(config_meta, "control", value).observed_value == value
    claim_meta = replace(meta, category=RecordCategory.EXTERNAL_CLAIM, timestamp=None)
    with pytest.raises(TypeError):
        ExternalClaim(claim_meta, "claim", "Synthetic", "placeholder", publication_date=STAMP)
    with pytest.raises(TypeError):
        ExternalClaim(claim_meta, "claim", "Synthetic", "placeholder", applicability_limitations=[])
    with pytest.raises(ValueError):
        ExternalClaim(replace(claim_meta, timestamp=STAMP), "claim", "Synthetic", "placeholder")


@pytest.mark.parametrize("value,error", [(0, ValueError), (-1, ValueError), (True, TypeError), (1.5, TypeError)])
def test_limit_runtime_validation(value, error):
    with pytest.raises(error):
        NormalizationLimits(max_records=value)


def test_academic_acquisition_to_normalization_demonstrations(tmp_path, capsys):
    results = []
    for source_id, filename, schema in (
        ("E9201", "synthetic_lab_report.json", SourceSchema.CONFIGURATION),
        ("E9202", "synthetic_auth_journal.jsonl", SourceSchema.JOURNAL),
    ):
        path = (FIXTURES / filename).resolve()
        original = path.read_bytes()
        source = EvidenceSource(source_id, "Synthetic academic example", schema.value, str(path),
                                EvidenceOrigin.SYNTHETIC, AcquisitionMethod.LOCAL,
                                limitations=("Synthetic fixture; not actual Kali evidence",))
        registry = SourceRegistry([source])
        acquired = AcquisitionService(registry).acquire(source_id)
        assert not acquired.failures
        preservation = PreservationService(tmp_path / source_id, registry)
        batch = preservation.preserve_batch(acquired)
        assert not batch.failures
        artifact, = batch.artifacts
        reloaded = PreservationService(preservation.root)
        assert reloaded.load(artifact.artifact_id).artifact == artifact
        verified = reloaded.verify(artifact.artifact_id)
        assert verified.status is IntegrityStatus.VERIFIED
        manifest = reloaded.root / "manifests" / f"{artifact.artifact_id}.json"
        manifest_before = manifest.read_bytes()
        result = NormalizationService(reloaded).normalize(NormalizationSpec(artifact.artifact_id, schema))
        assert result.records and not result.failures
        assert (reloaded.root / artifact.preserved_path).read_bytes() == path.read_bytes() == original
        assert manifest.read_bytes() == manifest_before
        if schema is SourceSchema.CONFIGURATION:
            observation, = result.records
            assert observation.observed_value is False and observation.meta.asset_id == "LAB-01"
            assert observation.meta.source_locator == "json:/controls/service_active"
        else:
            assert len(result.records) == 11 and len(result.duplicates) == 2
            assert {d.kind for d in result.duplicates} == {DuplicateKind.DUPLICATE, DuplicateKind.CONFLICT}
            assert "MalformedJSON" in categories(result) and any(r.meta.timestamp is None for r in result.records)
        results.append(dict(source_id=source_id, artifact_id=artifact.artifact_id, sha256=artifact.sha256,
                            verification=verified.status.value, record_count=len(result.records), issue_count=len(result.issues),
                            duplicate_count=len(result.duplicates), status=result.processing_status.value,
                            records=[record_to_dict(r) for r in result.records],
                            issues=[dict(category=i.category, locator=i.source_locator, field=i.field) for i in result.issues]))
    (tmp_path / "normalized-demonstration.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    with capsys.disabled():
        print("NORMALIZATION DEMO " + json.dumps(results))
