"""Synthetic evidence metadata tests; no evidence files or services are accessed."""

from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone, tzinfo

import pytest

from cerbi.models import (
    AcquisitionFailure,
    AcquisitionMethod,
    EvidenceArtifact,
    EvidenceOrigin,
    EvidenceSource,
    utc_now,
    validate_timestamp,
)


@pytest.fixture
def source():
    return EvidenceSource(
        source_id="E01",
        name="Synthetic authentication log",
        source_type="linux_auth",
        location="synthetic/auth.log",
        origin=EvidenceOrigin.SYNTHETIC,
        acquisition_method=AcquisitionMethod.LOCAL,
    )


@pytest.fixture
def artifact():
    return EvidenceArtifact(
        artifact_id="E01-A001",
        source_id="E01",
        original_filename="auth.log",
        preserved_path="synthetic/preserved/E01-A001.log",
        sha256="0123456789abcdef" * 4,
        size_bytes=42,
        collected_at=datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
    )


@pytest.fixture
def failure():
    return AcquisitionFailure(
        source_id="E01",
        location="synthetic/missing.log",
        error_type="FileNotFoundError",
        message="Synthetic acquisition failure",
        occurred_at=datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
    )


def test_valid_source_and_optional_metadata(source):
    assert source.source_id == "E01"
    assert source.origin is EvidenceOrigin.SYNTHETIC
    assert source.acquisition_method is AcquisitionMethod.LOCAL
    assert source.publisher is None
    assert source.report_date is None
    assert source.limitations == ()
    report_date = datetime(2026, 1, 1, tzinfo=UTC)
    detailed = replace(
        source, publisher="Synthetic publisher", report_date=report_date,
        limitations=("Synthetic data only",),
    )
    assert detailed.publisher == "Synthetic publisher"
    assert detailed.report_date == report_date
    assert detailed.limitations == ("Synthetic data only",)


def test_valid_artifacts_share_source(artifact, source):
    second = replace(artifact, artifact_id="E01-A002", size_bytes=0)
    assert artifact.source_id == second.source_id == source.source_id
    assert artifact.artifact_id != second.artifact_id
    assert artifact.original_filename == "auth.log"
    assert artifact.preserved_path == "synthetic/preserved/E01-A001.log"
    assert artifact.sha256 == "0123456789abcdef" * 4
    assert artifact.size_bytes == 42
    assert second.size_bytes == 0


def test_valid_failure(failure):
    assert failure.source_id == "E01"
    assert failure.location == "synthetic/missing.log"
    assert failure.error_type == "FileNotFoundError"
    assert failure.message == "Synthetic acquisition failure"


@pytest.mark.parametrize("model", ["source", "artifact", "failure"])
@pytest.mark.parametrize("source_id", ["E1", "e01", "X01", "E01\n", " E01", "E-01", "E٠١", "E01-A001"])
def test_invalid_source_ids(request, model, source_id):
    with pytest.raises(ValueError, match="source_id"):
        replace(request.getfixturevalue(model), source_id=source_id)


@pytest.mark.parametrize("source_id,artifact_id", [
    ("E01", "E01-A001"), ("E100", "E100-A1000"), ("E0001", "E0001-A0001"),
])
def test_identifier_widths(source, artifact, failure, source_id, artifact_id):
    assert replace(source, source_id=source_id).source_id == source_id
    assert replace(failure, source_id=source_id).source_id == source_id
    assert replace(artifact, source_id=source_id, artifact_id=artifact_id).artifact_id == artifact_id


@pytest.mark.parametrize("artifact_id", [
    "E1-A001", "E01-A01", "E01-a001", "E01-A001\n", " E01-A001",
    "E01-A-001", "E01-A٠٠١", "E01-A001-extra",
])
def test_invalid_artifact_ids(artifact, artifact_id):
    with pytest.raises(ValueError, match="artifact_id"):
        replace(artifact, artifact_id=artifact_id)


@pytest.mark.parametrize("artifact_id", ["E02-A001", "E001-A001"])
def test_artifact_source_mismatch(artifact, artifact_id):
    with pytest.raises(ValueError, match="correspond"):
        replace(artifact, artifact_id=artifact_id)


@pytest.mark.parametrize("model,field", [
    ("source", "source_id"), ("source", "name"), ("source", "source_type"),
    ("source", "location"), ("source", "publisher"),
    ("artifact", "source_id"), ("artifact", "artifact_id"),
    ("artifact", "original_filename"), ("artifact", "preserved_path"),
    ("artifact", "sha256"), ("failure", "source_id"),
    ("failure", "location"), ("failure", "error_type"), ("failure", "message"),
])
@pytest.mark.parametrize("value,error", [("", ValueError), (" \t\n", ValueError), (42, TypeError)])
def test_invalid_text_fields(request, model, field, value, error):
    with pytest.raises(error, match=field):
        replace(request.getfixturevalue(model), **{field: value})


@pytest.mark.parametrize("digest", ["a" * 63, "a" * 65, "A" * 64, "g" * 64, "a" * 64 + "\n", " " + "a" * 63])
def test_invalid_sha256(artifact, digest):
    with pytest.raises(ValueError, match="sha256"):
        replace(artifact, sha256=digest)


def test_negative_size(artifact):
    with pytest.raises(ValueError, match="size_bytes"):
        replace(artifact, size_bytes=-1)


@pytest.mark.parametrize("size", [True, False, 1.5, "42", None])
def test_invalid_size_type(artifact, size):
    with pytest.raises(TypeError, match="size_bytes"):
        replace(artifact, size_bytes=size)


@pytest.mark.parametrize("model", ["source", "artifact", "failure"])
def test_models_are_frozen_and_slotted(request, model):
    record = request.getfixturevalue(model)
    with pytest.raises(FrozenInstanceError):
        record.source_id = "E02"
    with pytest.raises(FrozenInstanceError):
        del record.source_id
    assert not hasattr(record, "__dict__")


def test_enum_values():
    assert {item.name: item.value for item in EvidenceOrigin} == {
        "OBSERVED": "observed", "CONTROLLED": "controlled",
        "SYNTHETIC": "synthetic", "EXTERNAL": "external",
    }
    assert {item.name: item.value for item in AcquisitionMethod} == {
        "LOCAL": "local", "HTTP": "http",
    }
    for enum in (EvidenceOrigin, AcquisitionMethod):
        for member in enum:
            assert isinstance(member, str)
            assert str(member) == member.value
            assert enum(member.value) is member
        with pytest.raises(ValueError):
            enum("unknown")


@pytest.mark.parametrize("origin", list(EvidenceOrigin))
@pytest.mark.parametrize("method", list(AcquisitionMethod))
def test_source_accepts_each_enum_member(source, origin, method):
    updated = replace(source, origin=origin, acquisition_method=method)
    assert updated.origin is origin
    assert updated.acquisition_method is method


@pytest.mark.parametrize("field,value", [
    ("origin", "synthetic"), ("origin", "unknown"), ("origin", None),
    ("origin", AcquisitionMethod.LOCAL), ("acquisition_method", "local"),
    ("acquisition_method", "https"), ("acquisition_method", None),
    ("acquisition_method", EvidenceOrigin.SYNTHETIC),
])
def test_source_rejects_non_enum_categories(source, field, value):
    with pytest.raises(TypeError, match=field):
        replace(source, **{field: value})


@pytest.mark.parametrize("value,error", [
    ([], TypeError), (["mutable"], TypeError), ("text", TypeError),
    (None, TypeError), ((42,), TypeError), (("",), ValueError), ((" \t",), ValueError),
])
def test_invalid_limitations(source, value, error):
    with pytest.raises(error, match="limitation"):
        replace(source, limitations=value)


class NoOffsetTimezone(tzinfo):
    """A tzinfo object that still leaves its datetime naive."""

    def utcoffset(self, dt):
        return None


@pytest.mark.parametrize("model,field", [
    ("source", "report_date"), ("artifact", "collected_at"), ("failure", "occurred_at"),
])
@pytest.mark.parametrize("value,error", [
    (datetime(2026, 1, 1), ValueError),
    (datetime(2026, 1, 1, tzinfo=NoOffsetTimezone()), ValueError),
    ("2026-01-01T00:00:00Z", TypeError), (42, TypeError),
])
def test_invalid_model_timestamps(request, model, field, value, error):
    with pytest.raises(error, match="timestamp"):
        replace(request.getfixturevalue(model), **{field: value})


@pytest.mark.parametrize("model,field", [("artifact", "collected_at"), ("failure", "occurred_at")])
def test_required_timestamps_reject_none(request, model, field):
    with pytest.raises(TypeError, match="timestamp"):
        replace(request.getfixturevalue(model), **{field: None})


@pytest.mark.parametrize("model,field", [
    ("source", "report_date"), ("artifact", "collected_at"), ("failure", "occurred_at"),
])
@pytest.mark.parametrize("offset_hours", [-7, 0, 5.5])
def test_model_timestamps_normalized_to_utc(request, model, field, offset_hours):
    timestamp = datetime(2026, 1, 1, 1, 2, 3, 456789,
                         tzinfo=timezone(timedelta(hours=offset_hours)))
    updated = replace(request.getfixturevalue(model), **{field: timestamp})
    actual = getattr(updated, field)
    assert actual == timestamp
    assert actual.tzinfo is UTC
    assert actual.microsecond == 456789
    assert actual.replace(tzinfo=None) == timestamp.replace(tzinfo=None) - timedelta(hours=offset_hours)


def test_validate_timestamp():
    assert validate_timestamp(datetime(2026, 1, 1, tzinfo=UTC)) is None
    assert validate_timestamp(datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=2)))) is None
    for naive in (datetime(2026, 1, 1), datetime(2026, 1, 1, tzinfo=NoOffsetTimezone())):
        with pytest.raises(ValueError, match="timezone-aware"):
            validate_timestamp(naive)
    with pytest.raises(TypeError, match="datetime"):
        validate_timestamp("2026-01-01")


def test_utc_now():
    before = datetime.now(UTC)
    actual = utc_now()
    after = datetime.now(UTC)
    assert actual.tzinfo is UTC
    assert actual.utcoffset() == timedelta(0)
    assert before <= actual <= after
