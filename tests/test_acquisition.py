"""Synthetic local tests, mocked HTTPS, and isolated laboratory HTTP integration."""

import io
import os
import stat
import subprocess
import threading
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from cerbi.acquisition import (
    AcquiredEvidence, AcquisitionBatch, AcquisitionError, AcquisitionLimits,
    AcquisitionService, SourceRegistry,
)
from cerbi.acquisition import local
from cerbi.models import AcquisitionMethod, EvidenceOrigin, EvidenceSource

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_lab_report.json"
REAL_SEND = requests.adapters.HTTPAdapter.send


def source(location, source_id="E01", method=AcquisitionMethod.LOCAL):
    return EvidenceSource(source_id, "Synthetic report", "lab_report", str(location),
                          EvidenceOrigin.SYNTHETIC, method)


def service_for(location, *, directory=False, limits=None, extensions=None):
    registry = SourceRegistry()
    registry.register(source(location), directory=directory)
    options = {} if extensions is None else {"extensions": extensions}
    return AcquisitionService(registry, limits=limits, **options)


def assert_failure(batch, category, source_id="E01"):
    assert batch.acquired == ()
    assert len(batch.failures) == 1
    failure = batch.failures[0]
    assert failure.source_id == source_id
    assert failure.error_type == category
    assert failure.location.strip() and failure.message.strip()
    assert failure.occurred_at.tzinfo is UTC
    return failure


@pytest.fixture(autouse=True)
def no_unplanned_http(monkeypatch):
    def reject(*args, **kwargs):
        pytest.fail("Unexpected HTTP request: tests must mock it or explicitly use loopback.")
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", reject)


class ResponseBytes(io.BytesIO):
    def __init__(self, content):
        super().__init__(content)
        self.read_sizes = []
        self.read_error = None

    def read(self, size=-1):
        self.read_sizes.append(size)
        if self.read_error is not None:
            raise self.read_error
        return super().read(size)

    def release_conn(self):
        self.close()


@pytest.fixture
def http_stub(monkeypatch):
    state = SimpleNamespace(status=200, headers={}, body=b"report\x00\xff\r\n",
                            error=None, stream_error=None, calls=[], streams=[], closed=[])
    close = requests.Session.close

    def track_close(session):
        state.closed.append(session)
        close(session)

    def send(adapter, request, **kwargs):
        state.calls.append((request, kwargs))
        if state.error is not None:
            raise state.error
        response = requests.Response()
        response.status_code = state.status
        response.headers.update(state.headers)
        response.url = request.url
        response.request = request
        response.raw = ResponseBytes(state.body)
        response.raw.read_error = state.stream_error
        state.streams.append(response.raw)
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    monkeypatch.setattr(requests.Session, "close", track_close)
    return state


def http_service(url="https://evidence.example/report.json", limits=None):
    return AcquisitionService(SourceRegistry([source(url, method=AcquisitionMethod.HTTP)]), limits=limits)


def test_registry_registration_lookup_and_duplicates(tmp_path):
    report = source(tmp_path / "report.json")
    registry = SourceRegistry([report])
    assert registry.get("E01") is report
    assert registry.source_ids == ("E01",)
    with pytest.raises(AcquisitionError) as exc:
        registry.register(replace(report, location=str(tmp_path / "other.json")))
    assert exc.value.category == "DuplicateSource"
    assert registry.get("E01") is report


def test_unregistered_source_rejected():
    registry = SourceRegistry()
    with pytest.raises(AcquisitionError) as exc:
        registry.get("E99")
    assert exc.value.category == "UnregisteredSource"
    failure = assert_failure(AcquisitionService(registry).acquire("E99"), "UnregisteredSource", "E99")
    assert failure.location == "<unregistered>"


@pytest.mark.parametrize("invalid", ["E1", "", "https://unapproved.example/secret", None, 42])
def test_invalid_request_ids_are_explicit_rejections(invalid, tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    path.write_bytes(b"safe")
    service = service_for(path)
    monkeypatch.setattr(local, "_read_file", lambda *args: pytest.fail("Preflight must reject before IO"))
    with pytest.raises(ValueError):
        service.acquire_many(("E01", invalid))


def test_registry_rejects_wrong_types_and_methods(tmp_path):
    registry = SourceRegistry()
    with pytest.raises(TypeError):
        registry.register("not a source")
    with pytest.raises(TypeError):
        registry.register(source(tmp_path), directory="yes")
    # A corrupted object exercises the defensive registry branch; normal DEV-02
    # construction already rejects this unsupported method.
    invalid = source(tmp_path)
    object.__setattr__(invalid, "acquisition_method", "ftp")
    with pytest.raises(AcquisitionError) as exc:
        registry.register(invalid)
    assert exc.value.category == "UnsupportedMethod"
    assert registry.source_ids == ()


@pytest.mark.parametrize("url", [
    "ftp://example.org/report", "file:///report", "http:///report", "https://",
    "https://user:secret@example.org/report", "http://user@example.org/",
    "http://example.org:0/", "http://example.org:65536/", "http://example.org:/",
    "http://example.org:notaport/", "http://[broken/", "http://bad host/report",
    "http://example.org/\nsecret", "http://example.org\\@other.example/",
    "http://999.999.999.999/", "https://bad_host/", "http://example.org/%zz",
    "http://example.org/report#fragment", "http://%31%32%37.0.0.1/",
    "http://[::1]garbage/report", "http://[::1]:80extra/report",
])
def test_invalid_urls_rejected_before_network(url):
    registry = SourceRegistry()
    with pytest.raises(AcquisitionError) as exc:
        registry.register(source(url, method=AcquisitionMethod.HTTP))
    assert exc.value.category == "InvalidURL"
    assert "secret" not in str(exc.value)
    assert registry.source_ids == ()


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8000/report.json", "http://[::1]:8000/report.json",
    "http://10.0.2.15/report.json", "https://evidence.example/report.pdf",
])
def test_explicit_lab_and_external_urls_can_be_registered(url):
    registry = SourceRegistry([source(url, method=AcquisitionMethod.HTTP)])
    assert registry.get("E01").location == url


def test_http_directory_rejected():
    with pytest.raises(AcquisitionError) as exc:
        SourceRegistry().register(source("http://127.0.0.1/", method=AcquisitionMethod.HTTP), directory=True)
    assert exc.value.category == "InvalidTargetType"


def test_local_bytes_and_provenance(tmp_path):
    path = tmp_path / "report.jsonl"
    content = b'\x00\xff{"synthetic":true}\r\n\n'
    path.write_bytes(content)
    before = datetime.now(UTC)
    batch = service_for(path).acquire("E01")
    assert batch.failures == ()
    result, = batch.acquired
    assert result.content == path.read_bytes() == content
    assert result.original_filename == path.name
    assert result.acquired_from == str(path.resolve())
    assert result.source_id == "E01" and result.size_bytes == len(content)
    assert result.collected_at.tzinfo is UTC
    assert before <= result.collected_at <= datetime.now(UTC)


def test_relative_approval_is_pinned_at_registration(tmp_path, monkeypatch):
    (tmp_path / "report.txt").write_bytes(b"approved")
    monkeypatch.chdir(tmp_path)
    service = service_for("report.txt")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "report.txt").write_bytes(b"unapproved")
    monkeypatch.chdir(elsewhere)
    assert service.acquire("E01").acquired[0].content == b"approved"


def test_missing_and_invalid_target_types(tmp_path):
    assert_failure(service_for(tmp_path / "missing").acquire("E01"), "MissingFile")
    assert_failure(service_for(tmp_path).acquire("E01"), "InvalidTargetType")
    path = tmp_path / "file.json"
    path.write_bytes(b"test")
    assert_failure(service_for(path, directory=True).acquire("E01"), "InvalidTargetType")


@pytest.mark.parametrize("content,maximum", [(b"", 0), (b"1234", 4)])
def test_empty_and_exact_limit_files_succeed(tmp_path, content, maximum):
    path = tmp_path / "file.txt"
    path.write_bytes(content)
    batch = service_for(path, limits=AcquisitionLimits(max_artifact_size=maximum)).acquire("E01")
    assert batch.failures == () and batch.acquired[0].content == content


def test_oversized_local_rejected_before_open(tmp_path, monkeypatch):
    path = tmp_path / "file.txt"
    path.write_bytes(b"12345")
    monkeypatch.setattr(local.os, "open", lambda *args: pytest.fail("Oversized file must not open"))
    assert_failure(service_for(path, limits=AcquisitionLimits(max_artifact_size=4)).acquire("E01"), "OversizedEvidence")


def test_size_enforced_during_local_read_and_handle_closed(tmp_path, monkeypatch):
    path = tmp_path / "growing.txt"
    path.write_bytes(b"1234")
    open_fd, wrap_fd = local.os.open, local.os.fdopen
    handles = []

    def grow_then_open(target, flags):
        path.write_bytes(b"12345")
        return open_fd(target, flags)

    def track_handle(*args):
        handle = wrap_fd(*args)
        handles.append(handle)
        return handle

    monkeypatch.setattr(local.os, "open", grow_then_open)
    monkeypatch.setattr(local.os, "fdopen", track_handle)
    assert_failure(service_for(path, limits=AcquisitionLimits(max_artifact_size=4)).acquire("E01"), "OversizedEvidence")
    assert handles and all(handle.closed for handle in handles)


def test_replaced_file_rejected_and_handle_closed(tmp_path, monkeypatch):
    path = tmp_path / "report.txt"
    other = tmp_path / "other.txt"
    path.write_bytes(b"approved")
    other.write_bytes(b"not approved")
    open_fd, wrap_fd = local.os.open, local.os.fdopen
    handles = []

    def open_different_file(target, flags):
        return open_fd(other, flags)

    def track_handle(*args):
        handle = wrap_fd(*args)
        handles.append(handle)
        return handle

    monkeypatch.setattr(local.os, "open", open_different_file)
    monkeypatch.setattr(local.os, "fdopen", track_handle)
    assert_failure(service_for(path).acquire("E01"), "PathAuthorizationFailure")
    assert handles and all(handle.closed for handle in handles)


def test_directory_filtering_order_and_nonrecursive(tmp_path):
    for name in ("z.jsonl", "b.CSV", "a.log", "d.json", "e.txt", "ignored.bin"):
        (tmp_path / name).write_bytes(name.encode())
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "hidden.json").write_bytes(b"nested")
    batch = service_for(tmp_path, directory=True).acquire("E01")
    names = [item.original_filename for item in batch.acquired]
    assert names == ["a.log", "b.CSV", "d.json", "e.txt", "z.jsonl"]
    assert batch.failures == ()
    assert all(Path(item.acquired_from).parent == tmp_path.resolve() for item in batch.acquired)
    custom = service_for(tmp_path, directory=True, extensions=(".jsonl",)).acquire("E01")
    assert [item.original_filename for item in custom.acquired] == ["z.jsonl"]


def test_empty_directory_is_empty_batch(tmp_path):
    assert service_for(tmp_path, directory=True).acquire("E01") == AcquisitionBatch()


def test_sibling_permission_failure_preserved(tmp_path, monkeypatch):
    for name in ("a.json", "b.json", "c.json"):
        (tmp_path / name).write_bytes(name.encode())
    original_open = local.os.open

    def deny_one(path, flags):
        if path.name == "b.json":
            raise PermissionError("sensitive diagnostic must not escape")
        return original_open(path, flags)

    monkeypatch.setattr(local.os, "open", deny_one)
    batch = service_for(tmp_path, directory=True).acquire("E01")
    assert [item.original_filename for item in batch.acquired] == ["a.json", "c.json"]
    failure, = batch.failures
    assert failure.error_type == "PermissionDenied"
    assert Path(failure.location).name == "b.json" and failure.source_id == "E01"
    assert "sensitive" not in failure.message and failure.occurred_at.tzinfo is UTC


def test_unapproved_path_and_traversal_rejected(tmp_path):
    root = tmp_path / "approved"
    root.mkdir()
    registry = SourceRegistry()
    registry.register(source(root), directory=True)
    approval = registry._approval("E01")
    for path in (root / ".." / "outside.json", tmp_path / "outside.json", root / "nested" / "x.json"):
        with pytest.raises(AcquisitionError) as exc:
            local._checked_path(approval, path)
        assert exc.value.category == "PathAuthorizationFailure"
    with pytest.raises(AcquisitionError):
        SourceRegistry([source(root / ".." / "outside.json")])
    file_registry = SourceRegistry([source(root / "one.json")])
    with pytest.raises(AcquisitionError):
        local._checked_path(file_registry._approval("E01"), root / "two.json")


def test_resolved_escape_rejected(tmp_path, monkeypatch):
    root = tmp_path / "approved"
    root.mkdir()
    child = root / "report.json"
    child.write_bytes(b"safe")
    service = service_for(root, directory=True)
    resolve = Path.resolve

    def escaped(path, *args, **kwargs):
        return tmp_path / "outside.json" if path == child else resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", escaped)
    assert_failure(service.acquire("E01"), "PathAuthorizationFailure")


def test_reparse_attributes_rejected_without_opening(tmp_path, monkeypatch):
    path = tmp_path / "redirect.json"
    path.write_bytes(b"synthetic")
    lstat = Path.lstat

    def redirected(target):
        if target == path:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return lstat(target)

    monkeypatch.setattr(Path, "lstat", redirected)
    assert_failure(service_for(path).acquire("E01"), "PathAuthorizationFailure")


def test_real_symbolic_link_rejected(tmp_path):
    target = tmp_path / "outside.txt"
    target.write_bytes(b"unapproved")
    approved = tmp_path / "approved"
    approved.mkdir()
    link = approved / "link.txt"
    try:
        link.symlink_to(target)
    except OSError as error:
        if os.name == "nt" and error.winerror == 1314:
            pytest.skip("Windows does not grant symlink creation privilege")
        raise
    assert_failure(service_for(approved, directory=True).acquire("E01"), "PathAuthorizationFailure")
    assert_failure(service_for(link).acquire("E01"), "PathAuthorizationFailure")


@pytest.mark.skipif(os.name != "nt", reason="Windows junction integration")
def test_real_windows_junction_rejected(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.json").write_bytes(b"not approved")
    root = tmp_path / "approved"
    root.mkdir()
    junction = root / "junction.json"
    quote = lambda path: "'" + str(path).replace("'", "''") + "'"
    command = f"New-Item -ItemType Junction -Path {quote(junction)} -Target {quote(outside)} -ErrorAction Stop | Out-Null"
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                   check=True, capture_output=True, timeout=15)
    assert junction.is_junction()
    assert_failure(service_for(root, directory=True).acquire("E01"), "PathAuthorizationFailure")
    assert_failure(service_for(junction / "secret.json").acquire("E01"), "PathAuthorizationFailure")


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_approved_http_bytes_and_request_controls(http_stub, scheme, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://unapproved.example:9999")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "unapproved-ca.pem")
    monkeypatch.setattr(requests.sessions, "get_netrc_auth", lambda *args: pytest.fail("No netrc lookup"))
    url = f"{scheme}://evidence.example/report.json"
    batch = http_service(url, AcquisitionLimits(connect_timeout=2, read_timeout=3)).acquire("E01")
    assert batch.failures == ()
    result, = batch.acquired
    assert result.content == http_stub.body and result.size_bytes == len(http_stub.body)
    assert result.original_filename == "report.json" and result.acquired_from == url
    assert result.source_id == "E01" and result.collected_at.tzinfo is UTC
    request, settings = http_stub.calls[0]
    assert request.method == "GET" and request.url == url
    assert request.headers["Accept-Encoding"] == "identity"
    assert "Authorization" not in request.headers
    assert settings["stream"] is True and settings["verify"] is True
    assert settings["timeout"] == (2, 3) and settings["proxies"] == {}
    assert len(http_stub.calls) == 1
    assert http_stub.closed and all(raw.closed for raw in http_stub.streams)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 304])
def test_redirect_rejected_before_body_or_second_request(http_stub, status):
    http_stub.status = status
    http_stub.headers = {"Location": "http://127.0.0.1/unapproved", "Content-Length": "999999999"}
    assert_failure(http_service().acquire("E01"), "DisallowedRedirect")
    assert len(http_stub.calls) == 1
    assert http_stub.streams[0].read_sizes == []
    assert http_stub.streams[0].closed and http_stub.closed


@pytest.mark.parametrize("status", [400, 401, 404, 500])
def test_unsuccessful_status_and_cleanup(http_stub, status):
    http_stub.status = status
    failure = assert_failure(http_service().acquire("E01"), "HTTPStatusError")
    assert str(status) in failure.message
    assert http_stub.streams[0].closed and http_stub.streams[0].read_sizes == []


@pytest.mark.parametrize("error,category", [
    (requests.ConnectionError("password=secret"), "HTTPConnectionFailure"),
    (requests.Timeout("token=secret"), "HTTPTimeout"),
    (requests.exceptions.SSLError("secret"), "HTTPConnectionFailure"),
    (requests.exceptions.ChunkedEncodingError("secret"), "HTTPTransportFailure"),
])
def test_http_errors_are_safe_failures(http_stub, error, category):
    http_stub.error = error
    failure = assert_failure(http_service("https://evidence.example/report?token=secret").acquire("E01"), category)
    assert "secret" not in failure.message and "secret" not in failure.location
    assert failure.location == "https://evidence.example/report"
    assert http_stub.closed


@pytest.mark.parametrize("header", [None, "1", "4"])
def test_http_stream_limit_absent_or_incorrect_length(http_stub, header):
    http_stub.body = b"12345"
    http_stub.headers = {} if header is None else {"Content-Length": header}
    assert_failure(http_service(limits=AcquisitionLimits(max_artifact_size=4)).acquire("E01"), "OversizedEvidence")
    assert http_stub.streams[0].closed
    assert all(0 < size <= 5 for size in http_stub.streams[0].read_sizes)


def test_http_oversized_declared_length_rejected_without_body(http_stub):
    http_stub.headers = {"Content-Length": "9" * 5000}
    assert_failure(http_service().acquire("E01"), "OversizedEvidence")
    assert http_stub.streams[0].read_sizes == [] and http_stub.streams[0].closed


@pytest.mark.parametrize("length", ["-1", "bad", "1,2", ""])
def test_invalid_content_length(http_stub, length):
    http_stub.headers = {"Content-Length": length}
    assert_failure(http_service().acquire("E01"), "InvalidResponse")
    assert http_stub.streams[0].closed


def test_encoded_body_is_rejected_without_transforming(http_stub):
    http_stub.headers = {"Content-Encoding": "gzip"}
    assert_failure(http_service().acquire("E01"), "UnsupportedEncoding")
    assert http_stub.streams[0].read_sizes == [] and http_stub.streams[0].closed


@pytest.mark.parametrize("content,limit", [(b"", 0), (b"1234", 4)])
def test_http_zero_and_exact_limit(http_stub, content, limit):
    http_stub.body = content
    http_stub.headers = {"Content-Length": str(len(content))}
    batch = http_service(limits=AcquisitionLimits(max_artifact_size=limit)).acquire("E01")
    assert batch.failures == () and batch.acquired[0].content == content
    assert http_stub.streams[0].closed


def test_stream_exception_closes_resources(http_stub):
    http_stub.stream_error = requests.Timeout("sensitive stream error")
    assert_failure(http_service().acquire("E01"), "HTTPTimeout")
    assert http_stub.streams[0].closed and http_stub.closed


@pytest.mark.parametrize("path,expected", [
    ("/report.json?token=secret", "report.json"), ("/", "E01.bin"),
    ("/..", "E01.bin"), ("/%2e%2e%2fsecret.txt", "_secret.txt"),
    ("/C%3A%5Ctemp%5Cevil.txt", "C__temp_evil.txt"),
    ("/CON.txt", "evidence-CON.txt"), ("/a%0Ab.txt", "a_b.txt"),
])
def test_safe_http_filenames(http_stub, path, expected):
    http_stub.headers = {"Content-Disposition": 'attachment; filename="../../untrusted.exe"'}
    record = http_service("https://evidence.example" + path).acquire("E01").acquired[0]
    assert record.original_filename == expected
    assert Path(record.original_filename).name == record.original_filename


def test_batch_order_and_failure_isolation(tmp_path, http_stub):
    first, last = tmp_path / "first.txt", tmp_path / "last.txt"
    first.write_bytes(b"first")
    last.write_bytes(b"last")
    registry = SourceRegistry([
        source(first, "E01"), source(tmp_path / "missing.txt", "E02"),
        source("https://evidence.example/report", "E03", AcquisitionMethod.HTTP), source(last, "E04"),
    ])
    http_stub.status = 500
    service = AcquisitionService(registry)
    batch = service.acquire_many()
    assert [r.source_id for r in batch.acquired] == ["E01", "E04"]
    assert [f.source_id for f in batch.failures] == ["E02", "E03"]
    assert [f.error_type for f in batch.failures] == ["MissingFile", "HTTPStatusError"]
    ordered = service.acquire_many(("E04", "E99", "E01"))
    assert [r.source_id for r in ordered.acquired] == ["E04", "E01"]
    assert ordered.failures[0].source_id == "E99"


def test_programming_errors_propagate(tmp_path, monkeypatch):
    path = tmp_path / "report.txt"
    path.write_bytes(b"report")
    monkeypatch.setattr(local, "_checked_path", lambda *args: (_ for _ in ()).throw(RuntimeError("bug")))
    with pytest.raises(RuntimeError, match="bug"):
        service_for(path).acquire("E01")


def test_intermediate_models_are_immutable_and_size_consistent():
    stamp = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=2)))
    record = AcquiredEvidence("E01", "report.json", "synthetic/report.json", b"raw", stamp)
    assert record.size_bytes == 3 and record.collected_at.tzinfo is UTC
    assert record.collected_at == stamp
    with pytest.raises(FrozenInstanceError):
        record.content = b"changed"
    assert not hasattr(record, "__dict__")
    with pytest.raises(TypeError):
        replace(record, content=bytearray(b"mutable"))
    with pytest.raises(ValueError):
        replace(record, collected_at=datetime(2026, 1, 1))
    with pytest.raises(TypeError):
        AcquisitionBatch(acquired=[record])
    with pytest.raises(FrozenInstanceError):
        AcquisitionBatch().failures = ()


@pytest.mark.parametrize("field,value", [
    ("max_artifact_size", -1), ("max_artifact_size", True), ("max_artifact_size", 1.5),
    ("connect_timeout", 0), ("read_timeout", -1), ("read_timeout", float("nan")),
    ("read_timeout", float("inf")), ("connect_timeout", True), ("connect_timeout", "5"),
])
def test_invalid_limits(field, value):
    with pytest.raises((TypeError, ValueError)):
        AcquisitionLimits(**{field: value})


@pytest.mark.parametrize("extensions", [[".json"], ("json",), (".JSON",), ("../json",), (None,)])
def test_invalid_extension_configuration(extensions):
    with pytest.raises(ValueError):
        AcquisitionService(SourceRegistry(), extensions=extensions)


def test_batch_rejects_unordered_or_single_string_requests():
    service = AcquisitionService(SourceRegistry())
    for value in ("E01", {"E01"}):
        with pytest.raises(TypeError):
            service.acquire_many(value)


@pytest.fixture
def laboratory_endpoint(monkeypatch):
    report = FIXTURE.read_bytes()
    received = []
    release_slow_request = threading.Event()

    class LaboratoryHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.path)
            if self.path == "/report.json":
                self.send_response(200)
                self.send_header("Content-Length", str(len(report)))
                self.end_headers()
                self.wfile.write(report)
            elif self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/unapproved")
                self.end_headers()
            elif self.path == "/large":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"123456789")
            elif self.path == "/truncated":
                self.send_response(200)
                self.send_header("Content-Length", "10")
                self.end_headers()
                self.wfile.write(b"1")
            elif self.path == "/slow":
                release_slow_request.wait(timeout=5)
            else:
                self.send_error(404)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), LaboratoryHandler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", REAL_SEND)
            base = f"http://127.0.0.1:{server.server_port}"
            yield base, report, received
        finally:
            release_slow_request.set()
            server.shutdown()
            thread.join(timeout=2)
            assert not thread.is_alive()


def test_laboratory_http_integration_and_demonstration(tmp_path, laboratory_endpoint):
    base, report, received = laboratory_endpoint
    (tmp_path / "report.json").write_bytes(report)
    registry = SourceRegistry()
    registry.register(source(tmp_path, "E01"), directory=True)
    registry.register(source(base + "/report.json", "E02", AcquisitionMethod.HTTP))
    registry.register(source(base + "/missing", "E03", AcquisitionMethod.HTTP))
    registry.register(source(base + "/redirect", "E04", AcquisitionMethod.HTTP))
    registry.register(source(base + "/report.json", "E05", AcquisitionMethod.HTTP))
    batch = AcquisitionService(registry).acquire_many()
    assert [r.source_id for r in batch.acquired] == ["E01", "E02", "E05"]
    assert all(r.content == report and r.size_bytes == len(report) for r in batch.acquired)
    assert batch.acquired[1].acquired_from == base + "/report.json"
    assert all(r.collected_at.tzinfo is UTC for r in batch.acquired)
    assert [f.error_type for f in batch.failures] == ["HTTPStatusError", "DisallowedRedirect"]
    assert received == ["/report.json", "/missing", "/redirect", "/report.json"]


@pytest.mark.parametrize("endpoint,category", [
    ("/large", "OversizedEvidence"), ("/truncated", "HTTPTransportFailure"),
    ("/slow", "HTTPTimeout"),
])
def test_real_http_limits_and_failures(laboratory_endpoint, endpoint, category):
    base, _, received = laboratory_endpoint
    limit = 4 if endpoint == "/large" else 100
    service = http_service(base + endpoint, AcquisitionLimits(max_artifact_size=limit, read_timeout=0.1))
    assert_failure(service.acquire("E01"), category)
    assert received == [endpoint]
