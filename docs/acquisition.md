# DEV-03 evidence acquisition

The acquisition API returns raw bytes and provenance for explicitly approved
sources. It does not preserve artifacts, calculate checksums, parse content, or
establish security findings. There are no new CLI commands.

## Source approval and results

Import the public API from `cerbi.acquisition`:

- `SourceRegistry`: register approved `EvidenceSource` objects and retrieve them
  with `get(source_id)`. Duplicate identifiers are rejected. Registration is an
  application authorization action and must be performed by trusted code using
  supervisor-approved definitions; an `EvidenceSource` alone grants no access.
- `AcquisitionService`: `acquire(source_id)` or `acquire_many(source_ids)` returns
  an `AcquisitionBatch`. Callers supply IDs, never replacement locations.
- `AcquiredEvidence`: frozen, slotted metadata with immutable `content` bytes,
  `source_id`, `original_filename`, `acquired_from`, and UTC `collected_at`.
  `size_bytes` is derived from `content`, so inconsistent sizes cannot be supplied.
- `AcquisitionBatch`: immutable `acquired` and `failures` tuples. Failures reuse
  DEV-02's `AcquisitionFailure`; successful content is not an `EvidenceArtifact`.
- `AcquisitionLimits`: per-artifact size and HTTP connect/read timeout settings.
- `AcquisitionError`: explicit registration or authorization rejection, with a
  `category` and a diagnostic message suitable for display.

Local approvals default to a single file. Use `register(source, directory=True)`
to authorize directory discovery. Relative paths are pinned to the working
directory at registration. Missing paths may be registered so their absence can
be recorded during acquisition. A file replaced by a directory does not gain
directory approval automatically.

Directory scans use immediate children only, sorted by filename with Python's
case-sensitive ordering. The default extensions are `.csv`, `.json`, `.jsonl`,
`.log`, and `.txt`, matched case-insensitively. Override them using an explicit
tuple such as `extensions=(".jsonl", ".json")`; an empty tuple selects nothing.
Extensions are candidate formats, not promises of parser support. A directly
approved file can have any extension. Eligible paths that are not regular files
produce failures; unsupported children are ignored. There is no recursive mode.

Batch requests retain caller order. Calling `acquire_many()` without arguments
uses registration order. Each result tuple retains its corresponding encounter
order. A failed source or eligible file does not discard valid independent
results. Empty directories yield an empty batch; empty regular files yield a
successful record with size zero.

Unknown but syntactically valid IDs produce `UnregisteredSource` failures with
location `<unregistered>`. Invalid ID syntax raises `ValueError` before any IO
in that batch, because DEV-02 cannot represent it as `AcquisitionFailure`.
Invalid configuration and invalid registrations raise explicit exceptions before
acquisition. No fictitious source IDs are created.

## Resource and destination controls

Defaults are 25 MiB per artifact, 5 seconds to connect, and 30 seconds of HTTP read
inactivity. Override with `AcquisitionLimits(max_artifact_size=..., connect_timeout=...,
read_timeout=...)`. Zero size limits allow only empty content; timeouts must be
positive and finite.

Local file metadata and HTTP `Content-Length` provide early size rejection.
Streaming reads also enforce the actual byte limit; content is never read using
an unbounded whole-response operation. Partial content from failed acquisitions
is discarded. File handles, HTTP responses, and sessions are closed on success
and anticipated failure. Limits apply per artifact; a batch retains all successful
bytes in memory, so callers should choose appropriately sized batches.

HTTP/HTTPS URLs must be explicitly registered, well formed, and free of embedded
credentials or fragments. Approved loopback/private-network laboratory URLs are
supported. There is no automatic approval of other URLs on the same host. All
3xx responses are rejected, including redirects back to an approved URL; a
response hook prevents Requests from consuming redirect bodies while preparing
its next-request metadata. No additional URL is requested.

HTTPS certificate verification stays enabled. Environment proxies, `.netrc`
authentication, and environment CA overrides are disabled. This V1 has no custom
authentication, proxy, or CA configuration. The client requests identity encoding
and rejects compressed `Content-Encoding` responses, avoiding Requests' automatic
decompression and keeping accepted body bytes unchanged. HTTP transfer framing
is handled by Requests. Filenames come from a sanitized URL path, never from
`Content-Disposition`; they are metadata, not output paths or unique identifiers.

Failure messages use controlled diagnostics rather than raw OS/Requests exception
text. HTTP failure locations omit query strings. Successful provenance retains
the approved URL including its query; approved definitions and URL paths must not
contain secrets that are unsuitable for metadata. Requests may classify a read
timeout during body streaming as a connection error; the failure diagnostic
explicitly includes this possibility. Other timeouts use `HTTPTimeout`.

## Synthetic academic demonstration

`tests/fixtures/synthetic_lab_report.json` is fabricated demonstration data. It
does not assert the actual state of SSH or any other laboratory control.

Run this example from the repository root with the editable package installed:

```python
from pathlib import Path

from cerbi.acquisition import AcquisitionService, SourceRegistry
from cerbi.models import AcquisitionMethod, EvidenceOrigin, EvidenceSource

fixtures = Path("tests/fixtures").resolve()
registry = SourceRegistry()
registry.register(EvidenceSource(
    source_id="E01", name="Synthetic report directory", source_type="lab_reports",
    location=str(fixtures), origin=EvidenceOrigin.SYNTHETIC,
    acquisition_method=AcquisitionMethod.LOCAL,
), directory=True)
registry.register(EvidenceSource(
    source_id="E02", name="Unavailable synthetic report", source_type="lab_report",
    location=str(fixtures / "unavailable-report.json"),
    origin=EvidenceOrigin.SYNTHETIC, acquisition_method=AcquisitionMethod.LOCAL,
))

batch = AcquisitionService(registry).acquire_many()
for record in batch.acquired:
    print(record.source_id, record.original_filename, record.acquired_from,
          record.collected_at.isoformat(), record.size_bytes)
for failure in batch.failures:
    print(failure.source_id, failure.error_type, failure.location, failure.message)
```

This demonstrates approved filesystem scanning, reading an exported report as
bytes, provenance, collection time, size, and missing-evidence reporting. It does
not parse the JSON or write preserved artifacts.

The automated downloading demonstration runs an isolated server on `127.0.0.1`
with an OS-assigned port, serves the same fixture, registers exact laboratory URLs,
and acquires them using real Requests HTTP IO:

```text
python -m pytest tests/test_acquisition.py::test_laboratory_http_integration_and_demonstration -v
```

It verifies local scanning plus HTTP download byte equality, metadata, a missing
HTTP report (404), redirect rejection, and successful subsequent acquisition.
Additional loopback cases exercise streamed size limits, truncated responses,
and read timeout handling. HTTPS behavior is verified through mocked transport;
the tests never contact a public evidence source. Together these examples address
the assignment's approved-input, directory-scanning, predefined-laboratory-download,
failure-recording, and missing-evidence requirements.

On this managed Windows environment, pytest's shared temporary root was not
accessible. The following optional session setup isolates synthetic temporary
files under the ignored virtual environment without changing project configuration:

```powershell
.\.venv\Scripts\Activate.ps1
New-Item -ItemType Directory -Path .venv/pytest-temp -Force | Out-Null
$env:PYTEST_DEBUG_TEMPROOT = (Resolve-Path .venv/pytest-temp).Path
python -m pytest tests/test_acquisition.py -v
```

## Security assumptions and deferred work

Registry configuration and the Python process are trusted. This is not a sandbox
against malicious in-process code or comprehensive SSRF protection. Hostnames are
resolved by the normal network stack at request time; addresses are not pinned and
DNS rebinding is not prevented. Explicitly approved HTTP endpoints provide no TLS
authenticity guarantee. Registration does not establish factual reliability.

Stable symbolic links, Windows junctions, and other Windows reparse points in a
target's path are rejected before resolution. Resolved paths must stay inside the
approved boundary. Files are checked as regular files before and after opening,
with an identity check and no-follow/nonblocking flags where available. These
checks are not a complete defense against hostile concurrent ancestor replacement,
hard-link aliases, or filesystem mount changes. Use trusted, stable export
directories; do not treat this layer as an OS-enforced filesystem jail.

HTTP timeouts are connect/read inactivity limits, not total deadlines; DNS lookup,
slow continuous transfers, and aggregate batch memory are not strictly bounded by
them. Local filesystem IO has no elapsed-time deadline. Directory listings are
materialized to sort them. Recursive scans, retries, parallel acquisition, and
global workload quotas are not implemented.

DEV-04 will own persistent storage, artifact IDs, hashes, manifests, overwrite
protection, and integrity verification. Parser support and normalized records
remain DEV-05 responsibilities. CLI integration remains DEV-10.
