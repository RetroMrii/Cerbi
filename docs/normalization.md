# DEV-05 normalization and parsing

Normalization extracts typed facts from verified preserved artifacts. It does not
detect attacks, assess controls, validate evidence, score confidence, classify SWOT,
or recommend actions. All supplied fixtures are synthetic and make no claim about
actual Kali laboratory conditions. There are no new CLI commands.

## Public API and integrity boundary

Import public contracts from `cerbi.normalization`:

```python
from cerbi.normalization import (
    InputFormat, NormalizationService, NormalizationSpec, SourceSchema, record_to_dict,
)
from cerbi.preservation import PreservationService

# 'root' is the explicitly selected, existing preservation store.
normalizer = NormalizationService(PreservationService(root))
spec = NormalizationSpec("E9202-A001", SourceSchema.JOURNAL, InputFormat.JSON_LINES)
result = normalizer.normalize(spec)
for record in result.records:
    print(record_to_dict(record))
# Inspect result.issues, result.failures, result.duplicates, and processing_status.
```

`NormalizationService(preservation, *, limits=None)` requires a DEV-04
`PreservationService`. `normalize(spec)` accepts one `NormalizationSpec`;
`normalize_many(specs)` accepts an ordered sequence of unique artifact specs and
returns a `NormalizationBatch`. Arbitrary file paths, acquired bytes, and failed
acquisition/preservation records are not accepted as substitutes. Wrong runtime
types and invalid API configuration raise TypeError/ValueError before processing.

For each artifact, the service loads validated metadata, checks the input-size
budget, calls DEV-04 `verify()` (which includes structural completion), reloads
metadata to detect changes, resolves the canonical root-relative raw path, and
reads at most the admitted byte limit plus one. The snapshot must match the
metadata's size and SHA-256 before UTF-8 decoding or semantic parsing. This detects
modification between verification and reading. Path ancestors are checked for
symlinks/reparse points and the opened object must be a regular file; no-follow
flags are used where available. No raw file or manifest is modified.

Only `verified` evidence can produce records. Failures retain the artifact ID,
known source ID, stage (`integrity` or `normalization`), category, controlled
message, and relevant `IntegrityStatus`. Metadata loading alone is insufficient.
These checks assume DEV-04's trusted single-user storage; they are not a guarantee
against hostile concurrent directory/manifest replacement or forged digests.

## Format and schema selection

Container encoding, semantic schema, and evidence origin are separate concepts.
All containers use UTF-8, optionally with a UTF-8 BOM. UTF-16 and invalid UTF-8 are
rejected. Specify the schema explicitly using `SourceSchema`; it is never guessed.

| Schema enum / value | Containers | Output |
| --- | --- | --- |
| JOURNAL / `journal_v1` | JSON_LINES / `jsonl` | AuthenticationEvent |
| CONFIGURATION / `configuration_v1` | JSON / `json`, CSV / `csv` | ConfigurationObservation |
| LAB_REFERENCE / `lab_reference_v1` | CSV / `csv` | LaboratoryReference |
| EXTERNAL_CLAIMS / `external_claims_v1` | JSON / `json` | ExternalClaim |

`NormalizationSpec(artifact_id, source_schema, input_format=None)` may resolve an
omitted format from the **original filename**: `.csv`, `.json`, `.jsonl`, or
`.ndjson`, case-insensitively. An explicit format must agree with a recognized
original extension. An unrecognized original extension requires an explicit
format. The preserved `.bin` filename is never used for selection. Unsupported
schema/container combinations fail explicitly. If registered `source_type` equals
one of the four schema values, it must match the selected schema; other existing
source-type labels remain descriptive and do not select a parser.

## Canonical records and downstream contracts

All four record types and `RecordMetadata` are frozen, slotted dataclasses with
runtime validation of their semantic fields. Every record exposes `.meta` with:

| Metadata field | Meaning |
| --- | --- |
| record_id | Exact artifact ID plus a positive, at-least-four-digit record sequence. |
| source_id, artifact_id | Exact preserved identifiers, including padding. |
| source_locator | Original physical line, logical CSV row, JSON index, or control field. |
| origin | EvidenceOrigin from the preserved source snapshot. |
| category | RecordCategory, matching the canonical record type. |
| asset_id, service | Nonblank strings or None. |
| timestamp | Relevant UTC event/observation datetime or None; never collection time. |

Additional fields:

- `AuthenticationEvent`: `outcome: Outcome`, `event_type: EventType`,
  `username: str | None`, `source_address: str | None`, `process_id: int | None`,
  `message: str | None`, `native_event_id: str | None`.
- `ConfigurationObservation`: `control_id: str`,
  `observed_value: str | bool | int | float | None`, `value_scope: ValueScope`,
  `context: str | None`.
- `LaboratoryReference`: `reference_id: str`, `basis: ReferenceBasis`,
  `outcome: Outcome`, `username: str | None`, `description: str | None`.
- `ExternalClaim`: `claim_id: str`, `claim_text: str`, `publication_reference: str`,
  `topic: str | None`, `publication_date: date | None`,
  `applicability_limitations: tuple[str, ...]`, `publication_artifact_id: str | None`.

`NormalizedRecord` is the union of these types. `record_to_dict(record,
include_message=False)` produces a small JSON-compatible flattened view, with
enum values, ISO dates/times, and JSON null for unknowns. Authentication messages
are omitted by default; request them explicitly if needed. This does not redact
usernames, addresses, descriptions, or claim text. There is no normalized-output
repository or final observation-table exporter.

DEV-06 should consume AuthenticationEvent, inspect event_type/outcome, and handle
duplicates, issues, and incomplete results explicitly before analytics. Session,
authorization, and unknown events are not successful/failed attempts. DEV-07 should
consume ConfigurationObservation, distinguishing configured/effective/reported/
unknown scope, false/zero/None, and optional observation time. No adequacy decision
is implied. LaboratoryReference and ExternalClaim remain separate inputs for later
human validation and decision support; they are not authenticated system events.

## Stable IDs and locators

IDs look like `E9202-A001-R0001` and grow beyond R9999 without truncation. Repeating
normalization under this parser contract yields the same IDs. Rejected records
leave gaps; retained records are never renumbered after errors or duplicate marking.

| Schema/container | Record sequence | Locator |
| --- | --- | --- |
| Journal JSON Lines | Physical line number, starting at 1; blank lines produce issues. | `line:7` |
| CSV | Logical data row number, excluding the header. | `csv:row:2;end_line:4`; multiline fields retain their end physical line. |
| External-claim JSON array | Zero-based item index + 1. | `json:/2` for third item. |
| Configuration JSON | All control keys sorted by Python string order, enumerated from 1. | `json:/controls/service_active`; JSON Pointer escapes `~` as `~0` and `/` as `~1`. |

Configuration extraction order includes invalid controls before rejecting them.
Original raw content and source snapshots remain accessible through artifact
provenance. New artifacts always have distinct normalized identities. Raw
`evidence_origin` cannot override preserved origin: a mismatch produces OriginConflict
and the preserved origin is retained. A matching raw declaration is informational.

## Journal JSON Lines contract

One JSON object per physical line. `MESSAGE` is mandatory nonblank text. Supported
optional fields are `__REALTIME_TIMESTAMP`, `__CURSOR`, `_HOSTNAME`,
`SYSLOG_IDENTIFIER`, `_COMM`, `_SYSTEMD_UNIT`, and `_PID`. These must be strings
when present; arrays/binary representations are not coerced to text. An invalid
optional field becomes unknown with an issue; an unusable MESSAGE rejects that row.
Other journal fields remain in raw provenance and duplicate comparison, but are
not interpreted. Missing host, username, IP address, process ID, or cursor stays None.

```json
{"__REALTIME_TIMESTAMP":"1700000000123456","__CURSOR":"synthetic-cursor-1","_HOSTNAME":"SYNTH-LAB-01","SYSLOG_IDENTIFIER":"sshd","_PID":"120","MESSAGE":"Failed password for demo from 192.0.2.10 port 50022 ssh2"}
```

Time is a 1–20 digit, nonnegative Unix microsecond string, converted with integer
arithmetic and timedelta; out-of-range values are issues. The example is
2023-11-14T22:13:20.123456+00:00. Missing/invalid time stays None with an issue.
Service precedence is SYSLOG_IDENTIFIER, then _COMM, then _SYSTEMD_UNIT, using the
first valid nonblank string. `sshd`, `ssh`, `sshd.service`, and `ssh.service` map
to `ssh`; `sudo.service` maps to `sudo`. Other service names are retained. Every
supported field is type-checked even if lower priority. `_PID` accepts 1–10 decimal
digits and becomes an integer. `_HOSTNAME` is retained as the asset name.

Narrow message patterns, matched against the selected service:

| Pattern | Event type / outcome |
| --- | --- |
| SSH `Failed password/publickey/keyboard-interactive/pam for [invalid user ]USER from ADDRESS port PORT ssh2` | authentication / failure |
| SSH `Accepted password/publickey/keyboard-interactive/pam for USER from ADDRESS port PORT ssh2` | authentication / success |
| `pam_unix(sshd/sudo/login:auth): authentication failure; ...` with corresponding ssh/sudo/login service | authentication / failure; extract optional user= and rhost= tokens |
| `pam_unix(sshd/sudo/login:session): session opened/closed for user USER` with supported optional uid/by suffix | session_opened/session_closed / unknown |
| sudo `USER : TTY=... ; PWD=... ; USER=... ; COMMAND=...` | authorization / unknown; first USER is the invoking account |
| Other messages, including ambiguous PAM/account/sudo activity | unknown / unknown, with UnclassifiedMessage issue |

SSH requires port 1–65535 and permits the documented `: ...` suffix used for key
details. An Accepted message claiming an invalid user is not recognized as success.
Extracted remote addresses must be IP literals; unsupported address text remains
unknown with an issue. Successful syntax extraction is not proof of authentication
truthfulness or an attack. An unrelated event is retained as an unknown event,
not converted to a failure. No control state is inferred from a journal message.

This is a representative synthetic subset, not comprehensive journalctl/OpenSSH/
PAM/sudo support. Binary/multivalue fields, localized messages, alternate module
names, and other formats require a separately reviewed parser extension. No host
logs or journalctl commands are accessed by normalization.

## Configuration JSON and CSV contracts

JSON requires a report object with `report_type: "authentication_control_status"`
and a nonempty `controls` object. Optional shared fields: asset_id, service,
timestamp, context, value_scope, evidence_origin. Unknown report fields are rejected.

```json
{
  "report_type": "authentication_control_status",
  "asset_id": "SYNTH-LAB-01",
  "service": "ssh",
  "timestamp": "2026-01-02T03:04:05+02:00",
  "controls": {
    "service_active": {"value": false, "value_scope": "effective", "context": "Synthetic service query"},
    "password_authentication": {"value": true, "value_scope": "configured", "context": "Synthetic config file"},
    "retry_limit": 0,
    "journal_persistence": null
  }
}
```

A control may be a scalar or an object with optional value, value_scope, context,
timestamp. Missing control value or null becomes None with UnknownValue. A child
field overrides the shared report field; explicit null means unknown rather than
inheritance. Other control metadata is rejected for that control, leaving independent
controls usable. Nonblank control names are mandatory. Lists/objects as observed
values are unsupported. Booleans, integers (including zero), finite floats, and
nonblank strings retain their types; blank strings mean unavailable.

CSV requires the exact required columns `control_id,value,value_type`; column
order may vary. Optional columns: asset_id, service, timestamp, value_scope,
context, evidence_origin. Duplicate/unknown/missing headers reject the artifact.

```csv
control_id,value,value_type,asset_id,service,timestamp,value_scope,context
service_active,false,bool,SYNTH-LAB-01,ssh,2026-01-02T03:04:05Z,effective,Synthetic query
retry_limit,0,int,SYNTH-LAB-01,ssh,2026-01-02T03:04:05Z,reported,Synthetic report
```

For nonempty values, value_type is `bool` (exact lowercase true/false), `int`
(signed decimal digits), `number` (finite float), or `string`. A blank value means
unknown regardless of its value_type; no false/zero is invented. ValueScope is
configured, effective, reported, or unknown; omitted/blank scope becomes unknown.
Scope and context are source assertions, not independently validated effectiveness.
No control whitelist or adequacy criterion is applied.

The existing synthetic_lab_report.json is supported unchanged. Its service_active
false value does not imply a weakness. Its missing observation time remains None.

## Laboratory reference CSV contract

Required columns: reference_id, basis, outcome. Optional: asset_id, service,
timestamp, username, description, evidence_origin. reference_id and basis must be
nonblank. Basis is exactly `expected` or `independently_observed`. Outcome is
success, failure, or unknown; a blank outcome becomes unknown with an issue.

```csv
reference_id,basis,outcome,asset_id,service,timestamp,username,description
synthetic-exercise-1,expected,failure,SYNTH-LAB-01,ssh,2026-01-02T03:04:05Z,demo,Synthetic expected exercise outcome
synthetic-reference-2,independently_observed,success,SYNTH-LAB-01,ssh,2026-01-02T03:05:05Z,demo,Synthetic operator-reference example
```

Expected and independently observed references remain LaboratoryReference records,
never AuthenticationEvent. The basis records the submitter's assertion; DEV-05
does not independently verify it or compare it with system events.

## Structured external-claim JSON contract

The document is an array of manually prepared claim objects. Required nonblank
fields: claim_id, claim_text, publication_reference. Optional: topic, service,
asset_id, publication_date, applicability_limitations, publication_artifact_id,
evidence_origin. Unknown fields reject that item; other items can continue.

```json
[{"claim_id":"synthetic-claim-1","claim_text":"Fabricated parser example only.","publication_reference":"Synthetic publication placeholder; not a real citation","publication_date":"2026-01-02","applicability_limitations":["Not actual external evidence"]}]
```

Publication date is date-only YYYY-MM-DD or null/omitted, not an event timestamp.
Invalid dates become unknown with an issue. Limitations are an array of nonblank
strings (omission means an empty tuple). A publication_artifact_id may identify a
separately preserved publication; only its identifier syntax is checked. Existence,
content, citation accuracy, and applicability are **not validated**. The provenance
artifact is the prepared claim file, not automatically the original publication.
No fetching, document extraction, claim generation, or threat/opportunity labeling
occurs. Source origin always comes from preserved registration; test claims are
synthetic, not silently relabeled external.

## Time, missing values, and duplicate policy

Non-journal event/observation timestamps accept YYYY-MM-DDTHH:MM:SS with optional
1–6 fractional digits and mandatory Z or ±HH:MM offset. Valid instants normalize
to UTC. Naive, invalid, date-only, or excessive-precision event times become None
with an issue. Collection and preservation timestamps are never substituted.
Optional absent text becomes None; malformed optional text also becomes None but
adds a type issue. Required malformed fields reject the record. Missing outcome
means Outcome.UNKNOWN, not failure. No known state is inferred from absent data.

All records are retained during duplicate handling. Journal duplicate identity is
scoped to `(exact source_id, known asset_id, __CURSOR)`; without a known host and
nonblank string cursor, no duplicate identity is asserted. Source-native identity
is useful only within this contract; the cursor itself is not authenticated.

Each matching identity is compared with its first occurrence using a SHA-256 of
canonical JSON **source fields**, including uninterpreted fields. This fingerprint
only detects content equality; it does not allocate record IDs. Equal content adds
a DuplicateRelation(kind=duplicate). Different content adds kind=conflict and a
ConflictingNativeIdentity issue. Both point to the first record_id, and all
original IDs/locators remain. Identical messages/times without reliable native
identity are not collapsed. Configuration observations are never deduplicated.

One normalize_many call compares native identities across its artifacts in caller
order. Distinct sources or hosts are distinct scopes. Standalone normalize calls
and separate batches have no persistent duplicate state. Repeated artifact IDs
within a batch are rejected before IO to avoid ambiguous duplicated output IDs.
Downstream analytics must explicitly account for duplicate/conflict relations.

## Results, errors, and bounded processing

NormalizationResult exposes artifact_id, records, issues, failures, duplicates,
input_bytes, and computed processing_status. Collections returned by the service
are immutable tuples. Issues carry source/artifact ID, locator, category, controlled
message, and affected field where relevant. They omit raw error/message payloads.

Status is complete when no issues/failures exist (including valid empty inputs),
partial for any record issues or a failure after retained records, and failed for
an artifact failure with no retained records. A partial result can have zero usable
records when all independent rows were rejected. Duplicate markers alone do not
make a result partial; conflicts do. Issues are deterministic in detection order,
with duplicate conflicts appended after row parsing.

NormalizationBatch exposes ordered results, not_attempted artifact IDs when an
aggregate budget is exhausted, and processing_status. Independent artifact failures
do not stop later valid artifacts while budgets permit. Batch status is complete
only when all attempted results are complete and nothing remains unattempted;
otherwise partial when some records exist, or failed when none exist. An oversized
batch request is rejected up front. No upstream failures are relabeled as parsed
records; acquisition and preservation results remain the caller's responsibility.

Malformed JSON/duplicate keys/nonfinite values reject the entire JSON document.
JSON Lines reports malformed physical lines and proceeds independently. Invalid
CSV field counts reject independent logical rows; csv.reader strict-mode errors
(including field limits or unrecoverable quoting) discard all records from that
artifact because safe row boundaries cannot be asserted. Headers are exact and
unique. Invalid JSON array items or individual controls do not discard siblings.
Unexpected programming exceptions propagate instead of becoming content issues.

Configurable positive integer defaults in NormalizationLimits:

| Limit | Default | Scope |
| --- | --- | --- |
| max_input_bytes | 8 MiB | Admitted raw snapshot per artifact, checked before parsing. |
| max_records | 10,000 | Input positions/control attempts per artifact, including rejected rows. |
| max_record_chars | 65,536 | JSONL physical line; serialized JSON item/expanded control; summed CSV field characters. |
| max_field_chars | 16,384 | JSON strings/keys; CSV fields including headers. |
| max_json_depth | 32 | Bracket nesting checked before JSON decoding. |
| max_json_nodes | 100,000 | Containers, keys, and values checked after decoding, per JSON document or JSONL line. |
| max_batch_artifacts | 16 | Maximum specs accepted per batch request. |
| max_batch_input_bytes | 32 MiB | Sum of admitted snapshot metadata sizes across attempted artifacts. |
| max_batch_records | 20,000 | Retained record budget across a batch. |

Record-count exhaustion retains a prefix with a ResourceLimit failure, never a
complete status. Oversized individual rows produce issues where boundaries remain
safe. Batch remaining budgets reduce per-artifact allowances; exhausted budgets
leave later artifact IDs explicitly unattempted. A too-large artifact may fail its
admission while a smaller subsequent artifact still fits. Verification IO is not
charged as snapshot memory and has no elapsed-time deadline.

Limits bound admitted input, rows, and output growth, not exact Python heap usage.
JSON documents are decoded in memory before node-count checks; bounded snapshots,
decoded text, objects, and normalized results coexist temporarily. Input/output
budget settings need laboratory sizing. csv.field_size_limit is process-global;
the parser temporarily sets/restores it, so use this V1 sequentially without
concurrent unrelated CSV parsing. No CPU deadline, streaming acquisition redesign,
or persistent cross-investigation deduplication is implemented.

## Executed academic demonstrations

Run `python -m pytest tests/test_normalization.py::test_academic_acquisition_to_normalization_demonstrations -v`
with the editable environment active. It registers approved local synthetic sources,
acquires via DEV-03, preserves via DEV-04 into temporary roots, reloads and verifies,
normalizes, and prints JSON-compatible canonical records. Only a temporary normalized
JSON example is written; original fixtures, raw artifacts, and manifests are checked
unchanged. The test never contacts a public endpoint or a Kali VM.

Actual executed outputs:

| Source / artifact | Output | Issues and relationships |
| --- | --- | --- |
| E9201 / E9201-A001 | E9201-A001-R0001: LAB-01, ssh, service_active=false, scope unknown, timestamp null; locator json:/controls/service_active | 1 UnknownTimestamp issue; partial; no duplicate relationships. |
| E9202 / E9202-A001 | 11 journal records: R0001–R0009, R0011, R0012; no renumbering after malformed line 10 | 5 issues; 2 relationships (line 2 duplicate of line 1, line 11 conflicting identity); partial. |

Both artifacts verified. The configuration digest remains
`cb90a2bdca12317965a6823c56012931732241bdadb8caa3790ecd4bd703a648`.
Journal digest:
`bbf4d903428e43a6f3434accd15fd77b3a32bf7a1a21deb1d73b0646b2f73774`.
Journal outputs include failed and accepted SSH attempts, separate opened/closed
sessions, a sudo PAM failure with unknown username/address, a sudo authorization
record with unknown outcome, an ambiguous record with unknown host/time, and an
unrelated event retained as unknown. No attack, control adequacy, validation, or
SWOT conclusions were produced. These IDs are outside the academic E01–E07 register.

## Coverage and remaining limitations

The supported synthetic patterns and schemas are deliberately narrow and require
operator-conforming exports. Actual final-investigation samples are not available.
The trusted-process/filesystem assumptions of DEV-03/04 still apply. Verification
does not authenticate the source, submitted reference, or publication. Structured
claim references and applicability remain unverified. Canonical data and raw
evidence can contain sensitive usernames, addresses, messages, and descriptions;
the default dictionary view is not a generalized redactor.

Windows/Python 3.14 execution is verified in this development environment. Python
3.12+ syntax and standard-library choices are maintained; actual Linux/Python 3.12
runtime validation remains a handoff task. No downstream task or final reporting
feature is implemented by DEV-05.
