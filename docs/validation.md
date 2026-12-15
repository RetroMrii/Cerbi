# Human validation — DEV-08

Cerbi prepares observations for review and compares selected evidence pairs. It
never supplies a human decision. Confirming an authentication pattern establishes
only that pattern within the supplied evidence. Confirming a control assessment
does not approve its policy or establish exploitability.

## Operator workflow and API

Use `cerbi.validation.ValidationService` after normalizing preserved evidence and
running authentication/configuration analytics. The independent operator should
collect an additional reference through the same acquisition and preservation
process. Expected exercise outcomes are useful design records; they cannot replace
independently observed results.

```python
from cerbi.validation import AnalysisRun, ReviewSubmission, ValidationService

service = ValidationService()
context = service.prepare(
    "investigation-2026",  # caller-owned namespace
    (AnalysisRun("auth-run-1", authentication_result, auth_normalization),
     AnalysisRun("control-run-1", configuration_result, config_normalization)),
    independent_evidence=independent_normalization,
    artifacts=preserved_artifact_metadata,
    interval=None,  # or an inclusive pair of timezone-aware investigation times
)
pending = service.review(context)
# Operator supplies comparisons and decisions using the schema below.
result = service.review(context, ReviewSubmission(comparisons, decisions))
service.verify_result(result)
```

`prepare(investigation_id, runs, *, independent_evidence, artifacts, interval=None)`
accepts a tuple of `AnalysisRun`, normalized result/batch independent evidence,
and an exact tuple of `EvidenceArtifact` metadata for attempted artifacts. Artifact
digests detect identical exports. They do not verify factual truth. Use actual
preservation outputs; this layer does not read files or authenticate metadata.
Unattempted artifact IDs remain in upstream context and need no invented artifact.

Preparation reruns the supplied analytical configuration against canonical records
to reject altered results, mismatched evidence and dangling related observations.
It does not parse raw artifacts again or change either analytics policy. Expected
TypeError/ValueError rejects malformed or excessive requests; programming defects
propagate. Failed/partial normalization context remains visible.

## Identity and review targets

`ObservationReference` contains investigation ID, analysis run ID, typed observation
category and local ID. `OBS-001` and `OBS-CFG-001` retain their existing namespaces.
Two runs can have `OBS-001`; they must have different run IDs. Related authentication
observations keep the same investigation/run/category.

Each `ReviewTarget` exposes the original specialized observation, reference,
snapshot, related references, primary record IDs, asset, service, origin and
limitations. Original rule parameters, criterion/version/authority, scopes,
times, prerequisite assessments and conditions remain inspectable on `observation`.
The context contains available normalized evidence once, and the original runs.

The snapshot is a deterministic SHA-256 content binding of the investigation,
runs, normalization context, independent evidence, artifact metadata and interval.
It is not a signature. Changing any of these requires fresh review submissions;
even unrelated context changes conservatively invalidate previous submissions.
Caller-controlled namespaces and retained result snapshots remain necessary.

## Selected evidence comparisons

Create `ComparisonSelection(comparison_id, observation_reference, snapshot,
primary_record_id, independent_record_id, verification_method, independent,
independence_rationale, tolerance=None, temporal_rationale=None,
origin_rationale=None, reuse_rationale=None)`.

The primary ID must belong to that exact target; the other ID must resolve to
available evidence outside its primary records. Select pairs explicitly. There
is no automatic nearest-time matching or inference from raw paths or prose.

* Authentication: primary `AuthenticationEvent` versus `LaboratoryReference`.
  Exact asset, service and username; known outcomes must agree. Only reference
  basis `independently_observed` can corroborate. Missing names/times/outcomes
  remain insufficient. References lack source-address fields: the reviewer must
  check exercise context, and this limitation is explicit in comparison output.
* Configuration: two `ConfigurationObservation` records. Exact asset, service,
  control, scalar type, value and known scope are required. False is not zero;
  configured is not effective. No coercion or latest-source preference occurs.
* The signed delta is independent time minus primary time, in integer microseconds.
  Without explicit tolerance, times must match exactly. Tolerance accepts zero to
  one day inclusive. An in-window nonzero delta needs a temporal rationale before
  it supports confirmation. Out-of-window comparisons remain incompatible and may
  represent historical change, not a factual contradiction at one instant.
* Unknown time cannot be repaired by prose or collection time. An explicit
  investigation interval is inclusive; out-of-interval comparisons require a
  rationale. Clock accuracy is never inferred from matching timestamps.
* Same-artifact and equal-digest exports cannot independently corroborate. Different
  source IDs alone never establish independence: method, affirmative assertion and
  rationale are required. Software cannot determine whether a submitted explanation
  is truthful or adequate. There is no natural-language independence classifier.
* Synthetic evidence cannot corroborate observed/controlled facts. Compatible
  observed/controlled cross-origin pairs require explicit origin rationale.
  External assertions cannot confirm internal facts through this API.
* Reusing an authentication reference (including an exported equivalent with the
  same reference identity/context) for different attempts is ambiguous unless each
  affected selection explicitly justifies reuse. Related AUTH-001/AUTH-002 targets
  may reuse the same pair for the same attempt. Different selected observers for
  one attempt may corroborate; selections do not assert independent-source counts.

Outcomes are compatible, incompatible, ambiguous, insufficient_information.
`independent_support` means structurally eligible reviewer-asserted corroboration,
not established independence or automatic validation.

## Human decisions, coverage and confidence

`ValidationDecision` requires identity, exact reference/snapshot, reviewer ID,
aware review timestamp, status, method, selected comparison IDs, decision rationale,
coverage rationale, confidence and confidence rationale, and review origin.
Optional discrepancies, limitations, significance assertion/rationale and supersedes
make review limitations and history explicit. Review origin is `simulated` or
`submitted_human`; the latter is a submitted assertion, not identity authentication.

| Status | Meaning |
| --- | --- |
| pending | No final decision; confidence and confidence rationale must be null. |
| confirmed | Reviewer accepts the full supported analytical proposition. |
| rejected | Reviewer declines the proposition; retained, no finding. |
| inconclusive | Evidence does not resolve it; retained, no finding. |

Confirmation requires compatible independent coverage for **every** primary
record, including every failure/success in AUTH-002 and every recorded configuration
applicability prerequisite. Partial corroboration remains useful but cannot confirm
the full proposition. V1 produces control findings only for applicable satisfied or
not_satisfied assessments. Unknown/conflicting/not_applicable assessments remain
review targets; they can be pending, rejected or inconclusive. Reanalyze after
resolving missing/contradictory evidence to obtain a definite factual control finding.

Every effective review must include all submitted comparisons for its target.
Contradictory/insufficient comparisons cannot be silently dropped. A `Discrepancy`
retains description and record IDs. Resolution additionally requires rationale and
actual evidence IDs; confirmation requires compatible corroboration among those
resolution references. The original disagreement and raw records remain intact.
An incompatible pair itself never becomes positive coverage through a resolution.

Confidence is reviewer-assigned, qualitative and proposition-specific:

* low: limited corroboration or remaining uncertainty;
* medium: meaningful independent support with identifiable limitations;
* high: strong relevant support and no unresolved material discrepancy.

High confidence with unresolved discrepancies is rejected. Rejected/inconclusive
review confidence describes confidence in that **decision**, not truth of the
original observation. No numerical probability, source-count score or severity
is inferred. Confidence is mandatory for nonpending decisions.

## Findings and immutable review history

Only eligible confirmed decisions create `ValidatedFinding`. Statements are
generated from the original narrow proposition; reviewers cannot submit a stronger
replacement statement. Findings retain target, decision, evidence metadata,
independent IDs, confidence/rationale, method, origin, demonstration status and limits.
`F-001` is allocated by sorted target position within the investigation/context;
gaps are intentional. IDs are not persistent global identities.

Each decision has a unique validation ID. A revision names its immediate predecessor
using `supersedes`; timestamps cannot go backwards. Branches, duplicate identities,
cycles, cross-target revisions and multiple roots are rejected. The result retains
all decisions and identifies effective IDs. Rejection/inconclusive revision removes
the effective finding while preserving the old decision. Submit the entire immutable
ledger; there is no database, locking, authenticated audit trail or append service.
Changed context requires new bound decisions, not automatic migration of an old ledger.

Synthetic evidence, simulated review or demonstration policy makes a finding
demonstration-only, even if its status is confirmed. Review confirmation cannot
upgrade a demonstration criterion to approved policy.

## JSON operator contract

`submission_to_dict(ReviewSubmission)` and `submission_from_dict(document)` use
`{"schema_version": 1, "submission": {"comparisons": [...], "decisions": [...]}}`.
All dataclass fields, including optional null/default fields, must be present on
decode. Unknown/missing fields, bool-as-number, invalid enums, naive timestamps,
unsupported versions and invalid references are rejected (references at review).
Times are ISO 8601 strings; tolerance is integer microseconds or null; tuples are
arrays. Use the encoder on an empty `ReviewSubmission()` for the empty template.
Populate structured selections/decisions rather than editing application code.

`validation_to_dict(result)` is an output view, not a result reconstruction format.
It includes targets, available evidence metadata, comparisons, review ledger,
effective IDs, findings and summaries. It omits raw authentication messages,
independent configuration context and filesystem paths. Reviewer prose, asset/account
identities, locators and relevant assessed values remain potentially sensitive.
DEV-10 owns JSON file reading/writing, CLI submission and final privacy controls.

## Summaries, readiness and limits

Counts separate pending/confirmed/rejected/inconclusive targets, effective findings,
origin populations, comparison outcomes and insufficiently supported targets.
Unresolved-discrepancy count counts unresolved submitted discrepancy objects plus
unresolved comparison flags; one incident can contribute to both. It is not a
count of independent incidents or a severity measure.

Academic validation readiness requires at least two distinct significant actual
validations. Significance requires explicit reviewer rationale. Exact reanalysis
of the same proposition/evidence and revisions do not increase the distinct count.
Synthetic/simulated/demo-policy findings never count. Content-equivalent evidence
under different record identities is not globally deduplicated: investigators must
review overlap. `processing_status="processed"` means execution succeeded, not that
reviews or the academic investigation are complete.

Limits: 8 runs, 128 artifact metadata objects, 40,000 run-record visits, 20,000 distinct
records, 2,000 targets, 20,000 comparisons, 5,000 decisions, 1,000 discrepancies per
decision. Existing analytics bounds also apply. Review text is at most 4,096
characters per field. Decoded JSON input is bounded to 200,000 nodes, depth 20 and
4 MiB of string characters. These are not byte/heap/CPU guarantees. Evidence is
indexed by record ID; comparisons are selected pairs, not a cross-product search.
Preparation/revalidation has bounded extra analytical work. Trusted in-process
contracts and trusted single-writer preserved storage remain assumptions.

## Executed synthetic demonstrations

The tests execute acquisition, preservation, integrity verification and normalization
for E9511 (existing synthetic authentication journal), E9512 (new independent-reference
CSV), E9513 (existing configuration fixture) and E9514 (new verification CSV).
Artifacts are E9511-A001 through E9514-A001; all source material remains unchanged.

Investigation `SYNTH-PIPELINE`, runs `synthetic-auth-run` / `synthetic-control-run`:

| Scenario | Actual result |
| --- | --- |
| V-01 | AUTH-002 OBS-002, VAL-001, F-002; all five failures and success covered. |
| V-02 | OBS-CFG-002, VAL-002, F-004; satisfied password criterion including three prerequisites. |
| V-02 additional condition | OBS-CFG-004, VAL-003, F-006; not_satisfied criterion with all prerequisites. |
| V-03 | Conflicting OBS-CFG-003, VAL-004 inconclusive; no finding. |
| V-04 | Nine other targets pending; no fabricated decisions/findings. |

14 selected comparisons are compatible with zero-microsecond deltas. Total targets
13; confirmed 3, inconclusive 1, pending 9; 3 synthetic findings, no actual academic
validations. Every decision is SIMULATED-REVIEWER / simulated with medium confidence
for confirmations and low confidence for the inconclusive case. The confidence
rationale explicitly cites synthetic corroboration and methodology limitations.

## Downstream contracts and limitations

DEV-09 can consume `ValidationResult`, validate it with `verify_result`, and resolve
findings back to exact targets, criteria, decisions and canonical evidence. It must
not treat pending/rejected/inconclusive observations as factual findings. DEV-08
does not assign SWOT categories or produce recommendations. DEV-10 will orchestrate
submitted documents and exports. Linux/Python 3.12 runtime remains untested in this
Windows/Python 3.14.5 engineering environment. Actual human laboratory validation,
policy approval and independent source authenticity remain human responsibilities.
