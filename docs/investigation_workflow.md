# Investigation workflow — DEV-10

Member 2 supplies authorized evidence and independent verification. Member 3
supplies publication review, SWOT reasoning, conclusions, recommendations and
priorities. Cerbi preserves those distinctions and checks structured references.
It does not authenticate reviewer identities or assess the truth of arbitrary prose.

## 1. Configure the investigation

Copy `examples/synthetic_investigation/configuration.json` as a structural example.
Replace its synthetic sources, boundaries, criteria and policies explicitly before
any actual investigation. Do not relabel fabricated evidence as observed. The
synthetic policies are examples, not a production security standard.

The file is UTF-8 JSON with exactly `schema_version: 1` and `investigation`.
All fields below are required, including explicit null/empty values. Unknown
fields, duplicate keys, nonfinite numbers and malformed types are rejected.

| Investigation field | Contract |
| --- | --- |
| `investigation_id` | Stable namespace, also used by boundary and review references |
| `research_question` | Explicit nonblank question; conclusions should cite its operator-assigned reference |
| `boundary` | `investigation_id`, `system_name`, `description`, nonempty unique `asset_ids` and `services`, Boolean `demonstration_only` |
| `interval` | Null or `[start, end]` inclusive aware ISO timestamps; governs independent comparison applicability, not an automatic raw-log filter |
| `sources` | 1..128 source definitions described below |
| `authentication` | Null to disable, otherwise `failure_threshold`, `failure_window`, `follow_up_window`; durations are integer microseconds, not seconds |
| `criteria` | Explicit DEV-07 ControlCriterion objects; empty array disables configuration analytics |
| `targets` | Array of `{asset_id, service, evidence_origin}`; empty discovers targets from selected canonical records using existing analytics |
| `reference_time` | Null or aware timestamp for configured evidence-age assessment; never implicit wall clock |
| `classification_policies` | Explicit DEV-09 ClassificationPolicy objects; empty catalogue generates no implicit policy |
| `acquisition_limits` | `max_artifact_size` bytes, `connect_timeout` seconds, `read_timeout` seconds; existing DEV-03 semantics |
| `quadrant_explanations` | Exactly `strength`, `weakness`, `opportunity`, `threat`, each a string; blank means no operator explanation supplied |

Each source definition has exactly `source`, `directory`, `approved`,
`source_schema`, `input_format`. The last two may be null; schema null is intended
for preserved publication artifacts not submitted to normalization. Other schemas
are `journal_v1`, `configuration_v1`, `lab_reference_v1`, `external_claims_v1`.
Input formats are the existing `csv`, `json`, `jsonl` values; null uses the original
filename/schema format resolver. Directory approval is a separate explicit Boolean,
and is limited to the existing immediate-child extension policy. `approved=false`
retains a source definition without approving acquisition.

`source` contains exactly `source_id`, `name`, `source_type`, `location`, `origin`,
`acquisition_method`, `publisher`, `report_date`, `limitations`. Publisher/date may
be null; limitations is an array. Source IDs are E plus at least two digits. Origins
are observed, controlled, synthetic, external; methods are local or http (including
HTTPS). Relative local locations resolve against the configuration file directory
at init, not a later process's current directory. Absolute approvals are retained
in private workspace configuration and preservation provenance. URLs with embedded
credentials are invalid. DEV-04 also refuses query-bearing URLs for preservation;
use a safe explicitly authorized retrieval location. No endpoint discovery occurs.

Criterion fields and policy examples are fully spelled out in the example JSON;
the [configuration analytics guide](configuration_analytics.md) and
[decision-support guide](decision_support.md) describe their semantics. In
particular, expected values preserve their exact scalar type, applicability
conditions are explicit AND prerequisites, authorities require appropriate
references, and evidence-age durations use integer microseconds. Null is not a
known expected criterion value. Configured synthetic sources or demonstration
criteria/policies require `boundary.demonstration_only=true`. This flag cannot
make synthetic outcomes count toward actual academic completion.

An explicit boundary does not silently discard other selected records. Select
artifacts deliberately and review the actual observation scope. DEV-09 enforces
its existing boundary eligibility checks for decision support.

## 2. Acquire, select, analyze

Use the command sequence in [cli.md](cli.md). `acquire` is the only ordinary command
that contacts approved sources. It processes selected source IDs in order, preserves
each successful source batch, and records acquisition failures separately from
preservation failures. It never retries another URL or invents missing data.
Reacquisition allocates another artifact; existing evidence is not replaced.

Inspect `evidence` and `verify` before selecting actual IDs. `analyze` accepts
disjoint primary, independent, external-claim and publication artifact groups.
It checks preservation integrity and exact registered provenance, normalizes using
the snapshotted schema assignments, and calls the existing analytical services.
Partial normalization, duplicate/conflicting records, scope limitations and unknown
conditions remain explicit. Unverified artifacts are refused before analysis.
No command accepts an arbitrary raw path as analytical input.

Authentication-only, configuration-only and mixed runs are supported through
explicit configuration. Source registration is an operator approval declaration,
not proof of authenticity or a grant of legal authorization.

## 3. Prepare independent validation

`validation prepare` writes a new directory containing:

- `submission.json`: valid empty or cumulative schema-1 submission from the DEV-08 serializer.
- `inventory.json`: namespaced targets, snapshot bindings, supporting record IDs,
  artifact provenance, comparison facts, independent record details, rules/criteria,
  confidence and unresolved states. Raw authentication messages are omitted.
- `README.md` and `complete.json`: completion and human-judgment guidance.

Copy submission.json to a human-owned review file. For each selected comparison,
copy the exact `observation_reference` and `snapshot` from its target and choose
actual primary/independent record IDs from the inventory. A comparison object has:

```json
{
  "comparison_id": "CMP-001",
  "observation_reference": {
    "investigation_id": "YOUR-INVESTIGATION",
    "analysis_run_id": "run1-auth",
    "observation_category": "authentication",
    "observation_id": "OBS-001"
  },
  "snapshot": "COPY_EXACT_TARGET_SNAPSHOT",
  "primary_record_id": "E01-A001-R0001",
  "independent_record_id": "E02-A001-R0001",
  "verification_method": "DESCRIBE_THE_ACTUAL_METHOD",
  "independent": true,
  "independence_rationale": "EXPLAIN_THE_ACTUAL_INDEPENDENCE",
  "tolerance": null,
  "temporal_rationale": null,
  "origin_rationale": null,
  "reuse_rationale": null
}
```

This excerpt is an **incomplete draft**, not a valid final submission: replace
placeholders and verify independence. Null tolerance means the existing exact-time
default; nonzero integer microseconds requires temporal rationale. Expected test
outcomes do not replace independently observed references. Identical preserved
bytes cannot serve as independent corroboration.

Add decisions under `submission.decisions`. Required fields are `validation_id`,
`observation_reference`, `snapshot`, `reviewer_id`, `reviewed_at`, `status`,
`verification_method`, `comparison_ids`, `decision_rationale`, `coverage_rationale`,
`confidence`, `confidence_rationale`, `review_origin`, `discrepancies`, `limitations`,
`significant`, `significance_rationale`, `supersedes`. Use the complete synthetic
`validation-draft.json` for nested structure; its zero bindings deliberately cannot
authorize any decision. Actual reviews must be authored explicitly with
`review_origin: submitted_human`. Do not copy simulated judgments into an actual review.

Statuses are pending/confirmed/rejected/inconclusive. Pending confidence/rationale
must be null. Other decisions require low/medium/high confidence and rationale.
Confirmation requires complete supporting-record coverage, including rule and
control prerequisites. Software comparison compatibility is not a confirmation.
Each discrepancy records description, record_ids, optional resolution and
resolution_record_ids. Unknown/conflicting control assessments remain unresolved.

Submit with `validation submit`. The original file is never edited. Retain all
previous comparison/decision records unchanged when adding a revision; append a
new decision ID with `supersedes` referencing its predecessor. Comparisons cannot
be silently rewritten in a bound run. A new comparison design can use additional
IDs or a new analysis run as appropriate. Inspect effective IDs, retained history,
actual findings and pending/rejected references in subsequent preparations/reports.

## 4. External review, SWOT and academic actions

Use `swot prepare` after validation. By default the latest validation revision is
selected; `--validation-revision R0001` explicitly selects retained history. The
decision inventory supplies context binding, full claim records and `claim_bindings`,
findings, proposals, accepted entries, recommendation bindings and, after priority
submission, `prioritization_binding`. Operators never calculate SHA-256 bindings.

The template's schema-1 `submission` has `context_binding`, `external_reviews`,
`factor_requests`, `classification_reviews`, `conclusions`, `recommendations`,
`prioritization`, `requested_decision`. Start with empty arrays/nulls. All optional
nested fields must still be present. See `decision-draft.json` for complete nested
examples, and the existing DEV-09 guide for eligibility/revision semantics.

1. Submit explicit external publication reviews and factor requests. Review
   existence, fidelity and applicability independently; source origin/URL does not
   verify them. Cite actual related finding IDs and affected asset/service. Conditional
   threats need a stated scenario; current exposure requires verified conditions.
2. Evaluate, inspect proposals, then prepare again into a new directory. No eligible
   proposal is automatically accepted. Unsupported factors retain missing-evidence
   reasons. Add explicit classification reviews with exact proposal bindings and
   all supporting record IDs. Corrected categories require a compatible explicit
   policy and acknowledgment of newly required evidence.
3. Evaluate and prepare again. Copy accepted entry `{entry_id, binding}` references
   into human-authored conclusions and recommendations. Conclusions contain a research
   question reference, statement, evidence references, reviewer and rationale.
4. Recommendations require title/action, accepted-entry references, reviewer confidence,
   qualitative expected impact and rationale, effort and rationale, responsible owner,
   verification date (YYYY-MM-DD), success metric/target/method, prerequisites and
   limitations. They remain drafts until explicit priority review.
5. Evaluate and inspect recommendation bindings. Supply contiguous priority ranks and
   relative-order rationale. Evaluate again to obtain the actual priority binding.
6. Supply a requested owner decision referencing that priority review ID/binding and
   the ranked recommendations. This records a request, not approval or execution.

Keep historical external reviews, factor requests and classification reviews in
each cumulative submission. Explicit superseding reviews preserve their chains.
Conclusions, action drafts and prioritization are versioned as whole retained
submission snapshots; changed accepted entries invalidate dependent references.
Re-evaluation never silently rebases a prior review. Review dispositions include
accepted/rejected/inconclusive; pending proposals remain separate from accepted entries.

## Workspace, reconstruction and recovery

```text
workspace/
  workspace.json
  configuration.json
  evidence/{raw,manifests,reservations,staging}/
  state/acquisitions/R0001/{record.json,complete.json}
  state/runs/run1/{snapshot.json,complete.json}
  state/runs/run1/validation/R0001/{record.json,complete.json}
  state/runs/run1/decision/R0001/R0001/{record.json,complete.json}
  reports/                         # operator-selected preparation/report packages
```

The two decision revision levels are validation revision then decision revision;
`pending` is used before any validation submission. A new validation revision does
not inherit the old revision's SWOT decisions. `status` reports retained revision
IDs and next actions; it does not certify raw bytes. No multi-user synchronization
or identity authentication is provided: use one trusted writer at a time.

Each run snapshots the effective configuration, ordered artifact selections and
engine contract, plus a fingerprint of reconstructed canonical contexts and
preservation provenance. Later commands verify raw bytes, reload manifests, rerun
normalization and both analytical families, reconstruct DEV-08 and DEV-09 contexts,
and compare recorded result bindings. Output-view JSON is never deserialized into
fake analytical objects. Defaults in upstream resource contracts are covered by
the engine/replay contract. No Python executable data, pickle or user class loading.

Editing workspace configuration affects **new** run IDs only. Existing runs use
their saved configuration. Changed criteria, independent evidence, selected artifacts
or namespaces require a new run and new explicit reviews. Do not edit run/revision
files to make old reviews fit: the stored hash detects ordinary edits and replay
detects changed results. Hashes are integrity aids, not cryptographically authenticated
audit records. A trusted user able to replace the whole workspace can replace hashes.

The preserved raw paths remain root-relative. Copying an intact workspace to another
directory permits replay without the original acquisition files. Original approved
source locations remain provenance; reacquisition after moving hosts requires
explicitly reviewing new locations in configuration and using new run IDs. Keep the
original workspace readable for its old provenance. Do not move individual manifests.

Generated packages are staged in `.NAME.incomplete-<random>` sibling directories,
written completely, marked, then renamed. Existing destinations are never replaced.
A failed write retains staging for inspection; absence of a final destination/marker
means failure. Restore access/space and use a new destination. An incomplete revision
directory blocks more writes to that stage; a supervisor must inspect and relocate
that incomplete directory before retrying. Initialization writes workspace metadata
last, so interrupted initialization is not accepted as a valid workspace. Acquisition
may have preserved evidence before history publication failed: inspect manifests and
inventory before explicitly deciding whether to acquire again. Reservations are not reused.

Limits: config 2 MiB; review and retained revision 8 MiB; 24 JSON levels, 250,000 nodes,
20,000 items per container, 16,384 characters per outer JSON string, plus stricter
DEV-08/09 review bounds (20 levels, 200,000 nodes, 4,096 characters/field and 4 MiB
aggregate characters). Parsing is byte-bounded before decoding; shape checks follow
standard-library parsing, whose recursion errors are handled. At most 128 configured
sources/selected artifacts, 100 runs and 1000 revisions per stage; all earlier service
bounds still apply. Inventory discovery is bounded to 4096 filesystem entries and
report aggregation to 16 MiB of retained acquisition history. JSON output is limited
to 64 MiB/file and packages to 128 MiB.
Limits refuse output rather than silently truncate it. Replay costs repeated integrity
reads, normalization and domain verification; no cached output is trusted as evidence.

DEV-11 must test representative authorized Linux evidence and laboratory procedures.
DEV-12 must validate supported platforms/runtimes, installation and final group handoff.
This stage does not collect actual laboratory evidence or certify an academic submission.
