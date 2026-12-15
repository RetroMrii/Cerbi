# Configuration analytics — DEV-07

CTRL-001 compares submitted configuration facts with explicitly supplied criteria.
An assessment is an analytical observation for later independent review. Satisfied
does not mean universally secure; not satisfied does not establish exploitability;
unknown does not mean a control is absent; conflicting does not establish tampering.
No severity, confidence, compliance percentage, SWOT label or recommendation is produced.

## Architecture and API

`criteria.py` owns typed criteria and comparisons. `configuration.py` indexes
evidence, evaluates applicability and assesses snapshots. `configuration_models.py`
holds specialized configuration observations and their machine view. These modules
extend `cerbi.analytics`, reusing DEV-06's `AnalysisStatus`, `AnalyticsLimits`,
`AnalyticsLimitError`, normalization-context admission and relationship validation.
Existing authentication rules, models, IDs and machine output are unchanged.

```python
from cerbi.analytics import (
    AssessmentTarget, ConfigurationAnalytics, demonstration_criteria,
    configuration_to_dict,
)
from cerbi.models import EvidenceOrigin

# Explicit opt-in: demonstration criteria are never selected automatically.
analytics = ConfigurationAnalytics(demonstration_criteria())
result = analytics.analyze(
    normalization_result_or_batch,
    targets=(AssessmentTarget("SYNTH-LAB-01", "ssh", EvidenceOrigin.SYNTHETIC),),
)
machine_view = configuration_to_dict(result)
```

`ConfigurationAnalytics(criteria: tuple[ControlCriterion, ...], *, limits=None)`
requires an explicit tuple; an empty tuple retains all configuration records as
unassessed. `analyze(NormalizationResult | NormalizationBatch, *, targets=None,
reference_time=None)` accepts the DEV-05 context, not raw paths or arbitrary event
lists. No raw parsing, downloading, file verification or persistence is performed.
DEV-05 remains responsible for integrity-gated normalization.

If targets is omitted, discover exact nonexternal asset/service/origin combinations
from configuration records with both asset and service known. Explicit targets allow
requesting assessments of missing controls or absent evidence. Records outside the
requested targets remain unassessed. For a supplied criterion without any matching
service target, return one unknown assessment with `target=None`; do not invent an
asset or origin. `requested_targets` in the result contains the effective chosen
targets, whether explicit or discovered. An empty explicit tuple establishes no
known targets, rather than silently discovering them.

Wrong types, duplicate criterion IDs/targets, inconsistent record provenance and
invalid relationship context reject with TypeError/ValueError. Resource refusal
uses AnalyticsLimitError, without a partial result or silent truncation. Unexpected
programming exceptions propagate. Valid unrelated evidence can still be assessed
when upstream artifacts have reported operational failures.

## Criterion contract and authority

`ControlCriterion` is frozen and slotted, with:

* Stable criterion_id (uppercase hyphenated identifier, e.g. DEMO-SSH-UNUSED),
  positive string criterion_version (e.g. 1 or 1.2), lowercase snake_case control_id,
  service, title, description and rationale.
* A known scalar expected_value; comparison_operator; nonempty tuple of acceptable
  ValueScope members; ordered tuple of applicability conditions.
* CriterionAuthority, optional authority_reference, require_timestamp (default True),
  optional max_evidence_age and explicit limitations.

Criterion IDs must be unique within a request, including across versions. Scope
lists must be unique and cannot include UNKNOWN: unavailable scope cannot be
promoted into a known configured/effective/reported fact. Applicability is limited
to eight distinct prerequisite controls, without a self-prerequisite.

| Authority | Meaning |
| --- | --- |
| demonstration | Synthetic example policy; not an approved investigation requirement. |
| supervisor | Submitted supervisor policy; a reference identifying that policy is required. This metadata is not independently authenticated. |
| external | A submitted external-policy assertion, with a required reference. The reference and its interpretation remain unverified. No publication is fetched. |
| unspecified | Unavailable authority: return unknown, even if expected_value was populated. No policy is invented. |

No NIST/CIS/CISA criterion, citation or compliance certification is inferred.
Production criteria must be supplied by the supervisor under the later methodology.

## Comparisons and unknown values

Version 1 supports `ComparisonOperator.EQUALS` only. Equality is sufficient for the
initial boolean, string and exact numeric demonstration conditions. There is no
expression evaluator, membership language or implicit hardening-string interpretation.

Expected values must be nonblank strings, bools, ints or finite floats. None,
containers and nonfinite numbers are rejected. Observed and expected types must
match exactly: False is different from integer zero, True from integer one, and
integer one from floating-point one. String equality is case-sensitive. No strings
are coerced into booleans or numbers. A mismatch of types is unknown, not a failed
criterion comparison. Explicit zero and False remain known values.

None is unavailable evidence. Known plus unknown values in one comparable group
remain unknown rather than ignoring the unknown report. Valid contradictory values
take precedence over a coexisting unknown. Invalid source values that DEV-05 could
not normalize remain visible through inherited issues, not invented control records.

Existing DEV-05 converts blank/whitespace configuration values to unknown and its
canonical model rejects blank strings. DEV-07 cannot recover an explicit meaningful
empty-string state from that contract, and no supported demonstration control uses
one. Empty expected strings are rejected. Extending that distinction requires a
separately reviewed normalization contract change; existing fixtures are not rewritten.

## Applicability before satisfaction

`ApplicabilityCondition(control_id, expected_value,
acceptable_scopes=(ValueScope.EFFECTIVE,))` is an exact-value prerequisite using
the same asset, service, origin and exact observation timestamp as the assessment.
Multiple conditions are an explicit AND; no condition is a dependency on another
criterion result. An empty condition tuple means the caller explicitly supplied an
unconditional criterion within its service context.

Conditions inspect normalized controls; free-text context is retained but never
parsed into policy intent. Installation does not establish activity, activity does
not establish exposure, and inactivity does not establish intent to leave a service
unused. Explicit `service_intended` and `alternative_authentication_approved`
reported controls carry submitted policy context in the demonstration, not inferred
system facts.

Each `ApplicabilityEvaluation` retains its condition, outcome, supporting record IDs
and controlled reason. Relevant observed values and scopes are available in the
result's central configuration-record ledger and machine view. Applicability
outcomes are applicable, not_applicable, unknown and conflicting.

Conservative conjunction precedence: conflicting → unknown → not_applicable →
applicable. Thus one false prerequisite does not hide another missing or conflicting
prerequisite. All conditions must be known/nonconflicting before false applicability
is established. Missing data is never proof of non-applicability.

Within a prerequisite's acceptable scope, contradictory known values are conflicting.
Different acceptable scopes are evaluated separately. If configured and effective
scope evaluations disagree, applicability is unknown (`different_scope_conditions`),
not a direct same-scope contradiction. Evidence of insufficient scopes remains
referenced and is not promoted. Reported prerequisites are eligible only when the
condition explicitly accepts REPORTED, and remain submitted assertions.

## CTRL-001 outcomes and precedence

For each criterion, exact target and snapshot/scope:

1. Gather the control and applicability evidence at that snapshot; retain references.
2. Evaluate applicability independently.
3. Missing assessment context or external target → unknown. Unspecified policy
   authority → unknown, while retaining independently computed applicability details.
4. Conflicting applicability → conflicting; unknown applicability → unknown;
   established false applicability → not_applicable. The main value is not scored
   when the criterion does not apply, including when that value is missing.
5. For applicable criteria, missing control → unknown; insufficient scope → unknown.
6. Within eligible scope, contradictory known values of the expected type →
   conflicting. Otherwise unknown value or incompatible type → unknown.
7. Enforce required time and optional freshness. Missing/stale/future time → unknown.
8. Exact typed equality gives satisfied; known unequal value gives not_satisfied.

Conflicts among eligible known states remain conflicting even when timestamps are
unknown or stale; the time limitations are preserved. They are not asserted to be
simultaneous verified contradictions when time is unavailable. Contradictions in
an ineligible main scope cannot establish an effective-state criterion outcome.

Every assessment exposes observed values, actual scope, expected condition through
its criterion, reason_code, deterministic reasoning, applicability evaluations,
evidence references and limitations. No preferred source or true version is selected.

## Temporal policy, scopes and grouping

Build indexed snapshots by exact asset, service, origin, control, UTC timestamp and
ValueScope. Multiple sources can contribute to the same snapshot, retaining all
source/artifact/record IDs. Source independence is not assumed. External-origin
configuration records remain unassessed; authentication events, laboratory references
and external claims are never internal configuration facts.

Assess each distinct timestamp and actual main-control scope separately. Snapshot
times are the union of timestamps present for the assessed control and its prerequisite
controls in that target. A prerequisite-only timestamp can therefore produce a
missing-control assessment. A completely missing control/context gets a None-time
assessment, not a fabricated collection timestamp.

Historical differences at distinct known times are retained as separate assessments,
not automatic conflicts. Unknown-time records occupy a separate unordered group.
Disagreeing known states there remain unresolved conflicts, with explicit inability
to order them. The component does not select a latest record as current truth.
No evidence is carried forward, borrowed across timestamps, or matched using a
default tolerance. Configured/effective states at the same time remain separate
assessments; a difference is not automatically a direct contradiction.

Exact-time grouping is a conservative snapshot convention, not proof that clocks,
collection methods or context descriptions are comparable. Operators must supply
coherent snapshot evidence; independently sampled prerequisites may produce unknown
assessments. Raw context descriptions remain in the typed ledger for review but
are not used as executable conditions or exposed in the ordinary machine view.

`require_timestamp=True` is the criterion default. A criterion may explicitly allow
unknown time, retaining an unordered-state limitation. No default expiry exists.
For freshness, set a positive finite `max_evidence_age` timedelta and supply an
aware `reference_time` to analyze. Missing reference time rejects the request.
Evidence age equal to the maximum is eligible; older evidence is unknown. Evidence
later than an explicitly supplied reference time is unknown, even without an age
limit. Reference times normalize to UTC; no host wall-clock time is used. Freshness
also applies to prerequisite evidence at the same timestamp.

## Specialized observations and DEV-06 integration

`ConfigurationAssessment` is a frozen/slotted specialized CTRL-001 observation.
It holds assessment_id, criterion, optional target, observation_timestamp, actual
value_scope, observed_values, outcome, applicability_outcome/evaluations,
control_record_ids, supporting_records, reason_code, reasoning, limitations and
rule ID/version. Supporting RecordMetadata validates source/artifact/record
relationships and retains locators; actual membership/values come from the service.

`ConfigurationAnalysisResult.assessments` and its `observations` property refer to
the same tuple. No second copy of each observation is generated. Canonical configuration
records are retained once in `configuration_records`; assessments reuse metadata
and stable references. The criterion object is immutable and reused, rather than
creating a generic policy metadata container per record.

IDs are `CFG-001`, `CFG-002`, etc., with observation IDs `OBS-CFG-001`, etc.
Allocation order: criterion ID, target asset/service/origin, UTC timestamp (unknown
last), scope value. IDs are local to one result, and adding evidence can renumber
them. They do not collide with unchanged authentication IDs `OBS-001`, etc. across
one authentication/configuration result pair. `observation_identity(value)` returns
an explicit typed category and local observation ID for either a DEV-06
SecurityObservation or ConfigurationAssessment; downstream callers must additionally
retain a run/result namespace when combining multiple results of the same family.

Categories are authentication and configuration_assessment. DEV-08 must consume
the appropriate typed observation plus its containing result and actual evidence;
it need not infer type from free text. The authentication model is not expanded
with irrelevant configuration fields, and its public behavior is unchanged.

## Result, summaries and incomplete inputs

The result contains assessments, per-origin summaries, unassessed_records,
the central configuration_records ledger, applied_criteria, effective requested_targets,
reference_time, inherited issues/failures, original duplicate relationships,
attempted/unattempted artifact IDs, input completeness, non-configuration record
count, processing status and limitations.

Unassessed records retain metadata/control ID and an explicit reason: no supplied
criterion, applicability-only without a criterion for that control, missing asset
or service, external configuration excluded, or outside requested targets. Their
original values/context remain in the typed ledger; no policy is invented.

Summaries are separated by evidence origin. An origin of None denotes an unbound
assessment target, not an inferred source population.

| Metric | Denominator / meaning |
| --- | --- |
| normalized_records | All supplied canonical configuration records of that origin, including unassessed records. |
| supplied_criteria | Request-wide criterion count, repeated for context in each summary; do not sum it across origins. |
| assessments | Generated criterion × target × timestamp × actual scope assessments, including all five outcomes; not unique controls or complete investigation coverage. |
| distinct_assessed_controls | Distinct control_id strings among generated assessments in this origin, not asset-control pairs. |
| satisfied / not_satisfied / unknown / not_applicable / conflicting | A partition of generated assessments by outcome. |
| unassessed_records | Configuration records not directly assessed as a target control; includes applicability-only evidence even when referenced by an assessment. |
| missing_control_assessments | Assessments with no target-control record references, including a not-applicable assessment proven by prerequisites alone. Does not mean the control is absent. |
| insufficient_scope_assessments | Assessments having control records in a scope outside the criterion's acceptable scopes, even if applicability prevented comparison. |

No aggregate security/compliance score or satisfaction ratio is produced. Repeated
matching evidence does not multiply assessment counts or establish corroboration.

Statuses reuse DEV-06's AnalysisStatus:

* complete: at least one non-unknown outcome, complete upstream processing, and no
  unknown/conflicting assessments or missing-grouping records.
* partial: meaningful assessment output exists, but upstream input is incomplete,
  some assessments are unknown/conflicting, or records lack grouping context.
* insufficient_input: no assessments or all assessments unknown, including valid
  empty input and no supplied policy. Inspect input_complete/reasons to distinguish.
* failed: upstream artifact failures with no retained configuration records.

Conflicting outcomes count as meaningful conflict detection but always produce
partial processing. Not-applicable is a completed applicability assessment.
Unassessed unrelated controls alone do not degrade otherwise complete processing.
Incomplete-input limitations reach every assessment conservatively. Operational
failures remain separate from assessment outcomes. No completeness status measures
confidence or establishes complete evidence coverage.

## Machine view, privacy and resource limits

`configuration_to_dict(result)` is JSON-compatible and deterministic. Enums become
values, times become UTC ISO strings and durations become seconds. The catalogue
appears once in applied_criteria; assessment entries reference exact criterion
ID/version and carry explicit observation IDs/category. Supporting control and
applicability values/scopes remain accessible in the central record ledger.

The view omits free-text record context and inherited diagnostic message text.
Unrelated unassessed values are omitted from that view; typed results retain them.
Assessed values, criterion text/references, host/service identifiers and locators can
still be sensitive. This is not comprehensive anonymization. Sanitize evidence and
criteria before use; DEV-10 owns final report privacy/export behavior. No machine
view is automatically written to disk by analytics.

`ConfigurationLimits` reuses AnalyticsLimits defaults: 16 artifacts (including
unattempted), 20,000 canonical records, 40,000 relations, 40,000 issues/failures.
Additional defaults: 64 criteria, 256 distinct targets, 20,000 generated assessments
and 100,000 evidence visits. Each retrieved control/prerequisite record is charged,
including ineligible scopes and repeated use across assessments. Both discovered
input targets and explicit target lists are bounded. All limits reject whole
operations explicitly; no partial result is returned after exhaustion.

Let N be records, C criteria, T targets, K generated snapshots, V charged evidence
visits, R relationships and D diagnostics. Indexing is O(N); sorting is bounded by
O(N log N + R log R + D log D + C log C + T log T). Indexed control/snapshot lookup
avoids all-pairs comparisons across unrelated controls. Candidate-key enumeration
depends on requested criteria/prerequisites (at most eight per criterion), with
evaluation O(K + V) apart from sorting small value/reference groups. Worst-case
repeated support can multiply with criterion count, so V and K have explicit caps.
Memory is O(N + R + D + K + V), excluding arbitrary string size and encoding copies.
These are count bounds, not hard heap/CPU/field-length limits. DEV-05's byte/field
bounds and operator sizing remain important. The 20,000-record input capacity was
executed in tests.

## Demonstration catalogue and executed examples

`demonstration_criteria()` returns three explicitly demonstration-authority policies,
all version 1, all exact equality, all requiring known timestamps, with no expiry:

| Criterion | Expected target | Applicability |
| --- | --- | --- |
| DEMO-SSH-UNUSED | ssh service_active equals False, EFFECTIVE | service_intended equals False, REPORTED |
| DEMO-SSH-PASSWORD | ssh password_authentication equals False, EFFECTIVE | service_active equals True, EFFECTIVE; service_intended and alternative_authentication_approved equal True, REPORTED |
| DEMO-JOURNAL-PERSISTENCE | journald journal_persistence equals True, EFFECTIVE | Explicitly unconditional within the supplied journald context |

The existing `journal_persistence` identifier is preserved. New prerequisite names
represent explicit submitted intent/approval statements. Journal persistence does
not establish monitoring coverage. These policies are not universally required or
sufficient security controls and are never automatically applied.

Executed actual pipeline test:

```text
python -m pytest tests/test_configuration_analytics.py::test_academic_acquisition_to_configuration_demonstrations -v
```

It registers synthetic local sources, acquires, preserves to temporary roots,
normalizes, assesses and verifies deterministic equality and unchanged fixture,
raw and manifest bytes. It emits actual machine output and a temporary demonstration
JSON, without creating a persistent analytics store or collecting real evidence.

| Source / artifact | Actual result |
| --- | --- |
| E9401 / E9401-A001, existing synthetic_lab_report.json | One record R0001: LAB-01 / ssh / service_active=False, unknown scope and time; UnknownTimestamp issue retained. Three unknown assessments (including an unbound journald target); insufficient_input. |
| E9402 / E9402-A001, new synthetic_configuration_analytics.csv | Twenty records R0001–R0020, no normalization issues; eleven assessments: 3 satisfied, 1 not_satisfied, 2 unknown, 4 not_applicable, 1 conflicting; partial. Eight prerequisite-only records remain unassessed as target controls. |
| E9403 / E9403-A001, existing synthetic_auth_configuration.csv | Four records R0001–R0004; UnknownValue issue retained. Three unknown assessments; configured password state is not promoted to effective; retry_limit=0 remains unassessed; insufficient_input. |

E9402 assessments all use timestamp `2026-02-01T00:00:00+00:00`, synthetic origin
and effective target scope. All record suffixes below refer to E9402-A001:

| ID (observation ID is OBS- plus this ID) | Criterion / asset | Outcome | Target records; full support |
| --- | --- | --- | --- |
| CFG-001 | JOURNAL-PERSISTENCE / SYNTH-JOURNAL | satisfied | R0020; R0020 |
| CFG-002 | SSH-PASSWORD / SYNTH-ACTIVE | satisfied | R0008; R0005–R0008 |
| CFG-003 | SSH-PASSWORD / SYNTH-CONFLICT | conflicting | R0016/R0017 (False/True); R0013–R0017 |
| CFG-004 | SSH-PASSWORD / SYNTH-PASSWORD-ENABLED | not_satisfied | R0012 (True vs expected False); R0009–R0012 |
| CFG-005 | SSH-PASSWORD / SYNTH-UNKNOWN-APPLICABILITY | unknown | R0019; R0018/R0019; intent/alternative approval missing |
| CFG-006 | SSH-PASSWORD / SYNTH-UNUSED | not_applicable | R0004; R0001–R0004 |
| CFG-007 | SSH-UNUSED / SYNTH-ACTIVE | not_applicable | R0005; R0005/R0006 |
| CFG-008 | SSH-UNUSED / SYNTH-CONFLICT | not_applicable | R0013; R0013/R0014 |
| CFG-009 | SSH-UNUSED / SYNTH-PASSWORD-ENABLED | not_applicable | R0009; R0009/R0010 |
| CFG-010 | SSH-UNUSED / SYNTH-UNKNOWN-APPLICABILITY | unknown | R0018; R0018; intended operation unknown |
| CFG-011 | SSH-UNUSED / SYNTH-UNUSED | satisfied | R0001 (False); R0001/R0002 |

Criterion names in this compact table have the `DEMO-` prefix. Each assessment
retains the exact full criterion definition and supporting metadata/locators.
Satisfied/not-satisfied/conflicting/unknown/not-applicable examples are demonstrations,
not validated laboratory strengths, weaknesses or recommendations. Source IDs are
outside the reserved academic E01–E07 register.

An additional E9404 pipeline test supplies an invalid synthetic timestamp; DEV-05's
issue and None timestamp reach CTRL-001 unchanged, yielding unknown instead of
substituting artifact collection time.

## Limitations and DEV-08 handoff

Only exact scalar equality, one-level conjunction prerequisites and exact-time
snapshots are supported. No cross-service applicability, time tolerance, carry-forward,
automatic source preference, arbitrary expressions or inferred policy is implemented.
Unknown-time assessments cannot establish chronology. DEV-05's narrow schemas,
unknown/blank handling and provenance trust assumptions remain.

Windows/Python 3.14.5 tests were executed. Python 3.12 grammar compatibility is checked
separately; actual Linux/Python 3.12 execution remains unverified. No external
publication or actual Kali configuration was consulted.

DEV-08 must consume SecurityObservation with AuthenticationAnalysisResult for AUTH
rules, and ConfigurationAssessment with ConfigurationAnalysisResult for CTRL-001.
Retain category/local ID plus run namespace, criterion authority/version/parameters,
applicability evidence, scopes/times, all unresolved states, inherited input issues
and preserved artifacts. DEV-08 owns independent validation, contradiction resolution,
confidence and validated findings. No DEV-08 functionality is included here.
