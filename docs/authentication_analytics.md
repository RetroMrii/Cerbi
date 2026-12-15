# Authentication analytics — DEV-06

Cerbi analyzes supplied normalized evidence offline. Its outputs describe patterns
for independent human review; they are not validated findings, attack attributions,
confidence assessments, control assessments, SWOT entries or recommendations.

## Architecture and public API

`cerbi.analytics` contains immutable contracts in `models.py`, native-identity
selection and eligibility in `eligibility.py`, chronological rules in
`authentication.py`, and input validation, summaries and orchestration in
`service.py`. All implementation imports are standard-library or existing Cerbi
modules. No new dependencies, persistence, CLI options, file readers or network
operations are introduced.

```python
from datetime import timedelta
from cerbi.analytics import (
    AuthenticationAnalytics, AuthenticationRuleConfig, AnalyticsLimits,
    analysis_to_dict,
)

analytics = AuthenticationAnalytics(
    config=AuthenticationRuleConfig(
        failure_threshold=5,
        failure_window=timedelta(minutes=10),
        follow_up_window=timedelta(minutes=5),
    ),
    limits=AnalyticsLimits(),
)
result = analytics.analyze(normalization_result_or_batch)
machine_view = analysis_to_dict(result)
```

The public entry point accepts `NormalizationResult` or `NormalizationBatch` from
DEV-05, including records, duplicate relations, issues, failures and unattempted
artifact IDs. It never reparses raw evidence or substitutes collection time for
event time. Pass the complete batch when relations reference other artifacts.
Configuration records, laboratory references and external claims are explicitly
excluded from authentication analysis.

The boundary validates typed tuple collections, unique artifact/record IDs,
record/result provenance, diagnostic provenance and relationship consistency.
`TypeError` or `ValueError` rejects malformed contracts without producing a success
result. `AnalyticsLimitError`, a `ValueError` subclass, refuses the whole operation
when its resource bounds are exceeded. Unexpected programming exceptions propagate.
These in-process objects are not cryptographically authenticated; callers must use
DEV-05's integrity-gated pipeline. Analytics cannot authenticate a manually
constructed normalization result.

## Eligibility and populations

Descriptive summaries retain logical `AuthenticationEvent` records with unknown
optional values. Rules require `EventType.AUTHENTICATION`, known success/failure,
UTC-aware event time, asset, supported service, username and the grouping context
below. Missing username does not erase a descriptive failure. Missing timestamps
remain unknown. Sessions, authorization and unknown event categories never count
as authentication attempts or successful authentication.

Each rule group contains exact source ID, evidence origin, asset, service,
username and source address. Identities are case-sensitive canonical strings;
there is no account alias resolution or cross-account correlation.

| Service | Address policy |
| --- | --- |
| `ssh` | A known IP address is required. |
| `sudo`, `login` | Address may be `None`; a supplied IP address remains part of the group. Local records with and without an address stay separate. |
| Other service | Descriptive summaries only; `unsupported_service` rule exclusion. |

An invalid supplied IP address is excluded from rules, with its reason recorded.
No missing identity is replaced by a fabricated placeholder. Known optional
process IDs and raw message text are not rule prerequisites.

Observed, controlled and synthetic populations remain separate, even under the
same source ID. Synthetic matches are demonstrations, not actual laboratory
findings; controlled evidence is not labelled an attack. External-origin
authentication records are exposed only in raw/excluded metadata counts, with an
explicit limitation. They never contribute to logical activity metrics or rules.
External claims are a separate non-authentication category.

Different registered sources never combine to reach thresholds. Their summaries
must not be summed as a verified count of distinct system events: separately
registered exports can overlap. No cross-source reconciliation is implemented.

## Duplicate and conflict policy

DEV-05 supplies identity relationships scoped by exact source ID, known asset and
native journal cursor. DEV-06 consumes those relationships with a union-find pass.

* A nonconflicting connected identity group contributes one logical record. The
  lexicographically smallest record ID is its representative, independent of
  input ordering. All other record references are retained as duplicates.
* Any conflict edge excludes the **entire connected group**, including the original
  representative and identical duplicates. No representative is selected as true.
  These records contribute neither known success/failure counts nor rule thresholds.
* Records without native identity remain distinct even if all interpreted fields,
  timestamps and messages happen to match.
* Self-links, dangling references, non-authentication endpoints, incompatible native
  identities/origins and identical-duplicate links contradicting canonical content
  reject the operation. Conflict links may connect equal canonical records:
  DEV-05 can detect differences in raw fields that analytics does not interpret.
* Repeated native identities split across disconnected relationship groups also
  reject the operation. Normalize overlapping exports together; do not concatenate
  independent normalization results and silently lose their duplicate context.

Relationships are processed transitively and retained in the result. Relations
within one `normalize_many` call can cross artifact boundaries. There is no
persistent duplicate state and no new raw-content comparison or global database.
Separate analytics calls cannot reconcile one another. Changing upstream batch
composition can change coverage; equivalent analytical input means the same
records, relationships, diagnostics, unattempted IDs and configuration, irrespective
of their ordering. Different upstream relation graphs remain visible as different
provenance even if they represent the same logical events.

## Summary denominators

Each `AuthenticationSummary` is keyed by source, origin, asset (possibly `None`)
and service (possibly `None`). This provides counts by asset/service/origin without
silently merging evidence populations. Non-authentication canonical records are
counted separately as `result.non_authentication_records`.

| Metric | Meaning within that population |
| --- | --- |
| `raw_records` | All supplied canonical `AuthenticationEvent` records, including sessions, unknown categories, duplicates, conflicts and external-origin records. Not original source lines. |
| `logical_records` | Nonexternal records after removing full conflict groups and collapsing reliable duplicates. |
| `authentication_attempts` | Logical records whose event type is exactly authentication, including unknown outcomes and unavailable grouping fields. |
| `known_successes`, `known_failures`, `unknown_outcomes` | Mutually exclusive outcomes among those logical attempts. |
| `session_events` | Logical session-opened and session-closed records. |
| `authorization_events`, `unknown_event_categories` | Their respective logical non-attempt categories. |
| `duplicate_records` | Nonrepresentative records in nonconflicting identity groups. A duplicate inside a conflicting group counts as conflict instead. |
| `conflict_records` | Every raw record in an unresolved conflicting identity group. |
| `external_records` | All raw external-origin authentication-category records; may also appear in duplicate/conflict metadata counts. |
| `rule_eligible_records` | Logical attempts satisfying both rules' shared prerequisites, including successes. |
| `rule_excluded_logical_records` | Logical records minus eligible records; includes sessions, authorization and unknown categories, as well as attempts with missing rule fields. Duplicates/conflicts/external records are counted separately. |
| First/last authentication time | Min/max known timestamps among logical attempts of any outcome, even if some grouping fields are unavailable. `None` if unavailable. |
| `failure_ratio` | Known failures / (known failures + known successes), or `None` for zero denominator. Unknown outcomes and non-attempts are not in its denominator. |

For nonexternal populations, raw = logical + duplicate + conflict. Logical =
attempts + sessions + authorization + unknown categories. The external metadata
metrics overlap and are not additive. Ratios describe processed supplied evidence,
not a measured system-wide authentication failure rate. Do not average ratios
across populations without explicit denominators and coverage review.

## Configuration and deterministic ordering

Defaults are five failures, a ten-minute failure window and a five-minute success
follow-up window. These are provisional engineering/laboratory demonstration
parameters, not authoritative standards, optimized thresholds or final criteria.
The supervisor must approve investigation-specific settings later.

`failure_threshold` is an integer of at least two; booleans are rejected.
Windows are positive `timedelta` objects. This finite-duration type excludes NaN
and infinity; numeric seconds, zero and negative durations are rejected. Effective
parameters are stored in every observation and in the analysis result.

Events are sorted by normalized UTC timestamp, then exact record ID. Groups are
sorted by source, origin value, asset, service, username and address (`None` sorts
before known addresses). Rules use no wall-clock time. A record-ID tie-breaker
is deterministic bookkeeping, never proof of temporal order.

## AUTH-001: concentrated authentication failures, version 1

Within each group, inspect failed attempts in chronological order:

1. Before qualification, maintain a sliding candidate deque. Discard candidates
   older than `failure_window` relative to the current failure. The lower boundary
   is inclusive: exactly ten minutes still fits the default window.
2. When the candidate count first reaches the threshold, start a qualifying episode
   at its earliest candidate. Freeze that start; retain those failures.
3. Extend that episode with every subsequent failure at or before
   `episode_start + failure_window`, inclusive.
4. The first failure beyond this fixed boundary ends the episode and starts the
   search for the next one. End of supplied input also finalizes the episode.
5. Emit one AUTH-001 per qualifying episode with its actual first/last supporting
   failure times, all counted failure IDs and the effective threshold/window.

This policy suppresses overlapping near-identical observations and bounds every
observation's failure span to the configured window. Failures support at most one
AUTH-001. Old below-threshold candidates can expire without an observation. An
episode cannot remain open indefinitely through successive window extensions.
Boundary-crossing overlapping windows that would reuse consumed failures are not
emitted; this is deliberately not an exhaustive enumeration of all rolling matches.

Successes do not reset or split a concentration episode: the rule describes
concentrated failures, not necessarily consecutive failures without successes.
Consequently the final failure count can exceed the initial threshold. An early
success during an episode is not its follow-up success. This tradeoff is important
when reviewing AUTH-002 below.

## AUTH-002: success following concentrated failures, version 1

For each finalized AUTH-001 episode in chronological order, choose the first
unused eligible success in the **same exact group** satisfying:

```text
0 < success_time - last_supporting_failure_time <= follow_up_window
```

The lower bound is strict. Success at the last failure's timestamp is not later,
regardless of record IDs or input order. The upper bound is inclusive: exactly
five minutes qualifies under the default. A session-opened record is not success.
Reliable success duplicates count once; conflicted success identities are excluded.

Each episode emits at most one AUTH-002 and a success can support at most one
episode. Earlier episodes have first choice when follow-up windows overlap;
subsequent episodes may use the next unused eligible success. Equal-time successes
are chosen by exact record ID. Expired or too-early successes do not qualify.
The observation carries the failure count/IDs, success ID, actual elapsed duration,
full evidence interval, effective parameters and related AUTH-001 ID.

AUTH-002 uses the finalized episode's last failure, not the instant at which its
threshold was first reached. A success between initial qualification and a later
failure inside the same episode is deliberately not reported as a follow-up to
that episode. A later success can still qualify. This conservative emission choice
can omit patterns a different methodology would report; it is explicit, tested,
and subject to supervisor review rather than an assertion of absent activity.

## Observations, provenance and machine representation

`SecurityObservation` is frozen and slotted. Its typed fields include observation
ID, rule ID/version, `AuthenticationGroup`, UTC start/end, supporting
`RecordMetadata` tuples, duplicate metadata, failure record IDs,
`AuthenticationRuleConfig`, analytical limitations, optional success ID/elapsed
duration and related observation IDs. Title and description are controlled,
explainable properties. Failure count is derived, avoiding a contradictory counter.

Record metadata retains source/artifact/record IDs, source locator, origin, asset,
service and event time. Observations reference actual supplied canonical records.
The constructor validates reference uniqueness/context, threshold, bounded time
span, evidence intervals and AUTH-002's strict chronology and related-ID shape.
The service establishes actual event membership/outcomes and duplicate links;
the standalone constructor cannot prove a caller's metadata exists on disk.

`supporting_record_ids` names counted representatives and any success.
`duplicate_records` separately retains uncounted duplicate references.
`supporting_artifact_ids` and `supporting_source_ids` include both sets, so a duplicate
artifact is discoverable without inflating the event count. Conflict provenance is
in result-level identity groups and exclusions; it never supports an observation.

IDs `OBS-001`, `OBS-002`, etc. are allocated in deterministic group/episode order,
AUTH-001 followed immediately by its AUTH-002 if present. Their scope is **one
authentication analysis result**. No global persistence or cross-run identity is
claimed. Adding an earlier group can renumber later observations. DEV-07/DEV-10
must retain result namespaces or allocate/map combined IDs while rewriting related
references; separate analysis results may each contain `OBS-001`.

`analysis_to_dict` produces a JSON-compatible nested view of the result, summaries,
exclusions, relationships, diagnostics and observations. Enums become strings,
datetimes become UTC ISO strings, tuples become arrays, and durations become total
seconds. `rule_parameters.failure_window`, `follow_up_window` and
`elapsed_since_last_failure` therefore use seconds in that view. It adds observation
titles/descriptions, failure count, reference ID lists and summary failure ratios.
It does not write files or produce a final report. Python `timedelta` retains exact
microseconds for computation; floating-point serialized seconds can lose subsecond
precision for extremely long nonstandard intervals.

Ordinary observations never contain raw authentication messages. Typed results
preserve original normalization issues/failures; the machine view omits their
free-text messages, retaining categories and provenance. Group usernames, IP
addresses, source locators and asset/service identifiers remain visible. This is
not comprehensive anonymization. Operators must sanitize evidence before collection;
DEV-10 owns final export privacy behavior.

## Completeness and processing status

Results contain summaries, observations, exclusions with controlled reason strings,
identity groups, original duplicate relationships, inherited issues/failures,
unattempted/attempted artifact IDs, input completeness, non-authentication record
count, effective configuration and limitations. They never turn an omitted artifact
into evidence of no activity.

| Status | Meaning |
| --- | --- |
| `complete` | At least one rule-eligible event, complete normalization input, no conflicts or ineligible authentication attempts. Zero observations is a valid outcome. Ordinary session/authorization exclusions do not degrade processing. |
| `partial` | At least one rule-eligible event remains, but normalization was incomplete, conflicts were excluded, or some authentication attempts were ineligible. Independent valid evidence may still produce observations. |
| `insufficient_input` | No rule-eligible events. Includes empty valid input, only non-authentication records, all-conflicted input or wholly unattempted input. Check `input_complete`, diagnostics and exclusions for the distinction. |
| `failed` | Normalization failures and no retained records; no analysis was possible. |

Invalid contract/resource refusal raises an explicit exception instead of returning
any of these result statuses. `input_complete` is the upstream processing claim,
not investigation coverage. All observations inherit result-level limitations,
including unrelated incomplete artifacts conservatively. None of these statuses
is an evidence-confidence score. No matches never means no threats.

## Resources and verification limits

`AnalyticsLimits` defaults: 16 attempted plus unattempted artifacts, 20,000 records
(all canonical categories), 40,000 relationship entries and 40,000 issues/failures
combined. Bounds are configurable positive integers excluding booleans. Exceeding
one refuses the whole operation without analytical truncation.

For N records, R relationships and D diagnostics: approximately
O(N log N + R log R + D log D) time plus union-find O((N + R) alpha(N)), and
O(N + R + D) additional storage. Sorted group scans, sliding deques and monotonic
success pointers avoid all-pairs event comparisons. Each failure supports at most
one observation of each rule; successes support at most one AUTH-002. Output grows
linearly, apart from string sizes and sorting costs. Canonical/raw messages are not
copied into observations. The input already exists in memory; these limits are not
a hard heap cap, field-length cap or CPU deadline. DEV-05 byte/field bounds remain
important for independently constructed or unusually large inputs.

Tests exercise the default 20,000-record capacity, malformed boundaries, temporal
and threshold edges, duplicate/conflict transitivity, cross-artifact actual pipeline
behavior, partial inputs, stable serialization and unchanged raw files/manifests.
Windows/Python 3.14.5 execution is verified. Python 3.12+/Linux compatibility follows
the maintained syntax/library choices but still needs runtime verification there.

## Executed academic demonstrations

Run with the editable environment active:

```text
python -m pytest tests/test_authentication_analytics.py::test_academic_acquisition_to_analytics_demonstrations -v
```

The test registers explicitly synthetic local sources, acquires through DEV-03,
preserves through DEV-04 in temporary storage, normalizes through DEV-05, analyzes,
repeats for deterministic equality and checks fixture/raw/manifest byte equality.
It prints the machine representation and writes a temporary demonstration JSON.
There is no external endpoint, actual Kali collection or permanent analytical store.

| Executed source / artifact | Raw / logical | Activity and outcome |
| --- | --- | --- |
| E9301 / E9301-A001, existing journal fixture | 11 / 8 | 2 known failures, 1 success, 2 sessions, 1 authorization, 2 unknown categories; 3 conflict records excluded; 2 rule-eligible records; no observations; partial. |
| E9302 / E9302-A001, new analytics fixture | 11 / 10 | 7 failures, 1 success, 1 session, 1 authorization; 1 reliable duplicate excluded; 8 rule-eligible records; AUTH-001 and AUTH-002; complete. |

E9301 record IDs are `E9301-A001-R0001`–`R0009`, `R0011`, `R0012`; malformed
line 10 has no record. Five normalization issues remain. R0002 duplicates R0001,
and R0011 conflicts with R0001, so all three are excluded. R0003 is a distinct
failure; R0004 is success; R0007 remains a descriptive sudo failure with unknown
username and cannot enter rules. This fixture is not forced to match.

E9302 IDs are `E9302-A001-R0001`–`R0011`; normalization has no issues. R0002 is
the reliable duplicate of R0001. R0005 and R0006 look identical but lack native
identity and remain distinct. R0008/R0009 form a two-failure, different-account
sequence below threshold. R0010 is session activity; R0011 is authorization.

* `OBS-001` / AUTH-001: source E9302, artifact E9302-A001, synthetic origin,
  SYNTH-ANALYTICS-01 / ssh / demo / 192.0.2.10; failures R0001, R0003, R0004,
  R0005, R0006; `2026-01-01T00:00:00+00:00` through `00:03:00+00:00`.
* `OBS-002` / AUTH-002: the same five failures plus success R0007 at
  `2026-01-01T00:04:00+00:00`, elapsed 60 seconds; related OBS-001. Both retain
  duplicate R0002 as uncounted provenance and the default 5 / 600s / 300s settings.

Fixture SHA-256 values verified during execution:

```text
existing journal: bbf4d903428e43a6f3434accd15fd77b3a32bf7a1a21deb1d73b0646b2f73774
analytics:        c4f24cb1d5cbf2dbbdc3c2783b711618d8e171dee861c921323e892c0e52c882
```

The E9303 integration test additionally acquires three temporary exports from one
registered source: two identical native events and one conflicting version.
`normalize_many` supplies cross-artifact relations; analytics counts the identical
pair once and excludes all three when the conflict is added. These demonstration
IDs are outside reserved academic E01–E07 and are not investigation findings.

## Downstream handoff and known limitations

DEV-07 may add configuration analytics under approved criteria; it must not treat
these provisional authentication thresholds as control-assessment standards.
Reuse provenance concepts where appropriate, without forcing configuration records
into authentication-specific group/metric fields. Use an explicit result namespace
or future combined allocator to prevent observation-ID collisions.

DEV-08 should consume observations together with their result-level exclusions,
relationships, inherited input issues/failures, original normalized records and
preserved evidence. It owns independent corroboration, contradiction resolution,
confirmation/rejection and confidence assessment. Synthetic matches cannot
substitute for laboratory validation.

Limitations include narrow DEV-05 parsing/service coverage, exact-string grouping,
unverified source authenticity/clock accuracy, supplied-relationship duplicate
scope, no cross-source reconciliation, conservative disjoint episodes and
post-final-failure follow-up selection, caller-managed cross-run IDs, in-memory
limits, output privacy and the untested runtime/platform matrix. No downstream
task is implemented by DEV-06.
