# SWOT decision support — DEV-09

Cerbi organizes evidence-backed proposals about the assessed Linux laboratory.
Every accepted SWOT entry requires an explicit classification review. A validated
authentication pattern is not an attack attribution or an automatic weakness.
An unknown control is an evidence gap, not an absent control. An action is a plan,
not an implemented or verified improvement.

Member 3 supplies the substantive academic reasoning: classification rationale,
publication interpretation, applicability, conclusions, actions and priority.
Cerbi checks structured evidence relationships and eligibility. It cannot determine
the truth or adequacy of arbitrary human prose.

## Architecture and public API

`cerbi.decision_support` contains immutable contracts in `models.py`, deterministic
eligibility/review orchestration in `service.py`, and schema-1 input/output views in
`serialization.py`. Standard library only; no new persistence, file readers,
network calls, accounts, dashboards, scoring engine or CLI commands.

```python
from cerbi.decision_support import (
    DecisionSubmission, DecisionSupportService, SystemBoundary,
    decision_submission_from_dict, decision_submission_to_dict,
    decision_support_to_dict, policies_from_dict,
)

service = DecisionSupportService()
context = service.prepare(
    validation_result,  # actual DEV-08 ValidationResult, including unresolved context
    SystemBoundary("investigation-2026", "Linux authentication laboratory",
                   "Explicit authorized investigation boundary",
                   ("LAB-01",), ("ssh", "journald"), False),
    supplied_classification_policies,
    external_evidence=external_normalization,
    publication_artifacts=(),  # optional actual preserved publication metadata
)
empty_document = decision_submission_to_dict(DecisionSubmission(context.binding))
# Populate schema-1 external reviews and factor requests, then evaluate proposals.
submission = decision_submission_from_dict(operator_document)
proposed = service.evaluate(context, submission)
# Submit explicit classification reviews bound to those proposals; evaluate again.
reviewed = service.evaluate(context, submission_with_classification_reviews)
machine_view = decision_support_to_dict(reviewed)
```

`prepare(validation, boundary, policies, *, external_evidence=NormalizationBatch(()),
publication_artifacts=())` verifies the DEV-08 result against its recorded inputs.
It accepts a tuple of `ClassificationPolicy` and actual normalized `ExternalClaim`
records in a result/batch. It does not reinterpret raw authentication/configuration
evidence. Invalid result objects, references or namespace collisions are rejected.
`evaluate(context, DecisionSubmission)` rechecks the immutable context and returns
`DecisionSupportResult`. No input or prior result is modified. Equivalent submitted
collections produce deterministic ordering; no wall-clock value selects a decision.

## Boundary and internal/external factors

`SystemBoundary` explicitly names investigation, assessed system, description,
asset IDs, services and demonstration-only flag. It must match DEV-08's investigation.
The boundary concerns the Linux system, not Cerbi, the team, university or industry.
Software checks asset/service membership; the supervisor owns the meaning and
appropriateness of the supplied boundary description.

| Category | Nature | Eligible basis |
| --- | --- | --- |
| strength | internal positive factor | Confirmed applicable protective control satisfying a reviewed relevant criterion. |
| weakness | internal negative factor | Confirmed applicable control condition not satisfying that criterion. |
| opportunity | external enabling factor | Reviewed relevant external resource/condition, with explicit suitability reasoning. |
| threat | external adverse factor | Reviewed relevant adverse condition, with exposure or explicit conditional context. |

Evidence source location does not determine factor nature. An external publication
does not by itself establish an internal defect. Its external adverse factor and a
separately validated internal condition remain distinct. Internal authentication
findings can accompany an applicable validated control finding, but an AUTH-001 or
AUTH-002 finding alone cannot establish a strength/weakness under V1 policies.

## Explicit classification policy

`ClassificationPolicy` fields:

* `policy_id`, `version`, typed `category`, exact `service`;
* `authority: CriterionAuthority`, `authority_reference`,
  `security_relevance`, `authority_review_rationale`, `authority_reviewed: bool`;
* internal policies require exact `criterion_id` and `criterion_version`;
  external policies require both fields null;
* `requires_active_service`, `requires_exposure`, `limitations`.

Unspecified/unreviewed classification authority produces an ineligible proposal,
never automatic acceptance. A satisfied arbitrary criterion is insufficient without
the explicit supplied security relevance and review assertion. External criterion
interpretation must be documented in authority review rationale. All authority
metadata remains a submitted assertion, not authenticated supervisor approval.

Demonstration criteria or classification policies always yield demonstration-only
entries. Confirming facts never upgrades the policy authority. A production policy
must deliberately establish relevant criterion identity/version and relevance.
No keyword classification, policy expression evaluation or automatic risk score
exists. `policies_from_dict` accepts a strict schema-1 catalogue. The synthetic
policy fixture is an inspectable example, not default production policy.

## Factor requests and eligibility

`FactorRequest(proposal_id, policy_id, finding_ids, classification_rationale,
applicability_context, claim_record_id=None, observation_reference=None,
limitations=())` supplies explicit associations. Finding IDs resolve within the
content-bound DEV-08 result; unavailable references are errors. An unresolved or
rejected observation reference is permitted to explain a gap, but makes that
proposal ineligible. Missing support does not manufacture a factual factor.

For internal requests the service requires matching definite applicable configuration
findings and the category's corresponding outcome: satisfied for strength,
not_satisfied for weakness. Inherited policy, scope, timestamp, origin, independence
and confidence remain attached. Additional behavioral findings cannot substitute
for the required control evidence. Multiple matching findings may support one
proposal; this does not create multiple entries.

## External publication and applicability review

`ExternalClaim` is a structured assertion prepared upstream. Publication reference,
URL syntax, date and publication artifact ID do not establish publication existence
or interpretation. No publication is fetched in DEV-09.

`ExternalClaimReview` separately records:

* `review_id`, `claim_record_id`, `claim_binding(claim)`, nested reviewer assessment;
* `existence` and `fidelity`: reviewer_verified / unverified / unavailable;
* `applicability`: applicable / conditional / not_applicable / unknown / contradictory;
* external `factor_category`, exact affected asset/service and related finding IDs;
* verification method, existence/fidelity/applicability rationales;
* exposure limitations, optional conditional scenario, limitations and supersedes.

Only explicitly reviewer-verified existence **and** fidelity with applicable or
conditional context can support acceptance. A reviewer may assert an offline
publication check without a local publication artifact; Cerbi does not authenticate
that assertion. If the claim explicitly links a publication artifact, absent
metadata creates an evidence gap even when the review asserts verification.
Supplied metadata establishes only available provenance, not fidelity by itself.
Publication dates and limitations remain on the original retained claim.

Related internal findings must resolve to the exact affected asset and service.
Explicit claim metadata must agree with reviewed applicability when present.
Unknown/contradictory/non-applicable reviews remain visible and cannot support an
accepted entry. High confidence is rejected for contradictory applicability.

For remote-authentication policies, set `requires_active_service=True` and
`requires_exposure=True`. Current applicability then requires independently
validated effective `service_active=true` and `remote_exposed=true` within the
selected finding snapshots. Matching same-snapshot/origin validated conditions
are checked even if their finding IDs were omitted by the publication reviewer;
contradictory states remain referenced and block current applicability. Unknown
exposure never becomes current exposure. Other snapshots are not selected as
newer or truer automatically.

Conditional relevance requires an explicit scenario and retains a limitation that
current exposure is not established. It can describe a future exposed SSH service
without claiming that an inactive or unexposed service is currently vulnerable.
The caller owns which prerequisites a policy requires; a generic policy is not
automatically interpreted as remote-authentication policy from free text.

An opportunity identifies the enabling external resource. A proposed implementation
action is recorded later as a recommendation. Threat wording remains potential or
conditional and never states that an attack actually occurred.

## Proposals, manual review and accepted entries

Every `SWOTProposal` starts with `status="proposed"`. It retains exact rule/policy
identity/version, narrow statement, findings/claims/publication review links,
evidence metadata, origin set, confidence, rationale, applicability, eligibility,
missing evidence, demonstration flag and limitations. IDs are caller-supplied
within this investigation/context. Ineligible proposals are retained for review.

`SWOTReviewDecision` requires review ID, proposal ID and content binding, nested
reviewer assessment, disposition (accepted/rejected/inconclusive), category for
acceptance, rationale and supporting record IDs. An inconclusive review must list
missing evidence/review work. Accepted reviews must acknowledge every supporting
record of the accepted classification. A review cannot fabricate evidence IDs.

Category correction requires `corrected_policy_id` and reruns eligibility against
that explicit alternative policy. Internal/external nature cannot change. For
example, a mistakenly requested strength with a validated criterion mismatch can
be corrected to weakness under a reviewed weakness policy. The original proposal
remains unchanged. The accepted entry retains the corrected policy and statement.

Publication and classification reviews use immutable nonbranching supersession
chains, unique review IDs and nondecreasing aware timestamps, following DEV-08.
Earlier reviews remain; effective IDs are explicit. Unsupported confirmation,
branching revisions, stale bindings and dangling references fail with ValueError.

Only explicit eligible acceptance creates `SWOTEntry`: category-specific S-001,
W-001, O-001 or T-001, proposal/review/policy links, evidence, rationale, confidence,
limitations and investigation namespace. Allocation follows sorted proposal IDs
within the effective category, including pending positions; gaps are intentional.
Use `entry_reference(entry)` to retain both ID and binding. Changing an acceptance
invalidates old conclusion/recommendation links even if an entry ID is reused.

Duplicate internal factors using the same asset/service/control within one category
are rejected, including requests based on different historical snapshots. External
duplicate claim-ID/publication combinations within one category are rejected.
Category corrections are checked again for duplicate accepted factors. This is a
conservative structural check, not natural-language deduplication of paraphrases.

## Confidence and origin separation

Confidence remains low/medium/high from explicit reviewer assessment. Accepted
confidence cannot exceed the lowest supporting finding/publication-review or SWOT
review confidence. Conclusions and recommendations inherit a similar ceiling.
This ordinal ceiling is not a numerical security score, probability or severity.

Evidence metadata retains every origin, including legitimate observed/controlled
internal evidence with reviewed external publications. Any synthetic support,
simulated validation/publication/classification review, demo criterion/policy or
demo boundary makes the derived entry demonstration-only. Human-submitted labels
do not erase synthetic evidence. Conclusions, actions and priority reviews propagate
the same distinction. Submitted reviewer IDs are not identity authentication.

## Completeness and evidence gaps

Each quadrant summary reports proposed, accepted, rejected, inconclusive, pending,
actual accepted and additional actual entries needed for a target of two. Proposal
and rejection counts refer to original proposal categories; accepted counts refer
to the reviewed category, so a correction can move counts between quadrants.

Evidence gaps retain unsupported factor reasons, required reviews, unresolved or
rejected validation references, unresolved external applicability and quadrant
shortfalls. Corrected proposals retain their original gaps for history; inspect
the accepted entry for the effective classification. Missing monitoring evidence
must remain a request for evidence, never an inferred lack of monitoring.
Pending proposals and synthetic entries never count as actual accepted factors.

## Human-authored research conclusions

`ResearchConclusion` fields: conclusion ID, research question reference, statement,
finding IDs, accepted entry references, nested reviewer assessment, rationale and
limitations. At least one actual eligible finding/accepted entry must support it.
Finding evidence must belong to the assessed asset/service boundary; entry links
must match current bindings. Rejected/pending proposals cannot support conclusions.

The output retains the exact submitted text, derived evidence metadata, inherited
confidence ceiling, demonstration flag and limitations. The author must ensure
that its language remains within the evidence. Cerbi does not generate substantive
conclusions or semantically prove arbitrary prose. Fewer than three actual supported
conclusions remains academically incomplete.

## Recommendations, impact, effort and success criteria

`SecurityRecommendation` is a human-authored draft with:

* positive `REC-001` style ID, title, specific action description;
* one or more current accepted entry references and nested reviewer assessment;
* expected risk impact low/medium/high and impact rationale;
* implementation effort low/medium/high and effort rationale;
* responsible owner, date-only verification date;
* success metric, explicit target/acceptance condition, verification method;
* prerequisites and limitations.

The entry chain preserves findings, claims, sources and artifacts. No automatic
action catalogue or remediation is implemented. Expected impact is a qualitative
forecast and must explain the specific anticipated benefit. Effort rationale must
state assumptions. Neither is derived from failure counts or SWOT category.
Confidence remains evidence-related and separate from impact/effort.

Success criteria describe what will be measured later, not an observed result.
For example: independently reobserve an effective control matching approved policy,
while checking documented prerequisites. A required date has no invented time of
day. The service does not claim the target was reached or enforce a wall-clock
deadline. Exact duplicate actions with the same support and success criterion
cannot inflate action counts merely by changing their IDs/titles.

## Reviewed priority and requested owner decision

Initially every action is `draft`, priority null. `PrioritizationReview` supplies
review ID, nested reviewer assessment, `PriorityAssignment` records and relative
order rationale. Each assignment names recommendation ID/binding, positive priority
and rationale. Priorities must be distinct and contiguous from one; selected
recommendation IDs must be unique. Unselected actions remain drafts.

The output becomes `reviewed` for explicitly assigned actions and is ordered by
priority, then unranked ID. Rationale must explain how expected impact, effort,
confidence and prerequisites informed the ordering. There is no weighted formula
or autonomous best-control selection. Prioritization is one immutable snapshot;
resubmitting a changed snapshot requires retaining prior outputs externally.
It does not use a persistent action-revision ledger.

`RequestedDecision` contains decision ID/statement, requested-from role, recommendation
IDs, exact prioritization review ID and `prioritization_binding(review)`, rationale,
expected outcome, verification plan and nested reviewer assessment. It must include
the highest-priority reviewed action. Missing/stale/nonreviewed recommendations
are rejected. `decision_status` is always `requested`; no granted-approval field
or implementation result is inferred. Retain actual owner approval separately in
the future authorized workflow.

## Academic readiness

`AcademicReadiness` checks distinct significant actual validations within the
assessed boundary, two actual accepted factors per quadrant, three actual supported
conclusions, two actual reviewed/prioritized actions and an actual owner request.
All accepted entries already require manual classification reviews and all actions
require owner/date/success fields by construction.

Missing deliverables are reported individually. Documented quadrant gaps support
honest incomplete investigations but do not mark the full two-per-quadrant target
complete. Repeated validation revisions/reanalysis do not inflate distinct findings.
The Boolean is a conservative structural completion check, not academic approval,
fact authentication or proof that three differently worded conclusions are distinct
scientific contributions. The supervisor must review overlap and substance.

A synthetic engineering demonstration always remains incomplete for actual
investigation purposes. `processing_status="processed"` means the request executed,
not that the research is finished or an action succeeded.

## Machine-readable operator contracts

All submitted records are frozen/slotted dataclasses with strict runtime boundaries.
The schema envelope is:

```json
{
  "schema_version": 1,
  "submission": {
    "context_binding": "<64 lowercase hexadecimal characters from prepare>",
    "external_reviews": [],
    "factor_requests": [],
    "classification_reviews": [],
    "conclusions": [],
    "recommendations": [],
    "prioritization": null,
    "requested_decision": null
  }
}
```

The placeholder must be replaced by the actual binding. Generate an exact initial
template with `decision_submission_to_dict(DecisionSubmission(context.binding))`.
All fields of nested dataclasses, including optional null/default values, are
required in decoded dictionaries. Unknown fields, wrong types, unsupported versions
and categorical strings are rejected; no pickle, executable expressions or class
names are accepted. Dates/timestamps are ISO strings; timestamps must be aware and
are retained in UTC. References are checked during `evaluate`.

Nested reviewer shape is always: reviewer_id, reviewed_at, review_origin
(`simulated` or `submitted_human`), confidence, confidence_rationale. Entry references
have entry_id/binding. Priority assignments have recommendation_id,
recommendation_binding, priority, rationale. Exact input fields for each record are
listed in the sections above; `decision_submission_to_dict` supplies the canonical
wire form and `decision_submission_from_dict` round-trips it without semantic loss.

The policy catalogue uses the same schema envelope with `submission` holding an
array of the complete policy field dictionaries. No policies are loaded by default.

`decision_support_to_dict(result)` exports boundary, binding, policies, claims and
publication reviews, namespaced finding references, original proposals, classification
history/effective IDs, accepted entries, gaps, conclusions, recommendations,
prioritization, requested decision and readiness. It is an output view, not a full
upstream result reconstruction format. Original validation context stays available
in the typed result without duplicating raw evidence in ordinary output.

DEV-10 owns file input/output, strict JSON decoding (including duplicate-key policy),
CLI review submission, orchestration, tables and report files. This stage supplies
dict contracts and performs no final report generation.

## Resources, privacy and trust assumptions

Evidence/findings are indexed by stable IDs; same-snapshot findings have a separate
lookup. Bounds: 100 policies, 128 publication artifact metadata objects, 2,000 claims,
2,000 external reviews, 2,000 proposals, 5,000 SWOT reviews, 100 conclusions and
100 recommendations/priority assignments. Aggregate proposal/review input-reference
visits and emitted proposal evidence visits are capped at 100,000. Existing DEV-08
and normalization bounds also apply. Excess inputs fail, never silently truncate.

Strict decoded documents share DEV-08 limits: 200,000 nodes, depth 20, 20,000 elements
per array, 4,096 characters per field and 4 MiB string characters. Limits are not
precise heap/CPU or encoded-file quotas. Revalidating upstream results adds bounded
analytical work. Direct constructors remain trusted in-process interfaces; output
objects are not security tokens. Some shared helpers couple DEV-09 to DEV-08 contracts;
joint regression testing is required when those helpers change.

Raw internal messages, configuration free-text context and preserved filesystem
paths are omitted from the ordinary output. Claims, reviewer prose, asset/account
metadata, locators and relevant assessment conditions remain sensitive. No complete
anonymization, encryption, identity authentication or signed audit trail is claimed.
Caller must preserve immutable snapshots and protect output access.

## Executed complete synthetic source-to-SWOT example

The automated example uses actual acquisition, preservation, SHA-256 verification,
normalization, authentication/configuration analytics and DEV-08 review. E9511–E9514
are the validation demonstration sources; E9611 is the explicitly fabricated external
publication fixture. No academic E01–E07 source IDs or actual laboratory evidence
are used. Raw fixture/preserved bytes remain unchanged.

Investigation `SYNTH-PIPELINE`; run IDs `synthetic-auth-run` and
`synthetic-control-run`. Validation produced F-002 (AUTH-002 / OBS-002 / VAL-001),
F-004 (OBS-CFG-002 / VAL-002) and F-006 (OBS-CFG-004 / VAL-003). The configuration
findings include independent verification of their target values and all three
applicability prerequisites. The authentication finding coexists in the result but
does not automatically become a weakness.

| Example | Generated proposal/review/entry | Actual behavior |
| --- | --- | --- |
| A internal strength | PROP-001 / SWREV-001 / S-001 | F-004 satisfied demonstration password criterion, explicit simulated acceptance. |
| B internal weakness | PROP-002 / SWREV-002 / W-001 | F-006 not_satisfied criterion, explicit simulated acceptance; no exploitability claim. |
| C external opportunity | PROP-003 / EXT-001 / SWREV-003 / O-001 | E9611-A001-R0001, SYNTHETIC-GUIDANCE-CLAIM; fabricated publication fidelity/applicability review. |
| D external threat | PROP-004 / EXT-002 / SWREV-004 / T-001 | E9611-A001-R0002, SYNTHETIC-ADVERSE-CLAIM; conditional future exposure, not current attack. |
| E unsupported | PROP-005 / SWREV-005 | Conflicting OBS-CFG-003 remains inconclusive; no accepted entry. |
| F decisions | CON-001–003, REC-001–002, PRIORITY-001, DECISION-001 | Explicit simulated text, review and requested owner approval only. |

Source/artifact IDs: E9511/E9511-A001, E9512/E9512-A001, E9513/E9513-A001,
E9514/E9514-A001, E9611/E9611-A001. F-004 links E9513 records R0005–R0008 and
E9514 R0001–R0004. F-006 links E9513 R0009–R0012 and E9514 R0005–R0008.
External proposals also retain the related internal F-006 references.

REC-001 requests authorization for a trial of the applicable alternative-authentication
setting on the synthetic password-enabled asset. Expected impact high, effort medium,
confidence medium, priority 1. Success target is an independently verified effective
password_authentication=false with service intent/alternative approval retained.
REC-002 requests a controlled applicability exercise for the hypothetical external
guidance. Expected impact medium, effort low, confidence medium, priority 2. Success
requires a reviewed exercise meeting its approved acceptance conditions.
Both name SIMULATED-LAB-OWNER and verification date 2027-01-15. Relative rationale
places foundational control verification before the dependent exercise, without a score.
DECISION-001 requests approval for REC-001; its status remains requested.

There is one demonstration entry per quadrant, not two actual entries. All reviewers,
publications, policies, conclusions and decisions are explicitly synthetic/simulated.
Actual significant validations, conclusions, prioritized actions and owner request
counts are zero; actual_investigation_ready is false. Missing evidence/review work
is reported rather than manufactured. Unit tests also exercise submitted/controlled
enum branches using fictional constructed data; these are not actual human activity.

## Handoff and remaining limitations

DEV-08 and DEV-09 provide the typed and dict interfaces described here for DEV-10.
No CLI integration, report files, real investigation, owner approval, remediation,
Kali change or release was implemented. V1 intentionally has no automatic prose
analysis, source authenticity verification, broad behavioral-to-weakness inference,
global semantic deduplication or persistent collaborative history. Real policy
approval, external publication checking and academic interpretation remain human
responsibilities. Runtime verification used Windows/Python 3.14.5; Python 3.12
grammar compatibility is distinct from outstanding Linux/Python 3.12 runtime tests.
