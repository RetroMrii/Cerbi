"""Bounded validation preparation, explicit review ledger and finding derivation."""

from collections import Counter, defaultdict
from datetime import UTC, datetime

from cerbi.analytics import (
    ApplicabilityOutcome, AssessmentOutcome, AuthenticationAnalytics,
    AuthenticationAnalysisResult, ConfigurationAnalytics, ConfigurationAssessment,
    CriterionAuthority, SecurityObservation, observation_identity,
)
from cerbi.analytics.models import AnalyticsLimits
from cerbi.analytics.service import _input_context
from cerbi.models import EvidenceArtifact, EvidenceOrigin, validate_timestamp
from cerbi.normalization import (
    AuthenticationEvent, ConfigurationObservation, LaboratoryReference,
    NormalizationBatch, NormalizationResult, ProcessingStatus,
)

from .comparison import compare_pair
from .models import (
    AnalysisRun, ComparisonOutcome, Confidence, ObservationReference, ReviewOrigin,
    ReviewSubmission, ReviewTarget, ValidatedFinding, ValidationContext,
    ValidationDecision, ValidationResult, ValidationStatus, ValidationSummary,
    content_binding, identifier, items,
)


LIMITATIONS = (
    "Reviewer identities, independence and resolutions are submitted assertions, not authenticated facts.",
    "Comparison compatibility does not establish factual truth, source reliability or synchronized clocks.",
    "Findings retain the analytical proposition; they do not establish attack, compromise or exploitability.",
)


def reference_key(ref: ObservationReference) -> tuple[str, ...]:
    return ref.investigation_id, ref.analysis_run_id, ref.observation_category.value, ref.observation_id


def effective_history(decisions: tuple, target_key, identity_key) -> tuple[tuple, dict]:
    """Validate one immutable, nonbranching chain per target, independent of input order."""
    by_id = {}
    for d in decisions:
        did = identity_key(d)
        if did in by_id:
            raise ValueError("duplicate review identity")
        by_id[did] = d
    successor = {}
    roots = {}
    for d in decisions:
        target = target_key(d)
        if d.supersedes is None:
            if target in roots:
                raise ValueError("simultaneous effective reviews require explicit supersession")
            roots[target] = d
        else:
            previous = by_id.get(d.supersedes)
            if previous is None or target_key(previous) != target or d.supersedes in successor:
                raise ValueError("invalid or branching supersession")
            if d.reviewed_at < previous.reviewed_at:
                raise ValueError("revision predates its predecessor")
            successor[d.supersedes] = d
    ordered, effective = [], {}
    for key in sorted(roots, key=str):
        d = roots[key]
        while True:
            ordered.append(d)
            if identity_key(d) not in successor:
                effective[key] = d
                break
            d = successor[identity_key(d)]
            if d in ordered:
                raise ValueError("cyclic review history")
    if len(ordered) != len(decisions):
        raise ValueError("review history has no valid root")
    return tuple(ordered), effective


class ValidationService:
    """Offline reviewer assistance. No file reads, network calls or automatic decisions."""

    def prepare(self, investigation_id: str, runs: tuple[AnalysisRun, ...], *,
                independent_evidence: NormalizationResult | NormalizationBatch,
                artifacts: tuple[EvidenceArtifact, ...],
                interval: tuple[datetime, datetime] | None = None) -> ValidationContext:
        identifier(investigation_id)
        items(runs, AnalysisRun, maximum=8)
        items(artifacts, EvidenceArtifact, maximum=128)
        if len({r.analysis_run_id for r in runs}) != len(runs):
            raise ValueError("analysis run identifiers must be unique")
        if interval is not None:
            if type(interval) is not tuple or len(interval) != 2:
                raise TypeError("interval must contain two aware datetimes")
            for stamp in interval:
                validate_timestamp(stamp)
            interval = tuple(stamp.astimezone(UTC) for stamp in interval)
            if interval[0] > interval[1]:
                raise ValueError("invalid investigation interval")
        independent = _input_context(independent_evidence, AnalyticsLimits())
        records, batches, limitations = {}, [], list(LIMITATIONS)
        runs = tuple(sorted(runs, key=lambda r: r.analysis_run_id))
        total = 0
        for run in runs:
            batch = _input_context(run.evidence, AnalyticsLimits())
            total += sum(len(r.records) for r in batch.results)
            if total > 40000:
                raise ValueError("validation exceeds 40000 run-record visits")
            # Recompute from canonical records, not raw files, to reject forged or
            # mismatched result/record contexts and dangling related observations.
            a = run.analysis
            if isinstance(a, AuthenticationAnalysisResult):
                actual = AuthenticationAnalytics(config=a.rule_configuration).analyze(batch)
                limitations.extend(a.analytical_limitations)
            else:
                actual = ConfigurationAnalytics(a.applied_criteria).analyze(
                    batch, targets=a.requested_targets, reference_time=a.reference_time)
                limitations.extend(a.limitations)
            if actual != a:
                raise ValueError("analysis result does not match its supplied normalized context")
            batches.append(batch)
        batches.append(independent)
        for batch in batches:
            for result in batch.results:
                if result.issues or result.failures:
                    limitations.append(f"Upstream normalization diagnostics retained for {result.artifact_id}.")
                for record in result.records:
                    rid = record.meta.record_id
                    if rid in records and content_binding(records[rid]) != content_binding(record):
                        raise ValueError("same record ID has different canonical content")
                    records[rid] = record
            if batch.not_attempted:
                limitations.append("Upstream evidence includes unattempted artifacts.")
        if len(records) > 20000:
            raise ValueError("validation exceeds 20000 distinct records")
        artifact_index = {a.artifact_id: a for a in artifacts}
        expected = {r.artifact_id for b in batches for r in b.results}
        if len(artifact_index) != len(artifacts) or set(artifact_index) != expected:
            raise ValueError("artifact metadata must exactly cover attempted normalized artifacts")
        # Canonical context binding includes all evidence, policies and diagnostics;
        # altered reanalysis or corroboration cannot silently reuse old reviews.
        artifacts = tuple(sorted(artifacts, key=lambda a: a.artifact_id))
        snapshot = content_binding((investigation_id, runs, independent, artifacts, interval))
        targets = []
        for run in runs:
            observations = run.analysis.observations
            for observation in observations:
                category, oid = observation_identity(observation)
                ref = ObservationReference(investigation_id, run.analysis_run_id, category, oid)
                related = tuple(ObservationReference(investigation_id, run.analysis_run_id, category, rid)
                                for rid in getattr(observation, "related_observation_ids", ()))
                local_limits = (observation.analytical_limitations if isinstance(observation, SecurityObservation)
                                else observation.limitations)
                targets.append(ReviewTarget(ref, snapshot, observation, related, tuple(dict.fromkeys((*limitations, *local_limits)))))
        if len(targets) > 2000:
            raise ValueError("validation exceeds 2000 review targets")
        complete = all(b.processing_status is ProcessingStatus.COMPLETE for b in batches)
        return ValidationContext(investigation_id, runs, independent, artifacts,
                                 tuple(sorted(targets, key=lambda t: reference_key(t.reference))),
                                 tuple(records[r] for r in sorted(records)), interval,
                                 tuple(dict.fromkeys(limitations)), complete)

    def review(self, context: ValidationContext, submission: ReviewSubmission = ReviewSubmission()) -> ValidationResult:
        if not isinstance(context, ValidationContext) or not isinstance(submission, ReviewSubmission):
            raise TypeError("typed validation context and submission required")
        # Contexts are immutable carriers, not authority tokens; reject hand-edited
        # contexts using the same deterministic preparation boundary.
        if context != self.prepare(context.investigation_id, context.runs,
                                   independent_evidence=context.independent_evidence,
                                   artifacts=context.artifacts, interval=context.interval):
            raise ValueError("validation context was altered")
        targets = {t.reference: t for t in context.review_targets}
        records = {r.meta.record_id: r for r in context.records}
        artifacts = {a.artifact_id: a for a in context.artifacts}
        selections = {}
        uses = defaultdict(set)
        reference_signatures = {}
        for s in submission.comparisons:
            if s.comparison_id in selections:
                raise ValueError("duplicate comparison identity")
            target = targets.get(s.observation_reference)
            if target is None or s.snapshot != target.snapshot:
                raise ValueError("comparison targets an absent or changed observation")
            if s.primary_record_id not in target.primary_record_ids or s.independent_record_id not in records:
                raise ValueError("comparison evidence references do not resolve")
            if s.independent_record_id in target.primary_record_ids:
                raise ValueError("primary evidence cannot corroborate itself")
            r = records[s.independent_record_id]
            if not isinstance(r, (LaboratoryReference, ConfigurationObservation)):
                raise ValueError("unsupported independent evidence category")
            if isinstance(r, LaboratoryReference):
                # Detect duplicate reference exports across artifact/source names.
                sig = content_binding((r.reference_id, r.meta.asset_id, r.meta.service,
                                       r.meta.timestamp, r.username, r.outcome, r.basis, r.meta.origin))
                reference_signatures[s.comparison_id] = sig
                uses[sig].add(s.primary_record_id)
            selections[s.comparison_id] = s
        comparisons = tuple(compare_pair(s, records[s.primary_record_id], records[s.independent_record_id], artifacts, context,
                            ambiguous=(s.comparison_id in reference_signatures and
                                       len(uses[reference_signatures[s.comparison_id]]) > 1 and not s.reuse_rationale))
                            for s in sorted(selections.values(), key=lambda s: s.comparison_id))
        by_comparison = {c.selection.comparison_id: c for c in comparisons}
        comparisons_by_target = defaultdict(list)
        for c in comparisons:
            comparisons_by_target[c.selection.observation_reference].append(c)
        history, effective = effective_history(submission.decisions, lambda d: d.observation_reference, lambda d: d.validation_id)
        for decision in history:
            target = targets.get(decision.observation_reference)
            if target is None or decision.snapshot != target.snapshot:
                raise ValueError("review targets an absent or changed observation")
            chosen = []
            for cid in decision.comparison_ids:
                c = by_comparison.get(cid)
                if c is None or c.selection.observation_reference != target.reference:
                    raise ValueError("review comparison reference differs from its target")
                chosen.append(c)
            for discrepancy in decision.discrepancies:
                if not set(discrepancy.record_ids + discrepancy.resolution_record_ids) <= records.keys():
                    raise ValueError("discrepancy contains unavailable evidence")
            unresolved = any(d.resolution is None for d in decision.discrepancies)
            negative = [c for c in chosen if not c.independent_support]
            for c in negative:
                pair = {c.selection.primary_record_id, c.selection.independent_record_id}
                if not any(pair <= set(d.record_ids) and d.resolution is not None for d in decision.discrepancies):
                    unresolved = True
            if decision.confidence is Confidence.HIGH and unresolved:
                raise ValueError("high confidence cannot hide unresolved discrepancies")
            if decision.status is ValidationStatus.CONFIRMED:
                covered = {c.selection.primary_record_id for c in chosen if c.independent_support}
                if not target.primary_record_ids or covered != set(target.primary_record_ids):
                    raise ValueError("confirmation requires independent coverage of the complete proposition")
                if unresolved:
                    raise ValueError("confirmation requires explicit supported discrepancy resolutions")
                good_evidence = {c.selection.independent_record_id for c in chosen if c.independent_support}
                if any(d.resolution is not None and not set(d.resolution_record_ids) & good_evidence for d in decision.discrepancies):
                    raise ValueError("resolution must cite compatible corroborating evidence")
                o = target.observation
                if isinstance(o, ConfigurationAssessment) and (
                    o.outcome not in (AssessmentOutcome.SATISFIED, AssessmentOutcome.NOT_SATISFIED)
                    or o.applicability_outcome is not ApplicabilityOutcome.APPLICABLE
                ):
                    raise ValueError("unresolved or non-applicable assessment cannot establish a control finding")
        # An effective review must acknowledge every submitted comparison for its
        # target, including contradictory comparisons retained from earlier reviews.
        for ref, d in effective.items():
            all_ids = {c.selection.comparison_id for c in comparisons_by_target[ref]}
            if set(d.comparison_ids) != all_ids:
                raise ValueError("effective review must retain all selected comparisons for its target")
        findings, unresolved_refs, rejected = [], [], []
        counts = Counter()
        insufficient_count = 0
        unresolved_count = 0
        for index, target in enumerate(context.review_targets, 1):
            d = effective.get(target.reference)
            status = d.status if d else ValidationStatus.PENDING
            counts[status] += 1
            cs = comparisons_by_target[target.reference]
            covered = {c.selection.primary_record_id for c in cs if c.independent_support}
            if not target.primary_record_ids or covered != set(target.primary_record_ids):
                insufficient_count += 1
            if d:
                unresolved_count += sum(x.resolution is None for x in d.discrepancies)
            unresolved_count += sum(not c.independent_support and (d is None or not any(
                {c.selection.primary_record_id, c.selection.independent_record_id} <= set(x.record_ids)
                and x.resolution is not None for x in d.discrepancies)) for c in cs)
            if status in (ValidationStatus.PENDING, ValidationStatus.INCONCLUSIVE):
                unresolved_refs.append(target.reference)
            elif status is ValidationStatus.REJECTED:
                rejected.append(target.reference)
            elif status is ValidationStatus.CONFIRMED:
                o = target.observation
                independent_ids = tuple(sorted({c.selection.independent_record_id for c in cs if c.selection.independent}))
                evidence_ids = set(target.primary_record_ids) | {c.selection.independent_record_id for c in cs}
                for discrepancy in d.discrepancies:
                    evidence_ids.update(discrepancy.record_ids + discrepancy.resolution_record_ids)
                statement = (o.description.removesuffix(" This analytical observation requires independent human validation.") if isinstance(o, SecurityObservation) else
                             f"Control {o.criterion.control_id} was assessed {o.outcome.value} against "
                             f"{o.criterion.criterion_id} version {o.criterion.criterion_version} in the documented scope and snapshot.")
                demo = (target.origin is EvidenceOrigin.SYNTHETIC or d.review_origin is ReviewOrigin.SIMULATED or
                        any(records[r].meta.origin is EvidenceOrigin.SYNTHETIC for r in evidence_ids) or
                        isinstance(o, ConfigurationAssessment) and o.criterion.authority is CriterionAuthority.DEMONSTRATION)
                findings.append(ValidatedFinding(f"F-{index:03d}", target, d.validation_id, statement,
                    tuple(records[r].meta for r in sorted(evidence_ids)), independent_ids, d.confidence,
                    d.confidence_rationale, d.verification_method, d.review_origin, demo, d.significant,
                    tuple(dict.fromkeys((*target.limitations, *d.limitations,
                                        "Finding generated from an explicit submitted review; no independent identity authentication.")))))
        # Reanalysis of the same proposition does not inflate academic counts.
        actual_keys = {content_binding((f.target.observation, f.target.primary_record_ids)) for f in findings
                       if f.significant and not f.demonstration_only}
        summary = ValidationSummary(len(targets), counts[ValidationStatus.PENDING], counts[ValidationStatus.CONFIRMED],
            counts[ValidationStatus.REJECTED], counts[ValidationStatus.INCONCLUSIVE], len(findings), unresolved_count,
            insufficient_count, len(actual_keys), len(actual_keys) >= 2,
            tuple(sorted(Counter(f.evidence_origin.value for f in findings).items())),
            tuple((o.value, sum(c.outcome is o for c in comparisons)) for o in ComparisonOutcome))
        return ValidationResult(context, comparisons, history,
            tuple(effective[t.reference].validation_id for t in context.review_targets if t.reference in effective),
            tuple(findings), tuple(unresolved_refs), tuple(rejected), summary)

    def verify_result(self, result: ValidationResult) -> None:
        """Revalidate a typed result before downstream use; not an authenticity claim."""
        if not isinstance(result, ValidationResult):
            raise TypeError("ValidationResult required")
        expected = self.review(result.context, ReviewSubmission(tuple(c.selection for c in result.comparisons), result.review_decisions))
        if expected != result:
            raise ValueError("validation result differs from its recorded inputs")
