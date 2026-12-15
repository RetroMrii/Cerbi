"""Run snapshots and replay through the existing acquisition and analytical services."""

from dataclasses import dataclass
from pathlib import Path

from cerbi.acquisition import AcquisitionService
from cerbi.analytics import AuthenticationAnalytics, ConfigurationAnalytics
from cerbi.decision_support import (DecisionSubmission, DecisionSupportService, claim_binding,
    decision_submission_from_dict, decision_submission_to_dict, decision_support_to_dict, prioritization_binding)
from cerbi.models import EvidenceArtifact, utc_now
from cerbi.normalization import NormalizationBatch, NormalizationService, NormalizationSpec, record_to_dict
from cerbi.preservation import IntegrityStatus, PreservationError
from cerbi.validation import (AnalysisRun, ReviewSubmission, ValidationService, submission_from_dict,
    submission_to_dict, validation_to_dict)
from cerbi.validation.models import ValidationContext, content_binding, plain
from .configuration import InvestigationConfig, configuration_from_dict
from .files import MAX_INPUT_BYTES, OperatorError, exact, json_bytes, publish, read_json, safe_path, sealed, unseal
from .workspace import ENGINE_CONTRACT, Workspace, append, bundles, check_marker, name, revision


def domain(category: str, code: int, action):
    """Attribute expected domain input rejections; programming defects propagate."""
    try:
        return action()
    except (ValueError, TypeError, OverflowError) as error:
        message = str(error)
        if code == 9 and any(word in message.lower() for word in ("snapshot", "binding", "different investigation")):
            raise OperatorError("StaleBinding", message + "; prepare a fresh context and review it explicitly", 9) from None
        if "limit" in message.lower() or "exceeds" in message.lower():
            raise OperatorError("ResourceLimit", message, 11) from None
        raise OperatorError(category, message, code) from None


@dataclass(frozen=True, slots=True)
class ReconstructedRun:
    run_id: str
    snapshot: dict
    config: InvestigationConfig
    validation_context: ValidationContext
    external: NormalizationBatch
    publications: tuple[EvidenceArtifact, ...]
    normalization: dict
    fingerprint: str


class Investigation:
    def __init__(self, root: str | Path, *, max_review_bytes: int = MAX_INPUT_BYTES):
        if type(max_review_bytes) is not int or not 1 <= max_review_bytes <= MAX_INPUT_BYTES:
            raise OperatorError("ResourceLimit", "max_review_bytes must be between 1 and 8388608", 11)
        self.max_review_bytes = max_review_bytes
        self.workspace = Workspace(root)

    def acquire(self, source_ids: list[str]) -> dict:
        ws = self.workspace
        if not source_ids or len(source_ids) > 128 or len(set(source_ids)) != len(source_ids):
            raise OperatorError("InvalidSelection", "Select 1..128 unique approved source IDs", 3)
        registry = ws.config.registry()
        if not set(source_ids) <= set(registry.source_ids):
            raise OperatorError("UnapprovedSource", "Every selected source must have approved=true in configuration", 3)
        # Detect unfinished history before performing any new external side effect.
        bundles(ws.root / "state/acquisitions")
        store = ws.store(writing=True)
        outcome = {"requested_source_ids": source_ids, "started_at": utc_now().isoformat(),
            "artifacts": [], "acquisition_failures": [], "preservation_failures": [], "not_attempted": [],
            "acquisition_limits": plain(ws.config.acquisition_limits)}
        acquisition = AcquisitionService(registry, limits=ws.config.acquisition_limits)
        for source_id in source_ids:
            batch = acquisition.acquire(source_id)
            saved = store.preserve_batch(batch)
            outcome["artifacts"].extend(plain(saved.artifacts))
            outcome["acquisition_failures"].extend(plain(saved.acquisition_failures))
            outcome["preservation_failures"].extend(plain(saved.failures))
            outcome["not_attempted"].extend({"source_id": source_id, "acquired_index": i} for i in saved.not_attempted_indices)
        outcome["revision"] = append(ws.root / "state/acquisitions", outcome)
        return outcome

    def inventory(self, selected: list[str] | None = None) -> dict:
        store = self.workspace.store()
        # Bound discovery before upstream collection materializes its inventory.
        pending, entries = [store.root / folder for folder in ("raw", "manifests", "reservations", "staging")], 0
        while pending:
            directory = pending.pop()
            for item in directory.iterdir():
                entries += 1
                if entries > 4096:
                    raise OperatorError("ResourceLimit", "Evidence inventory exceeds 4096 filesystem entries", 11)
                safe_path(item)
                if item.is_dir():
                    pending.append(item)
        discovery = store.discover()
        ids = selected if selected is not None else [r.artifact.artifact_id for r in discovery.records]
        if len(ids) > 128 or len(set(ids)) != len(ids):
            raise OperatorError("ResourceLimit", "Inventory selection requires at most 128 unique artifact IDs", 11)
        entries = []
        for artifact_id in ids:
            verified = domain("InvalidSelection", 3, lambda: store.verify(artifact_id))
            entry = {"artifact_id": artifact_id, "integrity": plain(verified), "record": None}
            try:
                entry["record"] = plain(store.load(artifact_id))
            except PreservationError:
                pass
            entries.append(entry)
        return {"evidence": entries, "discovery_issues": plain(discovery.issues),
                "integrity_is_authenticity": False}

    def analyze(self, run_id: str, *, primary: list[str], independent: list[str], external: list[str], publications: list[str]) -> ReconstructedRun:
        ws = self.workspace
        path = ws.run_path(run_id)
        if path.exists():
            raise OperatorError("RunExists", "Use replay for this run or select a new run ID", 4)
        if len(list((ws.root / "state/runs").iterdir())) >= 100:
            raise OperatorError("ResourceLimit", "At most 100 analysis runs per workspace", 11)
        snapshot = {"engine_contract": ENGINE_CONTRACT, "run_id": name(run_id),
            "configuration": ws.config.document(), "selection": {"primary": primary, "independent": independent,
                "external": external, "publications": publications}}
        reconstructed = self._build(snapshot)
        snapshot["replay_fingerprint"] = reconstructed.fingerprint
        publish(path, {"snapshot.json": json_bytes(sealed(snapshot))})
        return reconstructed

    def _build(self, snapshot: dict) -> ReconstructedRun:
        ws = self.workspace
        config = domain("InvalidConfiguration", 3, lambda: configuration_from_dict(snapshot["configuration"], ws.root))
        if config.investigation_id != ws.investigation_id or snapshot["engine_contract"] != ENGINE_CONTRACT:
            raise OperatorError("StaleSnapshot", "Run namespace or engine contract changed", 9)
        run_id = name(snapshot["run_id"])
        selection = exact(snapshot["selection"], {"primary", "independent", "external", "publications"}, "selection")
        if any(type(v) is not list or any(type(x) is not str for x in v) for v in selection.values()):
            raise OperatorError("InvalidSelection", "Artifact selections must be arrays of IDs", 3)
        ids = [aid for role in ("primary", "independent", "external", "publications") for aid in selection[role]]
        if not selection["primary"] or len(ids) > 128 or len(set(ids)) != len(ids):
            raise OperatorError("InvalidSelection", "Select primary evidence and at most 128 distinct artifacts across all roles", 3)
        if not config.authentication and not config.criteria:
            raise OperatorError("InsufficientAnalyticalInput", "Configure authentication rules or control criteria", 8)
        store, artifacts, records = ws.store(), {}, {}
        sources = {s.source.source_id: s for s in config.sources}
        for aid in ids:
            verified = domain("InvalidSelection", 3, lambda: store.verify(aid))
            if verified.status is not IntegrityStatus.VERIFIED:
                raise OperatorError("IntegrityFailure", f"{aid}: {verified.status.value}: {verified.message}", 7)
            preserved = store.load(aid)
            configured = sources.get(preserved.source.source_id)
            if configured is None or configured.source != preserved.source:
                raise OperatorError("SourceMismatch", f"{aid}: preserved source differs from configured definition", 9)
            artifacts[aid], records[aid] = preserved.artifact, preserved
        normalizer = NormalizationService(store)
        groups = {}
        for role in ("primary", "independent", "external"):
            specs = []
            for aid in selection[role]:
                definition = sources[artifacts[aid].source_id]
                if definition.source_schema is None:
                    raise OperatorError("MissingSchema", f"{aid}: no configured normalization schema", 3)
                specs.append(NormalizationSpec(aid, definition.source_schema, definition.input_format))
            groups[role] = domain("NormalizationFailure", 8, lambda: normalizer.normalize_many(specs))
        runs = []
        primary = groups["primary"]
        if config.authentication:
            analysis = domain("AnalyticalFailure", 8, lambda: AuthenticationAnalytics(config=config.authentication).analyze(primary))
            runs.append(AnalysisRun(run_id + "-auth", analysis, primary))
        if config.criteria:
            analysis = domain("AnalyticalFailure", 8, lambda: ConfigurationAnalytics(config.criteria).analyze(
                primary, targets=config.targets or None, reference_time=config.reference_time))
            runs.append(AnalysisRun(run_id + "-control", analysis, primary))
        attempted = {r.artifact_id for role in ("primary", "independent") for r in groups[role].results}
        context = domain("ValidationContextFailure", 8, lambda: ValidationService().prepare(config.investigation_id,
            tuple(runs), independent_evidence=groups["independent"], artifacts=tuple(artifacts[aid] for aid in sorted(attempted)), interval=config.interval))
        publications = tuple(artifacts[aid] for aid in selection["publications"])
        fingerprint = content_binding((context, groups["external"], publications, tuple(records[aid] for aid in ids)))
        diagnostics = {role: {"processing_status": batch.processing_status.value, "not_attempted": list(batch.not_attempted),
            "artifacts": [{"artifact_id": r.artifact_id, "record_count": len(r.records), "input_bytes": r.input_bytes,
                "issues": plain(r.issues), "failures": plain(r.failures), "duplicates": plain(r.duplicates)} for r in batch.results]} for role, batch in groups.items()}
        return ReconstructedRun(run_id, snapshot, config, context, groups["external"], publications, diagnostics, fingerprint)

    def replay(self, run_id: str) -> ReconstructedRun:
        path = self.workspace.run_path(run_id)
        if not (path / "complete.json").is_file():
            raise OperatorError("MissingRun", "Run missing or incomplete; use analyze with a new run ID", 4)
        check_marker(path, "snapshot.json")
        snapshot = unseal(path / "snapshot.json")
        domain("InvalidSnapshot", 4, lambda: exact(snapshot, {"engine_contract", "run_id", "configuration", "selection", "replay_fingerprint"}, "snapshot"))
        if snapshot["run_id"] != run_id:
            raise OperatorError("StaleSnapshot", "Run directory and snapshot identity differ", 9)
        result = self._build(snapshot)
        if result.fingerprint != snapshot["replay_fingerprint"]:
            raise OperatorError("StaleSnapshot", "Evidence metadata or engine results changed; create a new run and review", 9)
        return result

    def validation(self, run: ReconstructedRun, selected: str | None = None):
        rev, saved = revision(self.workspace.run_path(run.run_id) / "validation", selected)
        if saved is not None:
            domain("InvalidWorkspace", 4, lambda: exact(saved, {"submission", "previous_revision", "result_binding"}, "validation revision"))
        sub = ReviewSubmission() if saved is None else domain("InvalidReview", 9, lambda: submission_from_dict(saved["submission"]))
        result = domain("InvalidReview", 9, lambda: ValidationService().review(run.validation_context, sub))
        if saved is not None and content_binding(result) != saved["result_binding"]:
            raise OperatorError("StaleBinding", "Stored validation no longer reproduces; review a new run", 9)
        return rev, result

    def validation_submit(self, run: ReconstructedRun, document: Path) -> dict:
        data = read_json(document, max_bytes=self.max_review_bytes)
        sub = domain("InvalidReview", 9, lambda: submission_from_dict(data))
        previous_rev, previous = self.validation(run)
        self._retain(plain(ReviewSubmission(previous.comparisons and tuple(c.selection for c in previous.comparisons) or (), previous.review_decisions)),
                     plain(sub), ("comparisons", "decisions"))
        result = domain("InvalidReview", 9, lambda: ValidationService().review(run.validation_context, sub))
        rev = append(self.workspace.run_path(run.run_id) / "validation", {"submission": data,
            "previous_revision": previous_rev, "result_binding": content_binding(result)})
        return {"revision": rev, "validation": validation_to_dict(result)}

    @staticmethod
    def _retain(previous: dict, submitted: dict, fields: tuple[str, ...]) -> None:
        for field in fields:
            for record in previous[field]:
                if record not in submitted[field]:
                    raise OperatorError("ReviewHistoryChanged", f"{field}: retain every previous record unchanged; append a superseding review", 9)

    def decision(self, run: ReconstructedRun, validation_revision: str | None = None, selected: str | None = None):
        vrev, validation = self.validation(run, validation_revision)
        context = domain("InvalidDecisionContext", 9, lambda: DecisionSupportService().prepare(validation,
            run.config.boundary, run.config.classification_policies, external_evidence=run.external, publication_artifacts=run.publications))
        directory = self.workspace.run_path(run.run_id) / "decision" / (vrev or "pending")
        rev, saved = revision(directory, selected)
        if saved is not None:
            domain("InvalidWorkspace", 4, lambda: exact(saved, {"submission", "previous_revision", "result_binding"}, "decision revision"))
        sub = DecisionSubmission(context.binding) if saved is None else domain("InvalidDecision", 9, lambda: decision_submission_from_dict(saved["submission"]))
        result = domain("InvalidDecision", 9, lambda: DecisionSupportService().evaluate(context, sub))
        if saved is not None and content_binding(result) != saved["result_binding"]:
            raise OperatorError("StaleBinding", "Stored decision no longer reproduces", 9)
        return vrev, rev, result

    def decision_submit(self, run: ReconstructedRun, document: Path, validation_revision: str | None = None) -> dict:
        vrev, previous_rev, previous = self.decision(run, validation_revision)
        data = read_json(document, max_bytes=self.max_review_bytes)
        sub = domain("InvalidDecision", 9, lambda: decision_submission_from_dict(data))
        self._retain(plain(previous.submission), plain(sub), ("external_reviews", "factor_requests", "classification_reviews"))
        result = domain("InvalidDecision", 9, lambda: DecisionSupportService().evaluate(previous.context, sub))
        rev = append(self.workspace.run_path(run.run_id) / "decision" / (vrev or "pending"), {
            "submission": data, "previous_revision": previous_rev, "result_binding": content_binding(result)})
        return {"validation_revision": vrev, "revision": rev, "decision_support": decision_support_to_dict(result),
                "prioritization_binding": prioritization_binding(sub.prioritization) if sub.prioritization else None}

    def prepare(self, run: ReconstructedRun, stage: str, output: Path, validation_revision: str | None = None) -> dict:
        if stage == "validation":
            rev, result = self.validation(run, validation_revision)
            template = submission_to_dict(ReviewSubmission(tuple(c.selection for c in result.comparisons), result.review_decisions))
            inventory = validation_to_dict(result)
            inventory["record_details"] = [record_to_dict(r) for r in run.validation_context.records]
        else:
            vrev, rev, result = self.decision(run, validation_revision)
            template = decision_submission_to_dict(result.submission)
            inventory = decision_support_to_dict(result)
            inventory["validation_revision"] = vrev
            inventory["claim_bindings"] = {c.meta.record_id: claim_binding(c) for c in result.context.claims}
            inventory["prioritization_binding"] = prioritization_binding(result.submission.prioritization) if result.submission.prioritization else None
        # Local review inventories intentionally retain identifiers and comparison facts.
        from cerbi.reporting.export import privacy
        publish(self.workspace.output(output), {"submission.json": json_bytes(template),
            "inventory.json": json_bytes(privacy(inventory, detailed=True)),
            "README.md": ("# Local review preparation\n\nEdit a copy of submission.json. It is a valid empty/cumulative submission, not approval.\n"
                "Inventory contains exact bindings. Human judgment is required for independence, decisions, confidence, "
                "publication review, classification, conclusions, actions and priorities. Retain historical reviews.\n"
                "See docs/investigation_workflow.md and the synthetic JSON examples. These files may be sensitive.\n").encode()})
        return {"stage": stage, "revision": rev, "files": ["submission.json", "inventory.json", "README.md", "complete.json"]}

    def status(self) -> dict:
        ws = self.workspace
        run_dirs = sorted((ws.root / "state/runs").iterdir())
        if len(run_dirs) > 100:
            raise OperatorError("ResourceLimit", "More than 100 analysis runs", 11)
        runs = []
        for directory in run_dirs:
            complete = (directory / "complete.json").is_file()
            item = {"run_id": directory.name, "complete": complete}
            if complete:
                check_marker(directory, "snapshot.json")
                vrev, _ = revision(directory / "validation")
                drev, _ = revision(directory / "decision" / (vrev or "pending"))
                item.update(validation_revision=vrev, decision_revision=drev)
            runs.append(item)
        acquisitions = bundles(ws.root / "state/acquisitions")
        return {"investigation_id": ws.investigation_id, "demonstration_only": ws.config.boundary.demonstration_only,
            "acquisition_operations": len(acquisitions), "runs": runs,
            "next_action": "Review selected run with validation prepare, then swot prepare, then report" if runs else "Acquire explicitly approved sources, inspect evidence, then analyze explicit artifact IDs",
            "status_is_integrity_verification": False, "academic_completion_claimed": False}
