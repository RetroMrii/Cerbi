"""Privacy-filtered report views; exports are not context reconstruction snapshots."""

import csv
import io
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit

from cerbi.analytics import analysis_to_dict, configuration_to_dict, AuthenticationAnalysisResult
from cerbi.decision_support import decision_support_to_dict
from cerbi.validation import validation_to_dict
from cerbi.validation.models import plain
from cerbi.investigation.files import OperatorError, json_bytes, publish, unseal
from cerbi.investigation.workspace import bundles
from .markdown import report, table

PRIVACY_NOTE = ("Academic mode omits raw authentication messages, absolute paths, URL credentials/queries, "
    "usernames and source addresses in structured fields. Asset IDs, timestamps, evidence IDs, control values, "
    "reviewer identities/prose and external claims remain sensitive. Free text requires human review; this is not anonymization. "
    "Detailed mode adds structured usernames and source addresses, never raw messages or private paths. "
    "Expected benefits are not measured benefits. Owner decisions remain requested.")


def _string(value: str) -> str:
    def url(match):
        try:
            parts = urlsplit(match.group())
            host = parts.hostname or "redacted"
            if ":" in host:
                host = f"[{host}]"
            netloc = host + (f":{parts.port}" if parts.port else "")
            return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        except ValueError:
            return "[redacted URL]"
    value = re.sub(r"https?://[^\s<>\"']+", url, value)
    value = re.sub(r"(?i)\b(?:password|passwd|token|secret|api_key)\s*[:=]\s*[^\s,;]+", "[redacted credential]", value)
    value = re.sub(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\n\r\"<>]*", "[private path]", value)
    value = re.sub(r"(?<![:/\w])/(?:[^\s/]+/)+[^\s]*", "[private path]", value)
    value = re.sub(r"\\\\[^\s]+", "[private path]", value)
    return value


def privacy(value: object, *, detailed: bool = False) -> object:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key in ("message", "context", "preserved_path", "cleanup_pending"):
                continue
            if key in ("location", "acquired_from"):
                result[key] = _string(item) if isinstance(item, str) and item.startswith(("http://", "https://")) else "[private location]"
            elif key in ("username", "source_address") and not detailed:
                result[key] = "[withheld]" if item is not None else None
            else:
                result[key] = privacy(item, detailed=detailed)
        return result
    if isinstance(value, (list, tuple)):
        return [privacy(v, detailed=detailed) for v in value]
    if isinstance(value, str):
        return _string(value)
    return value


def csv_bytes(rows: list[dict], columns: tuple[str, ...]) -> bytes:
    """Presentation only: apostrophe-prefix formula-looking cells; canonical JSON is intact."""
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        values = {}
        for key in columns:
            item = row.get(key)
            if isinstance(item, (list, dict)):
                item = json_bytes(item).decode().strip()
            cell = "" if item is None else str(item)
            if cell.lstrip().startswith(("=", "+", "-", "@")) or cell.startswith(("\t", "\r", "\n")):
                cell = "'" + cell
            values[key] = cell
        writer.writerow(values)
    return output.getvalue().encode("utf-8")


def evidence_register(investigation) -> tuple[list[dict], list[dict]]:
    inventory = investigation.inventory()
    rows, represented = [], set()
    for entry in inventory["evidence"]:
        record = entry["record"]
        if record is None:
            rows.append({"artifact_id": entry["artifact_id"], "integrity_status": entry["integrity"]["status"]})
            continue
        source, artifact = record["source"], record["artifact"]
        represented.add(source["source_id"])
        rows.append(source | artifact | {"acquired_from": record["acquired_from"], "preserved_at": record["preserved_at"],
            "integrity_status": entry["integrity"]["status"]})
    for definition in investigation.workspace.config.sources:
        if definition.source.source_id not in represented:
            rows.append(plain(definition.source) | {"artifact_id": None, "integrity_status": "not_acquired"})
    paths = [p / "record.json" for p in bundles(investigation.workspace.root / "state/acquisitions")]
    if sum(p.stat().st_size for p in paths) > 16 * 1024 * 1024:
        raise OperatorError("ResourceLimit", "Acquisition history exceeds the 16 MiB report aggregation limit", 11)
    operations = [unseal(p) for p in paths]
    sources = {s.source.source_id: plain(s.source) for s in investigation.workspace.config.sources}
    for operation in operations:
        for stage in ("acquisition_failures", "preservation_failures"):
            for failure in operation[stage]:
                rows.append(sources.get(failure.get("source_id"), {}) | {
                    "source_id": failure.get("source_id"), "artifact_id": failure.get("artifact_id"),
                    "integrity_status": "not_preserved", "failure_stage": stage,
                    "failure_type": failure.get("error_type", failure.get("category")),
                    "failure_detail": failure.get("message"), "failure_at": failure.get("occurred_at")})
    return rows, operations + [{"discovery_issues": inventory["discovery_issues"]}]


def observations(validation) -> list[dict]:
    effective = {d.observation_reference: d for d in validation.review_decisions if d.validation_id in validation.effective_validation_ids}
    rows = []
    for target in validation.context.review_targets:
        o, ref = target.observation, target.reference
        decision = effective.get(ref)
        criterion = getattr(o, "criterion", None)
        rows.append({"evidence_identifiers": list(o.supporting_artifact_ids), "asset": target.asset_id,
            "observation": getattr(o, "reasoning", f"Authentication pattern {o.rule_id}; independent review required"),
            "source": list(o.supporting_source_ids), "time": plain(getattr(o, "observation_timestamp", getattr(o, "event_window_start", None))),
            "time_end": plain(getattr(o, "event_window_end", None)), "observation_id": ref.observation_id,
            "analysis_run": ref.analysis_run_id, "category": ref.observation_category.value, "service": target.service,
            "rule_id": o.rule_id, "rule_version": o.rule_version, "criterion_id": criterion.criterion_id if criterion else None,
            "criterion_version": criterion.criterion_version if criterion else None, "origin": plain(target.origin),
            "supporting_record_ids": list(target.primary_record_ids), "validation_status": decision.status.value if decision else "pending",
            "confidence": plain(decision.confidence) if decision else None, "limitations": list(target.limitations)})
    return rows


def investigation_view(investigation, run=None, *, validation_revision=None, detailed=False) -> dict:
    config = run.config if run else investigation.workspace.config
    register, acquisition = evidence_register(investigation)
    view = {"schema_version": 1, "export_kind": "report_only_not_reconstruction", "investigation_id": config.investigation_id,
        "research_question": config.research_question, "boundary": plain(config.boundary), "interval": plain(config.interval),
        "demonstration_only": config.boundary.demonstration_only, "privacy_policy": PRIVACY_NOTE,
        "privacy_mode": "detailed" if detailed else "academic", "lifecycle": investigation.status(),
        "evidence_register": register, "acquisition_and_preservation": acquisition,
        "run_id": None, "selection": None, "normalization": {}, "analyses": [], "observations": [],
        "validation": None, "decision_support": None, "academic_readiness": {"actual_investigation_ready": False,
            "missing_deliverables": ["Analysis, independent validation and decision support have not been submitted"]},
        "limitations": ["Source registration and integrity do not prove authenticity or authorization.",
            "Human identity and prose adequacy are not authenticated. Academic acceptance is decided by the supervisor and professor.",
            "This report-only package omits raw evidence and cannot resume the investigation."]}
    if run:
        vrev, drev, decision = investigation.decision(run, validation_revision)
        validation = decision.context.validation
        view.update(run_id=run.run_id, selection=run.snapshot["selection"], replay_fingerprint=run.fingerprint,
            validation_revision=vrev, decision_revision=drev, normalization=run.normalization,
            validation=validation_to_dict(validation), decision_support=decision_support_to_dict(decision),
            observations=observations(validation), academic_readiness=plain(decision.academic_readiness))
        for analytical in validation.context.runs:
            result = analysis_to_dict(analytical.analysis) if isinstance(analytical.analysis, AuthenticationAnalysisResult) else configuration_to_dict(analytical.analysis)
            view["analyses"].append({"analysis_run_id": analytical.analysis_run_id, "result": result})
        quadrants = []
        for summary in decision.completeness_summary:
            explanation = config.quadrant_explanations[summary.category.value]
            state = "target_achieved" if summary.additional_actual_entries_needed == 0 else (
                "target_unmet_explanation_supplied" if explanation.strip() else "target_unmet_explanation_missing")
            quadrants.append(plain(summary) | {"gap_documentation": state, "operator_explanation": explanation,
                "explanation_adequacy": "requires_human_assessment"})
        view["academic_readiness"]["quadrants"] = quadrants
        view["academic_readiness"]["validation"] = plain(validation.summary)
        view["academic_readiness"]["owner_decision_status"] = "requested" if decision.submission.requested_decision else "not_submitted"
        view["academic_readiness"]["action_fields_validated"] = bool(decision.recommendations)
        view["limitations"] += list(validation.context.inherited_limitations) + list(decision.inherited_limitations)
    return privacy(view, detailed=detailed)


EVIDENCE_COLUMNS = ("source_id", "name", "source_type", "publisher", "origin", "acquisition_method", "location",
    "acquired_from", "report_date", "artifact_id", "original_filename", "collected_at", "preserved_at", "size_bytes", "sha256", "integrity_status", "limitations",
    "failure_stage", "failure_type", "failure_detail", "failure_at")
OBSERVATION_COLUMNS = ("evidence_identifiers", "asset", "observation", "source", "time", "time_end", "observation_id",
    "analysis_run", "category", "service", "rule_id", "rule_version", "criterion_id", "criterion_version", "origin",
    "supporting_record_ids", "validation_status", "confidence", "limitations")


def _human(value: object) -> object:
    """Keep prose and decisions readable; exact bindings/metadata remain in the JSON view."""
    if isinstance(value, list):
        return [_human(item) for item in value]
    if not isinstance(value, dict):
        return value
    result = {}
    for key, item in value.items():
        if key in ("binding", "snapshot", "context_binding", "proposal_binding", "recommendation_binding", "prioritization_binding", "claim_binding", "factor_key"):
            continue
        if key in ("evidence_references", "supporting_records", "duplicate_records") and isinstance(item, list) and all(isinstance(r, dict) and "record_id" in r for r in item):
            result[key] = [r["record_id"] for r in item]
        else:
            result[key] = _human(item)
    return result


def _validation_sections(view: dict) -> list[tuple[str, object]]:
    validation = view["validation"]
    if validation is None:
        return [("Review state", "Independent validation has not been prepared.\n")]
    comparisons = []
    for item in validation["comparisons"]:
        row = item["selection"] | {k: item[k] for k in ("outcome", "time_difference_microseconds", "independent_support", "reasons")}
        comparisons.append(_human(row))
    return [("Validation readiness", validation["summary"]),
        ("Reviewable observations", table(view["observations"], ("analysis_run", "observation_id", "asset", "validation_status", "confidence"))),
        ("Independent comparisons and methodology", comparisons),
        ("Decisions and revisions", _human(validation["review_decisions"])),
        ("Effective validation IDs", validation["effective_validation_ids"]),
        ("Validated findings", _human(validation["validated_findings"])),
        ("Pending, inconclusive and rejected observations", {"unresolved": validation["unresolved_observations"], "rejected": validation["rejected_observations"]}),
        ("Validation limitations", validation["inherited_limitations"])]


def export_package(investigation, destination: Path, run=None, *, validation_revision=None, detailed=False) -> dict:
    destination = investigation.workspace.output(destination)
    view = investigation_view(investigation, run, validation_revision=validation_revision, detailed=detailed)
    decision = view["decision_support"] or {}
    validation = view["validation"] or {"status": "not_prepared"}
    demo = view["demonstration_only"]
    proposals = {p["proposal_id"]: p for p in decision.get("classification_proposals", [])}
    accepted = [e | {"applicability_context": proposals[e["proposal_id"]]["applicability_context"], "review_status": "accepted"}
                for e in decision.get("accepted_swot_entries", [])]
    swot = [("Accepted SWOT entries", _human(accepted)),
        ("Proposals (acceptance is separate)", _human(list(proposals.values()))),
        ("Classification review history", _human(decision.get("classification_reviews", []))),
        ("External publication review", {k: decision.get(k, []) for k in ("external_claims", "external_reviews", "effective_external_review_ids")}),
        ("Missing evidence and quadrant shortfalls", {"evidence_gaps": decision.get("evidence_gaps", []), "quadrants": view["academic_readiness"].get("quadrants", [])})]
    actions = [("Submitted research conclusions", _human(decision.get("research_conclusions", []))),
        ("Reviewed priority actions", _human([r for r in decision.get("recommendations", []) if r["priority"] is not None])),
        ("Draft actions", _human([r for r in decision.get("recommendations", []) if r["priority"] is None])),
        ("Priority review", _human(decision.get("prioritization"))), ("Requested owner decision", _human(decision.get("requested_decision")))]
    analysis_summaries = [{"analysis_run_id": a["analysis_run_id"], **{k: v for k, v in a["result"].items()
        if k in ("summaries", "processing_status", "input_complete", "rule_configuration", "applied_criteria", "reference_time", "requested_targets")}}
        for a in view["analyses"]]
    validation_summary = {k: validation.get(k) for k in ("summary", "effective_validation_ids", "validated_findings", "unresolved_observations", "rejected_observations")}
    sections = [("Investigation and scope", {k: view[k] for k in ("investigation_id", "run_id", "research_question", "boundary", "interval", "selection")}),
        ("Evidence register and integrity", table(view["evidence_register"], ("source_id", "artifact_id", "origin", "integrity_status", "sha256"))),
        ("Acquisition and preservation outcomes", view["acquisition_and_preservation"]),
        ("Normalization outcomes", view["normalization"]),
        ("Authentication and configuration analyses", _human(analysis_summaries)),
        ("Analytical observation table", table(view["observations"], ("analysis_run", "observation_id", "asset", "observation", "source", "time", "validation_status"))),
        ("Independent validation and findings", _human(validation_summary)),
        ("Validation methods", "See validation-report.md for comparison pairs, methods, time differences and complete decision/revision reasoning.\n")] + swot + actions + [
        ("Academic readiness", view["academic_readiness"]), ("Limitations", view["limitations"]), ("Privacy", PRIVACY_NOTE)]
    files = {"investigation-results.json": json_bytes(view), "evidence-register.json": json_bytes(view["evidence_register"]),
        "evidence-register.csv": csv_bytes(view["evidence_register"], EVIDENCE_COLUMNS),
        "observations.csv": csv_bytes(view["observations"], OBSERVATION_COLUMNS),
        "validation-results.json": json_bytes(validation), "academic-readiness.json": json_bytes(view["academic_readiness"]),
        "investigation-summary.md": report("Cerbi investigation report", sections, demo=demo),
        "validation-report.md": report("Independent validation", _validation_sections(view), demo=demo),
        "swot-report.md": report("SWOT decision support", swot, demo=demo),
        "recommendations.md": report("Conclusions, actions and requested decision", actions, demo=demo),
        "README.md": (f"# Report-only handoff: {view['investigation_id']}\n\nRun: {view['run_id'] or 'not analyzed'}\n\n"
            "Read investigation-summary.md first, then validation-report.md for Member 2's methods and findings. "
            "Member 3 should consult swot-report.md, recommendations.md and academic-readiness.json for unresolved work. "
            "CSV tables support the academic evidence register and observation table; JSON preserves structured review history.\n\n"
            "complete.json lists all package files. Missing marker means incomplete output. No raw evidence is included. "
            "This is not a resumable workspace. Transfer raw evidence only through a separately authorized process. "
            "CSV cells that could execute spreadsheet formulas are prefixed with an apostrophe; JSON retains canonical values.\n\n"
            + PRIVACY_NOTE + "\n").encode()}
    publish(investigation.workspace.output(destination), files)
    return {"investigation_id": view["investigation_id"], "run_id": view["run_id"], "files": sorted(files) + ["complete.json"],
        "academic_readiness": view["academic_readiness"], "demonstration_only": demo}
