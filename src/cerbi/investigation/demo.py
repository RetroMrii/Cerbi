"""Explicit synthetic example runner; no test imports or production review automation."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from cerbi.models import AcquisitionMethod, EvidenceOrigin
from .configuration import load_configuration
from .files import OperatorError, json_bytes, read_json, safe_path


def demonstrate(example: Path, workspace: Path, output: Path) -> dict:
    example, workspace, output = safe_path(example), safe_path(workspace), safe_path(output)
    config = load_configuration(example / "configuration.json")
    if workspace.exists() or output.exists():
        raise OperatorError("OutputExists", "The demonstration requires a new workspace and report destination", 10)
    if not config.boundary.demonstration_only or any(
        s.source.origin is not EvidenceOrigin.SYNTHETIC or s.source.acquisition_method is not AcquisitionMethod.LOCAL
        or s.directory or not Path(s.source.location).is_relative_to(example) for s in config.sources
    ):
        raise OperatorError("InvalidDemonstration", "Demo accepts only explicit synthetic local files within the selected example directory", 3)
    # All simulated judgments are authored in the supplied example documents.
    validation_draft = read_json(example / "validation-draft.json")
    decision_draft = read_json(example / "decision-draft.json")
    def simulated(value):
        if isinstance(value, dict):
            if "review_origin" in value and value["review_origin"] != "simulated":
                raise OperatorError("InvalidDemonstration", "Every demonstration review must be explicitly simulated", 3)
            for item in value.values():
                simulated(item)
        elif isinstance(value, list):
            for item in value:
                simulated(item)
    simulated(validation_draft)
    simulated(decision_draft)
    log = []
    def call(*args, expected=0):
        command = [sys.executable, "-m", "cerbi", *map(str, args), "--workspace", str(workspace)]
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=120)
        log.append({"command": command, "exit_code": result.returncode})
        if result.returncode != expected:
            raise OperatorError("DemonstrationFailure", f"{args[0]} exited {result.returncode}: {result.stderr[-2000:]}", 8)
        return json.loads(result.stdout if result.stdout.strip() else result.stderr)
    call("init", "--config", example / "configuration.json")
    acquired = call("acquire", "--source", *[s.source.source_id for s in config.sources])
    ids = [a["artifact_id"] for a in acquired["artifacts"]]
    call("evidence")
    call("verify", "--artifact", *ids)
    def digests():
        return {str(p.relative_to(workspace / "evidence")): hashlib.sha256(p.read_bytes()).hexdigest()
                for folder in ("raw", "manifests") for p in (workspace / "evidence" / folder).rglob("*") if p.is_file()}
    before = digests()
    analysis = call("analyze", "--run", "demo", "--primary", "E9511-A001", "E9513-A001",
        "--independent", "E9512-A001", "E9514-A001", "--external", "E9611-A001")
    repeated = call("replay", "--run", "demo")
    if analysis["replay_fingerprint"] != repeated["replay_fingerprint"]:
        raise OperatorError("DemonstrationFailure", "Replay did not reproduce the analytical context", 9)
    review_dir = workspace / "reports/demo-validation"
    call("validation", "prepare", "--run", "demo", "--output", review_dir)
    inventory = read_json(review_dir / "inventory.json")
    targets = {json.dumps(t["reference"], sort_keys=True): t for t in inventory["review_targets"]}
    for item in validation_draft["submission"]["comparisons"] + validation_draft["submission"]["decisions"]:
        item["snapshot"] = targets[json.dumps(item["observation_reference"], sort_keys=True)]["snapshot"]
    submitted = workspace / "reports/simulated-validation.json"
    submitted.write_bytes(json_bytes(validation_draft))
    validated = call("validation", "submit", "--run", "demo", "--submission", submitted)
    decision_dir = workspace / "reports/demo-decision"
    call("swot", "prepare", "--run", "demo", "--output", decision_dir)
    inventory = read_json(decision_dir / "inventory.json")
    full = decision_draft["submission"]
    full["context_binding"] = inventory["context_binding"]
    for item in full["external_reviews"]:
        item["claim_binding"] = inventory["claim_bindings"][item["claim_record_id"]]
    stage = deepcopy(full)
    for key in ("classification_reviews", "conclusions", "recommendations"):
        stage[key] = []
    stage["prioritization"], stage["requested_decision"] = None, None
    def evaluate(number):
        path = workspace / f"reports/simulated-decision-{number}.json"
        path.write_bytes(json_bytes({"schema_version": 1, "submission": stage}))
        return call("swot", "evaluate", "--run", "demo", "--submission", path)
    proposals = evaluate(1)["decision_support"]["classification_proposals"]
    proposal_map = {p["proposal_id"]: p for p in proposals}
    for item in full["classification_reviews"]:
        item["proposal_binding"] = proposal_map[item["proposal_id"]]["binding"]
    stage["classification_reviews"] = full["classification_reviews"]
    accepted = evaluate(2)["decision_support"]["accepted_swot_entries"]
    entries = {e["entry_id"]: e for e in accepted}
    for item in full["conclusions"] + full["recommendations"]:
        for ref in item["entry_references"]:
            ref["binding"] = entries[ref["entry_id"]]["binding"]
    stage["conclusions"], stage["recommendations"] = full["conclusions"], full["recommendations"]
    recommendations = evaluate(3)["decision_support"]["recommendations"]
    recs = {r["submission"]["recommendation_id"]: r for r in recommendations}
    for assignment in full["prioritization"]["assignments"]:
        assignment["recommendation_binding"] = recs[assignment["recommendation_id"]]["binding"]
    stage["prioritization"] = full["prioritization"]
    ordered = evaluate(4)
    full["requested_decision"]["prioritization_binding"] = ordered["prioritization_binding"]
    stage["requested_decision"] = full["requested_decision"]
    final = evaluate(5)["decision_support"]
    # A new run changes independent evidence and namespace; old decisions must fail.
    call("analyze", "--run", "changed", "--primary", "E9511-A001", "E9513-A001",
         "--independent", "E9512-A001", "--external", "E9611-A001")
    stale = call("validation", "submit", "--run", "changed", "--submission", submitted, expected=9)
    call("status")
    package = call("report", "--run", "demo", "--output", output)
    if before != digests():
        raise OperatorError("DemonstrationFailure", "Preserved bytes or manifests changed during replay/reporting", 7)
    summary = {"synthetic_only": True, "commands": log, "investigation_id": config.investigation_id,
        "artifacts": ids, "run_ids": ["demo-auth", "demo-control"],
        "observations": [t["reference"] for t in analysis["validation_inventory"]["review_targets"]],
        "validation_ids": validated["validation"]["effective_validation_ids"],
        "finding_ids": [f["finding_id"] for f in validated["validation"]["validated_findings"]],
        "accepted_entries": [e["entry_id"] for e in accepted],
        "recommendation_ids": [r["submission"]["recommendation_id"] for r in recommendations],
        "academic_readiness": final["academic_readiness"], "requested_owner_decision": final["requested_decision"]["decision_status"],
        "replay_reproduced": True, "preserved_evidence_unchanged": True, "stale_review": stale, "report_package": package}
    (workspace / "reports/demo-execution.json").write_bytes(json_bytes(summary))
    return summary
