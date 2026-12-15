"""DEV-10 report-only packages, privacy, failure recovery and an executed CLI demo."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from cerbi.investigation import Investigation
from cerbi.investigation.files import OperatorError, json_bytes, publish, read_json
from cerbi.reporting import export_package, investigation_view
from cerbi.reporting.export import csv_bytes, privacy
from test_investigation import EXAMPLE, acquired, analyze, workspace


@pytest.fixture(scope="module")
def demonstrated(tmp_path_factory):
    root = tmp_path_factory.mktemp("dev10-cli")
    work, handoff = root / "work", root / "handoff"
    completed = subprocess.run([sys.executable, "-m", "cerbi", "demo", "--example", str(EXAMPLE),
        "--workspace", str(work), "--output", str(handoff)], capture_output=True, text=True, encoding="utf-8", timeout=180)
    assert completed.returncode == 0, completed.stderr
    return root, Investigation(work), json.loads(completed.stdout)


def test_complete_demo_through_separate_cli_processes(demonstrated):
    root, inv, outcome = demonstrated
    assert outcome["synthetic_only"] and outcome["preserved_evidence_unchanged"] and outcome["replay_reproduced"]
    assert outcome["finding_ids"] == ["F-002", "F-004", "F-006"]
    assert set(outcome["accepted_entries"]) == {"S-001", "W-001", "O-001", "T-001"}
    assert outcome["recommendation_ids"] == ["REC-001", "REC-002"]
    assert outcome["requested_owner_decision"] == "requested"
    assert not outcome["academic_readiness"]["actual_investigation_ready"]
    assert outcome["stale_review"]["exit_code"] == 9
    assert {c["command"][3] for c in outcome["commands"]} >= {"init", "acquire", "verify", "analyze", "replay", "validation", "swot", "report"}
    assert sum(c["exit_code"] == 9 for c in outcome["commands"]) == 1
    replay = inv.replay("demo")
    context = inv.decision(replay)[2].context
    again = Investigation(inv.workspace.root).decision(replay)[2].context
    assert context.binding == again.binding
    assert len(inv.validation(replay)[1].validated_findings) == 3


def test_handoff_reports_preserve_traceability_and_pending_states(demonstrated):
    root, inv, _ = demonstrated
    directory = root / "handoff"
    complete = read_json(directory / "complete.json")
    assert set(complete["files"]) == {p.name for p in directory.iterdir()} - {"complete.json"}
    exported = read_json(directory / "investigation-results.json")
    assert exported["export_kind"] == "report_only_not_reconstruction"
    assert len(exported["observations"]) == 13
    assert {r["category"] for r in exported["observations"]} == {"authentication", "configuration_assessment"}
    assert any(r["validation_status"] == "pending" for r in exported["observations"])
    assert exported["selection"]["primary"] == ["E9511-A001", "E9513-A001"]
    assert exported["academic_readiness"]["quadrants"][0]["gap_documentation"] == "target_unmet_explanation_supplied"
    csv = (directory / "observations.csv").read_text()
    assert "evidence_identifiers,asset,observation,source,time" in csv
    assert "demo-auth" in csv and "demo-control" in csv
    assert "SYNTHETIC DEMONSTRATION" in (directory / "investigation-summary.md").read_text()
    assert "Requested owner decision" in (directory / "recommendations.md").read_text()
    assert "Accepted SWOT entries" in (directory / "swot-report.md").read_text()
    assert all(p.suffix in (".json", ".md", ".csv") for p in directory.iterdir())
    assert len(read_json(directory / "evidence-register.json")) == 5


def test_report_privacy_and_raw_evidence_immutability(demonstrated):
    root, inv, _ = demonstrated
    payload = (root / "handoff/investigation-results.json").read_text(encoding="utf-8")
    assert '"message"' not in payload and '"context"' not in payload and '"preserved_path"' not in payload
    assert str(EXAMPLE).replace("\\", "\\\\") not in payload
    assert '"username": "[withheld]"' in payload
    assert "E9511-A001-R0001" in payload
    store = inv.workspace.root / "evidence"
    before = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in store.rglob("*") if p.is_file()}
    export_package(inv, root / "second-handoff", inv.replay("demo"), detailed=True)
    after = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in store.rglob("*") if p.is_file()}
    assert before == after
    detailed = (root / "second-handoff/investigation-results.json").read_text()
    assert '"username": "[withheld]"' not in detailed
    assert '"message"' not in detailed


@pytest.mark.parametrize("text", ["=HYPERLINK(1)", "+1+1", "-1+1", "@SUM(1)", "  =1", "\tvalue"])
def test_csv_formula_injection_protection(text):
    data = csv_bytes([{"value": text}], ("value",)).decode()
    assert "'" + text in data
    assert json_bytes({"value": text})  # Escaping is presentation-only.


def test_privacy_sanitizes_paths_secrets_and_preserves_ids():
    raw = {"location": "C:/private/file", "claim": "https://user:password@example.invalid/path?token=secret",
        "review": "token=TOPSECRET", "record_id": "E01-A001-R0001", "message": "raw authentication secret"}
    clean = privacy(raw)
    assert "secret" not in json.dumps(clean).lower()
    assert "private/file" not in json.dumps(clean)
    assert clean["claim"] == "https://example.invalid/path"
    assert clean["record_id"] == raw["record_id"]


def test_partial_investigation_report_before_acquisition(tmp_path):
    inv = workspace(tmp_path)
    result = export_package(inv, tmp_path / "handoff")
    assert not result["academic_readiness"]["actual_investigation_ready"]
    view = read_json(tmp_path / "handoff/investigation-results.json")
    assert view["observations"] == [] and view["validation"] is None
    assert all(x["integrity_status"] == "not_acquired" for x in view["evidence_register"])


def test_pending_run_report_has_no_automatic_acceptance(acquired, tmp_path):
    view = investigation_view(acquired, analyze(acquired))
    assert not view["validation"]["validated_findings"]
    assert not view["decision_support"]["accepted_swot_entries"]
    assert all(x["validation_status"] == "pending" for x in view["observations"])


def test_outputs_cannot_clobber_evidence_or_submissions(acquired, tmp_path):
    run = analyze(acquired)
    for bad in (acquired.workspace.root, acquired.workspace.root / "evidence/new", acquired.workspace.root / "state/new"):
        with pytest.raises(OperatorError, match="report directory"):
            export_package(acquired, bad, run)
    review = tmp_path / "review"
    acquired.prepare(run, "validation", review)
    before = (review / "submission.json").read_bytes()
    with pytest.raises(OperatorError):
        acquired.prepare(run, "validation", review)
    assert (review / "submission.json").read_bytes() == before
    with pytest.raises(OperatorError):
        publish(tmp_path / "bad-package", {"../escape": b"bad"})


def test_failed_publication_leaves_marked_incomplete_stage(tmp_path, monkeypatch):
    original = Path.open
    def fail(path, *args, **kwargs):
        if path.name == "failure.json":
            raise OSError("synthetic storage failure")
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", fail)
    with pytest.raises(OperatorError) as error:
        publish(tmp_path / "package", {"first.json": b"{}", "failure.json": b"{}"})
    assert error.value.code == 10
    assert not (tmp_path / "package").exists()
    stages = list(tmp_path.glob(".package.incomplete-*"))
    assert len(stages) == 1 and not (stages[0] / "complete.json").exists()


@pytest.mark.parametrize("field", ["context_binding", "recommendation_binding", "prioritization_binding"])
def test_stale_decision_submissions_rejected(demonstrated, tmp_path, field):
    _, inv, _ = demonstrated
    run = inv.replay("demo")
    data = read_json(inv.workspace.root / "reports/simulated-decision-5.json")
    if field == "context_binding":
        data["submission"][field] = "0" * 64
    elif field == "recommendation_binding":
        data["submission"]["prioritization"]["assignments"][0][field] = "0" * 64
    else:
        data["submission"]["requested_decision"][field] = "0" * 64
    path = tmp_path / "stale.json"
    path.write_bytes(json_bytes(data))
    with pytest.raises(OperatorError) as error:
        inv.decision_submit(run, path)
    assert error.value.code == 9
    assert inv.decision(run)[1] == "R0005"


def test_changed_entry_reference_rejected(demonstrated, tmp_path):
    _, inv, _ = demonstrated
    data = read_json(inv.workspace.root / "reports/simulated-decision-5.json")
    data["submission"]["conclusions"][0]["entry_references"][0]["binding"] = "0" * 64
    path = tmp_path / "entry.json"
    path.write_bytes(json_bytes(data))
    with pytest.raises(OperatorError) as error:
        inv.decision_submit(inv.replay("demo"), path)
    assert error.value.code == 9
