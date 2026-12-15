"""DEV-10 configuration, preservation integration and reproducible review workflows."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest

from cerbi.acquisition import AcquisitionService
from cerbi.investigation import Investigation, load_configuration
from cerbi.investigation.files import OperatorError, json_bytes, read_json, safe_path, sealed
from cerbi.investigation.workspace import Workspace
from cerbi.preservation import PreservationService, PreservationError
from cerbi.validation import submission_from_dict

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/synthetic_investigation"
IDS = ["E9511-A001", "E9512-A001", "E9513-A001", "E9514-A001", "E9611-A001"]


def document():
    value = json.loads((EXAMPLE / "configuration.json").read_text(encoding="utf-8"))
    for source in value["investigation"]["sources"]:
        source["source"]["location"] = str(EXAMPLE / source["source"]["location"])
    return value


def workspace(tmp_path, data=None):
    path = tmp_path / "config.json"
    path.write_bytes(json_bytes(data or document()))
    Workspace.create(tmp_path / "work", path)
    return Investigation(tmp_path / "work")


def analyze(inv, run_id="demo", independent=None):
    return inv.analyze(run_id, primary=["E9511-A001", "E9513-A001"],
        independent=independent if independent is not None else ["E9512-A001", "E9514-A001"], external=["E9611-A001"], publications=[])


@pytest.fixture
def acquired(tmp_path):
    inv = workspace(tmp_path)
    result = inv.acquire(["E9511", "E9512", "E9513", "E9514", "E9611"])
    assert not result["acquisition_failures"] and not result["preservation_failures"]
    return inv


def review_document(run, path):
    value = read_json(EXAMPLE / "validation-draft.json")
    from cerbi.validation.models import plain
    targets = {json.dumps(plain(t.reference), sort_keys=True): t for t in run.validation_context.review_targets}
    for item in value["submission"]["comparisons"] + value["submission"]["decisions"]:
        item["snapshot"] = targets[json.dumps(item["observation_reference"], sort_keys=True)].snapshot
    path.write_bytes(json_bytes(value))
    return value


def test_configuration_resolves_relative_locations_to_document_not_cwd(tmp_path, monkeypatch):
    original = EXAMPLE / "configuration.json"
    monkeypatch.chdir(tmp_path)
    config = load_configuration(original)
    assert config.sources[0].source.location == str(EXAMPLE / "synthetic_auth_analytics.jsonl")
    assert config.boundary.demonstration_only and config.authentication.failure_threshold == 5
    assert config.criteria[0].expected_value is False


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(schema_version=True), lambda d: d.update(schema_version=2),
    lambda d: d.update(extra=1), lambda d: d.pop("investigation"),
    lambda d: d["investigation"].pop("research_question"),
    lambda d: d["investigation"].update(interval=["2026-01-02", "2026-01-01"]),
    lambda d: d["investigation"].update(interval=["2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z"]),
    lambda d: d["investigation"]["sources"][0]["source"].update(source_id="bad"),
    lambda d: d["investigation"]["sources"][0].update(directory="false"),
    lambda d: d["investigation"]["sources"][0].update(source_schema="unknown"),
    lambda d: d["investigation"]["sources"][0]["source"].update(location="../private.json"),
    lambda d: d["investigation"]["criteria"][0].update(expected_value=None),
    lambda d: d["investigation"]["criteria"][0].update(unknown=True),
    lambda d: d["investigation"]["classification_policies"][0].update(category="other"),
    lambda d: d["investigation"]["boundary"].update(demonstration_only=False),
])
def test_configuration_rejects_invalid_contracts(tmp_path, mutation):
    data = document()
    mutation(data)
    path = tmp_path / "invalid.json"
    path.write_bytes(json_bytes(data))
    with pytest.raises(OperatorError):
        load_configuration(path)


def test_actual_mode_requires_explicit_non_demonstration_configuration(tmp_path):
    data = document()
    cfg = data["investigation"]
    cfg["boundary"]["demonstration_only"] = False
    cfg["criteria"], cfg["classification_policies"] = [], []
    for source in cfg["sources"]:
        source["source"]["origin"] = "controlled"
        source["approved"] = False
    inv = workspace(tmp_path, data)
    assert not inv.workspace.config.boundary.demonstration_only
    with pytest.raises(OperatorError, match="approved"):
        inv.acquire(["E9511"])


@pytest.mark.parametrize("payload", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b'{"a":1e999}',
    b'\xff', b'[] trailing', b'[' * 30 + b'0' + b']' * 30, b'{"nested":{"a":1,"a":2}}'])
def test_strict_json_rejections(tmp_path, payload):
    path = tmp_path / "bad.json"
    path.write_bytes(payload)
    with pytest.raises(OperatorError):
        read_json(path)


def test_input_byte_and_shape_limits(tmp_path):
    path = tmp_path / "large.json"
    path.write_text('"' + "x" * 40 + '"')
    with pytest.raises(OperatorError) as error:
        read_json(path, max_bytes=20)
    assert error.value.code == 11
    path.write_text(json.dumps([0] * 20001))
    with pytest.raises(OperatorError, match="collection"):
        read_json(path)


@pytest.mark.parametrize("path", ["../escape", "NUL.txt", "bad:stream", "bad."])
def test_unsafe_paths(path):
    with pytest.raises(OperatorError):
        safe_path(path)


def test_workspace_creation_reopening_and_incomplete_detection(tmp_path):
    inv = workspace(tmp_path)
    assert Investigation(inv.workspace.root).status()["runs"] == []
    with pytest.raises(OperatorError, match="new workspace"):
        Workspace.create(inv.workspace.root, tmp_path / "config.json")
    (inv.workspace.root / "evidence/staging").rmdir()
    with pytest.raises(OperatorError, match="incomplete"):
        Investigation(inv.workspace.root)
    assert not (inv.workspace.root / "evidence/staging").exists()


def test_missing_or_invalid_workspace(tmp_path):
    with pytest.raises(OperatorError) as error:
        Investigation(tmp_path)
    assert error.value.code == 4


def test_acquisition_retains_ids_failures_and_repeated_artifacts(tmp_path):
    data = document()
    data["investigation"]["sources"][0]["source"]["location"] = str(tmp_path / "missing.json")
    inv = workspace(tmp_path, data)
    first = inv.acquire(["E9511", "E9512"])
    assert first["acquisition_failures"][0]["source_id"] == "E9511"
    assert first["artifacts"][0]["artifact_id"] == "E9512-A001"
    second = inv.acquire(["E9512"])
    assert second["artifacts"][0]["artifact_id"] == "E9512-A002"
    assert len(inv.inventory()["evidence"]) == 2


def test_preservation_failures_are_distinct(tmp_path, monkeypatch):
    inv = workspace(tmp_path)
    def fail(*args):
        raise PreservationError("SyntheticWriteFailure", "Simulated disk failure")
    monkeypatch.setattr(PreservationService, "preserve", fail)
    result = inv.acquire(["E9511"])
    assert not result["acquisition_failures"] and not result["artifacts"]
    assert result["preservation_failures"][0]["category"] == "SyntheticWriteFailure"


def test_mixed_analysis_replays_without_reacquisition(acquired, monkeypatch):
    first = analyze(acquired)
    def forbidden(*args, **kwargs):
        raise AssertionError("Read-only operation attempted acquisition")
    monkeypatch.setattr(AcquisitionService, "acquire", forbidden)
    second = Investigation(acquired.workspace.root).replay("demo")
    assert first.fingerprint == second.fingerprint
    assert first.validation_context == second.validation_context
    assert {t.reference.observation_category.value for t in second.validation_context.review_targets} == {"authentication", "configuration_assessment"}
    assert first.normalization["primary"]["artifacts"][0]["duplicates"]
    with pytest.raises(OperatorError, match="replay"):
        analyze(acquired)


@pytest.mark.parametrize("family", ["authentication", "configuration"])
def test_single_family_analysis(tmp_path, family):
    data = document()
    if family == "authentication":
        data["investigation"]["criteria"] = []
    else:
        data["investigation"]["authentication"] = None
    inv = workspace(tmp_path, data)
    inv.acquire(["E9511", "E9512", "E9513", "E9514", "E9611"])
    run = analyze(inv)
    assert len(run.validation_context.runs) == 1
    assert run.validation_context.review_targets


def test_explicit_selection_and_corrupt_evidence_gating(acquired):
    with pytest.raises(OperatorError, match="distinct"):
        acquired.analyze("bad", primary=[IDS[0]], independent=[IDS[0]], external=[], publications=[])
    raw = acquired.workspace.root / "evidence/raw/E9511/E9511-A001.bin"
    raw.write_bytes(b"corrupted synthetic test bytes")
    assert acquired.inventory([IDS[0]])["evidence"][0]["integrity"]["status"] != "verified"
    with pytest.raises(OperatorError) as error:
        analyze(acquired)
    assert error.value.code == 7 and not acquired.workspace.run_path("demo").exists()


def test_missing_manifest_rejected(acquired):
    (acquired.workspace.root / "evidence/manifests/E9511-A001.json").unlink()
    with pytest.raises(OperatorError) as error:
        analyze(acquired)
    assert error.value.category == "IntegrityFailure"


def test_changed_configuration_affects_new_run_only(acquired, tmp_path):
    first = analyze(acquired)
    data = read_json(acquired.workspace.root / "configuration.json")
    data["investigation"]["criteria"][1]["expected_value"] = True
    (acquired.workspace.root / "configuration.json").write_bytes(json_bytes(data))
    reloaded = Investigation(acquired.workspace.root)
    assert reloaded.replay("demo").fingerprint == first.fingerprint
    newer = analyze(reloaded, "new")
    assert newer.fingerprint != first.fingerprint
    old = tmp_path / "old.json"
    review_document(first, old)
    with pytest.raises(OperatorError) as error:
        reloaded.validation_submit(newer, old)
    assert error.value.code == 9


def test_validation_template_confirmed_inconclusive_pending_and_stale(acquired, tmp_path):
    run = analyze(acquired)
    out = tmp_path / "prepare"
    acquired.prepare(run, "validation", out)
    assert submission_from_dict(read_json(out / "submission.json")).decisions == ()
    inventory = read_json(out / "inventory.json")
    assert inventory["record_details"] and inventory["review_targets"][0]["snapshot"]
    submitted = tmp_path / "review.json"
    data = review_document(run, submitted)
    result = acquired.validation_submit(run, submitted)
    assert len(result["validation"]["validated_findings"]) == 3
    assert result["validation"]["summary"]["inconclusive"] == 1
    assert result["validation"]["summary"]["pending"] > 0
    assert acquired.validation(acquired.replay("demo"))[0] == "R0001"
    changed = analyze(acquired, "changed", independent=["E9512-A001"])
    with pytest.raises(OperatorError) as error:
        acquired.validation_submit(changed, submitted)
    assert error.value.code == 9
    assert read_json(submitted) == data  # Stale bindings were not rewritten.
    data["submission"]["decisions"] = []
    submitted.write_bytes(json_bytes(data))
    with pytest.raises(OperatorError, match="retain"):
        acquired.validation_submit(run, submitted)


@pytest.mark.parametrize("kind", ["reference", "coverage", "binding"])
def test_invalid_validation_submission(acquired, tmp_path, kind):
    run = analyze(acquired)
    path = tmp_path / "review.json"
    data = review_document(run, path)
    if kind == "reference":
        data["submission"]["comparisons"][0]["independent_record_id"] = "E9512-A001-R9999"
    elif kind == "binding":
        data["submission"]["comparisons"][0]["snapshot"] = "0" * 64
    else:
        data["submission"]["comparisons"].pop(0)
    path.write_bytes(json_bytes(data))
    with pytest.raises(OperatorError) as error:
        acquired.validation_submit(run, path)
    assert error.value.code == 9
    assert acquired.validation(run)[0] is None


def test_snapshot_tampering_is_detected(acquired):
    analyze(acquired)
    path = acquired.workspace.run_path("demo") / "snapshot.json"
    value = read_json(path)
    value["payload"]["selection"]["independent"] = []
    path.write_bytes(json_bytes(value))
    with pytest.raises(OperatorError, match="binding mismatch"):
        acquired.replay("demo")


def test_separate_process_reconstruction(acquired):
    run = analyze(acquired)
    command = [sys.executable, "-m", "cerbi", "replay", "--workspace", str(acquired.workspace.root), "--run", "demo"]
    response = subprocess.run(command, capture_output=True, text=True, check=True)
    result = json.loads(response.stdout)
    assert result["replay_fingerprint"] == run.fingerprint
    assert result["validation_inventory"]["review_targets"][0]["snapshot"] == run.validation_context.review_targets[0].snapshot


def test_validation_revision_retains_history_and_rejected_status(acquired, tmp_path):
    run = analyze(acquired)
    path = tmp_path / "review.json"
    data = review_document(run, path)
    acquired.validation_submit(run, path)
    revised = deepcopy(data["submission"]["decisions"][0])
    revised.update(validation_id="VAL-REVISION", supersedes=revised["validation_id"], status="rejected",
        decision_rationale="Simulated reviewer rejected the initial interpretation after methodological review")
    data["submission"]["decisions"].append(revised)
    path.write_bytes(json_bytes(data))
    result = acquired.validation_submit(run, path)
    assert result["revision"] == "R0002"
    assert result["validation"]["summary"]["rejected"] == 1
    assert len(result["validation"]["review_decisions"]) == 5
    assert len(acquired.validation(run, "R0001")[1].validated_findings) == 3
    assert acquired.decision(run)[0:2] == ("R0002", None)


def test_partial_normalization_remains_explicit_and_reproducible(tmp_path):
    data = document()
    source = tmp_path / "synthetic_malformed.jsonl"
    source.write_text((EXAMPLE / "synthetic_auth_analytics.jsonl").read_text() + '\n{"invalid":true}\n', encoding="utf-8")
    data["investigation"]["sources"][0]["source"]["location"] = str(source)
    inv = workspace(tmp_path, data)
    inv.acquire(["E9511", "E9512", "E9513", "E9514", "E9611"])
    run = analyze(inv)
    assert run.normalization["primary"]["processing_status"] == "partial"
    assert run.normalization["primary"]["artifacts"][0]["issues"]
    assert run.fingerprint == inv.replay("demo").fingerprint


def test_http_uses_configured_approval_and_existing_acquirer(tmp_path, monkeypatch):
    from cerbi.acquisition import AcquiredEvidence
    from cerbi.models import utc_now
    import cerbi.acquisition.service
    data = document()
    source = data["investigation"]["sources"][0]["source"]
    source.update(acquisition_method="http", location="https://example.invalid/synthetic.jsonl")
    inv = workspace(tmp_path, data)
    contacted = []
    def synthetic_download(approval, limits):
        contacted.append(approval.location)
        return AcquiredEvidence(approval.source.source_id, "synthetic.jsonl", approval.location,
            (EXAMPLE / "synthetic_auth_analytics.jsonl").read_bytes(), utc_now())
    monkeypatch.setattr(cerbi.acquisition.service, "_download", synthetic_download)
    saved = inv.acquire(["E9511"])
    assert contacted == [source["location"]]
    assert saved["artifacts"][0]["artifact_id"] == "E9511-A001"
    assert inv.inventory()["evidence"][0]["record"]["acquired_from"] == source["location"]


def test_review_input_limit_is_configurable(acquired, tmp_path):
    run = analyze(acquired)
    path = tmp_path / "review.json"
    review_document(run, path)
    bounded = Investigation(acquired.workspace.root, max_review_bytes=10)
    with pytest.raises(OperatorError) as error:
        bounded.validation_submit(run, path)
    assert error.value.code == 11


def test_malformed_completion_marker_is_not_a_complete_run(acquired):
    analyze(acquired)
    (acquired.workspace.run_path("demo") / "complete.json").write_text('{}')
    with pytest.raises(OperatorError) as error:
        acquired.replay("demo")
    assert error.value.code == 4


def test_malformed_retained_revision_has_workspace_diagnostic(acquired, tmp_path):
    run = analyze(acquired)
    path = tmp_path / "review.json"
    review_document(run, path)
    acquired.validation_submit(run, path)
    record = acquired.workspace.run_path("demo") / "validation/R0001/record.json"
    record.write_bytes(json_bytes(sealed({})))
    with pytest.raises(OperatorError) as error:
        acquired.validation(run)
    assert error.value.code == 4


def test_workspace_copy_replays_without_original_source_files(tmp_path):
    import shutil
    source_dir = tmp_path / "sources"
    source_dir.mkdir()
    data = document()
    for source in data["investigation"]["sources"]:
        original = Path(source["source"]["location"])
        local = source_dir / original.name
        shutil.copyfile(original, local)
        source["source"]["location"] = str(local)
    inv = workspace(tmp_path, data)
    inv.acquire(["E9511", "E9512", "E9513", "E9514", "E9611"])
    first = analyze(inv)
    copied = tmp_path / "copied"
    shutil.copytree(inv.workspace.root, copied)
    for local in source_dir.iterdir():
        local.unlink()
    assert Investigation(copied).replay("demo").fingerprint == first.fingerprint
