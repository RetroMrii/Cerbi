"""Operator error semantics and entry point parity; original four tests stay unchanged."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from cerbi.cli import main
from test_investigation import document, workspace


@pytest.mark.parametrize("command", ["init", "acquire", "evidence", "verify", "analyze", "replay", "report", "status", "demo"])
def test_command_help(command, capsys):
    with pytest.raises(SystemExit) as result:
        main([command, "--help"])
    assert result.value.code == 0 and "--workspace" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["analyze"], ["validation"], ["swot"], ["not-a-command"]])
def test_invalid_arguments_exit_two(args):
    with pytest.raises(SystemExit) as result:
        main(args)
    assert result.value.code == 2


def test_workspace_error_is_actionable_without_traceback(tmp_path, capsys):
    assert main(["status", "--workspace", str(tmp_path / "missing")]) == 4
    error = capsys.readouterr().err
    assert json.loads(error)["error"] == "InvalidWorkspace"
    assert "Traceback" not in error


def test_configuration_error_exit_three(tmp_path, capsys):
    config = tmp_path / "bad.json"
    config.write_text('{"schema_version":2}')
    assert main(["init", "--workspace", str(tmp_path / "work"), "--config", str(config)]) == 3


def test_acquisition_error_exit_five(tmp_path, capsys):
    data = document()
    data["investigation"]["sources"][0]["source"]["location"] = str(tmp_path / "missing.json")
    inv = workspace(tmp_path, data)
    assert main(["acquire", "--workspace", str(inv.workspace.root), "--source", "E9511"]) == 5
    assert json.loads(capsys.readouterr().out)["acquisition_failures"]


def test_incomplete_academic_state_is_not_a_cli_failure(tmp_path, capsys):
    inv = workspace(tmp_path)
    assert main(["report", "--workspace", str(inv.workspace.root), "--output", str(tmp_path / "report")]) == 0
    assert not json.loads(capsys.readouterr().out)["academic_readiness"]["actual_investigation_ready"]


def test_unexpected_programming_error_propagates(tmp_path, monkeypatch):
    import cerbi.cli
    def defect(args):
        raise AttributeError("synthetic programming defect")
    monkeypatch.setattr(cerbi.cli, "_execute", defect)
    with pytest.raises(AttributeError):
        main(["status", "--workspace", str(tmp_path)])


def test_console_and_module_entry_point_parity():
    console = Path(sys.executable).parent / ("cerbi.exe" if sys.platform == "win32" else "cerbi")
    for args in (["--version"], ["--help"], ["validation", "prepare", "--help"]):
        module = subprocess.run([sys.executable, "-m", "cerbi", *args], capture_output=True, text=True, check=True)
        installed = subprocess.run([str(console), *args], capture_output=True, text=True, check=True)
        assert module.stdout == installed.stdout
