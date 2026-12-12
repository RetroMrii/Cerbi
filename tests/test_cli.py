"""Tests for the Cerbi command-line interface."""

from importlib.metadata import version

import pytest

from cerbi.cli import main


def test_cli_default(capsys):
    assert main([]) == 0

    output = capsys.readouterr().out

    assert "usage:" in output
    assert "cerbi" in output


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])

    assert exc.value.code == 0
    assert "usage:" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    assert exc.value.code == 0
    assert version("cerbi") in capsys.readouterr().out


def test_cli_invalid_argument():
    with pytest.raises(SystemExit) as exc:
        main(["--invalid"])

    assert exc.value.code == 2
