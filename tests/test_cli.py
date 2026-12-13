from __future__ import annotations

import json

import pytest

from cybertools import cli


def test_list_shows_every_tool(capsys):
    code = cli.main(["list"])
    out = capsys.readouterr().out
    assert code == 0
    for name in ("Password Coach", "Port Check", "Mail Check", "File Lock",
                 "Login Guard", "Folder Vault", "Packet Lens"):
        assert name in out


def test_version(capsys):
    assert cli.main(["--version"]) == 0
    assert "Cyber Security Tools 3.0.0" in capsys.readouterr().out


def test_help_and_tool_help(capsys):
    assert cli.main(["help"]) == 0
    assert "commands" in capsys.readouterr().out
    assert cli.main(["help", "port-check"]) == 0
    out = capsys.readouterr().out
    assert "Port Check" in out
    assert "portcheck.py" in out


def test_unknown_command(capsys):
    assert cli.main(["not-a-tool"]) == 2
    assert "unknown tool" in capsys.readouterr().out


def test_config_show_and_json(capsys):
    assert cli.main(["config"]) == 0
    assert "ui.color" in capsys.readouterr().out
    assert cli.main(["config", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ui"]["color"] in {"auto", "always", "never"}


def test_doctor_passes(capsys):
    code = cli.main(["doctor"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "This machine is ready." in out


def test_logs_empty_is_friendly(capsys, tmp_path, monkeypatch):
    config = tmp_path / "config.toml"
    config.write_text(f'[log]\npath = "{(tmp_path / "none.jsonl").as_posix()}"\n', encoding="utf-8")
    monkeypatch.setenv("CYBERTOOLS_CONFIG", str(config))
    code = cli.main(["logs"])
    out = capsys.readouterr().out
    assert code == 0
    assert "No log entries" in out
