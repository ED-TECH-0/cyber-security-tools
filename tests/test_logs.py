from __future__ import annotations

import json
from pathlib import Path

from cybertools.logs import JsonLogger, redact, redact_args


def test_writes_one_json_object_per_line(tmp_path: Path):
    path = tmp_path / "state" / "tools.jsonl"
    logger = JsonLogger(path)
    logger.log("tool.start", tool="port-check", args=["127.0.0.1"])
    logger.log("tool.finish", tool="port-check", exit=0, duration_ms=12.5)

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["event"] == "tool.start"
    assert first["tool"] == "port-check"
    assert first["ts"].endswith("+00:00")


def test_tail_returns_newest_records_and_skips_junk(tmp_path: Path):
    path = tmp_path / "tools.jsonl"
    path.write_text(
        '{"event":"one"}\nnot json\n{"event":"two"}\n{"event":"three"}\n',
        encoding="utf-8",
    )
    logger = JsonLogger(path)
    events = [record["event"] for record in logger.tail(2)]
    assert events == ["two", "three"]


def test_disabled_logger_writes_nothing(tmp_path: Path):
    path = tmp_path / "tools.jsonl"
    JsonLogger(path, enabled=False).log("tool.start", tool="x")
    assert not path.exists()


def test_redacts_secret_values():
    text = redact("login password=hunter2 token: abc123")
    assert "hunter2" not in text
    assert "abc123" not in text
    assert "[redacted]" in text


def test_redacts_secret_flags():
    assert redact_args(["info", "--password", "hunter2", "file.enc"]) == [
        "info",
        "--password",
        "[redacted]",
        "file.enc",
    ]
    assert redact_args(["--token=abc123"]) == ["--token=[redacted]"]
