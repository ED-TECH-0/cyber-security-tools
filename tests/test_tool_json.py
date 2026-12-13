from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
from pathlib import Path

from cybertools.registry import BY_KEY

ROOT = Path(__file__).resolve().parents[1]


def run_json(tool_key: str, args: list[str], timeout: int = 120) -> dict:
    tool = BY_KEY[tool_key]
    script = ROOT / tool["script"]
    result = subprocess.run(
        [sys.executable, script.name, *args],
        cwd=script.parent,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


def test_password_coach_json_never_contains_a_password():
    tool = BY_KEY["password-coach"]
    script = ROOT / tool["script"]
    text = (script.parent / "data" / "practice-passwords.csv").read_text(encoding="utf-8")
    rows = list(csv.DictReader(io.StringIO(text)))
    result = subprocess.run(
        [sys.executable, script.name, "--file", "data/practice-passwords.csv", "--json"],
        cwd=script.parent,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["count"] >= 15
    for row in rows:
        assert row["password"] not in result.stdout


def test_mail_check_json_summary():
    data = run_json("mail-check", ["data/inbox", "--json"])
    assert data["count"] == 10
    assert data["summary"]["phishing"] == 6
    assert data["summary"]["genuine"] == 4


def test_packet_lens_json_summary():
    data = run_json("packet-lens", ["data/office.pcap", "--json", "--top", "3"])
    assert data["count"] == 196
    assert data["summary"]["protocols"]["TCP"] == 142


def test_file_lock_info_json_needs_no_password():
    data = run_json("file-lock", ["info", "data/plan.txt.enc", "--json"])
    assert data["magic"] == "FLCK"
    assert data["success"] is True


def test_folder_vault_compare_json():
    data = run_json("folder-vault", ["compare", "data/company-docs", "data/company-docs", "--json"])
    assert data["same"] == 12
    assert data["changed"] == 0


def test_login_guard_replay_json(tmp_path: Path):
    tool = BY_KEY["login-guard"]
    script = ROOT / tool["script"]
    log = tmp_path / "replay.jsonl"
    result = subprocess.run(
        [sys.executable, script.name, "--replay", "data/login-events.csv", "--log", str(log), "--json"],
        cwd=script.parent,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["mode"] == "replay"
    assert data["total"] > 0
    assert log.exists()
