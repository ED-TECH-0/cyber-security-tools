from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from cybertools.registry import TOOLS

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("tool", TOOLS, ids=[tool["key"] for tool in TOOLS])
def test_each_tool_checker_passes(tool):
    script = ROOT / tool["script"]
    result = subprocess.run(
        [sys.executable, "check.py"],
        cwd=script.parent,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-1000:]
    assert "checks passed." in result.stdout
