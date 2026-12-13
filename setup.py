"""Build hook: bundle the seven tool folders into the wheel.

The source checkout keeps the tools as ordinary top-level folders so each one
still runs on its own (``cd password-coach && python coach.py``). When building
a wheel, copy those folders into ``cybertools/_tools`` so the installed
``cybertools`` command can find them wherever Python installs the package.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

TOOL_DIRS = (
    "password-coach",
    "port-check",
    "mail-check",
    "file-lock",
    "login-guard",
    "folder-vault",
    "packet-lens",
)

IGNORE = shutil.ignore_patterns(
    "__pycache__",
    "*.pyc",
    "*.pyo",
    ".venv",
    "venv",
    ".pytest_cache",
    "*.part",
    "*.unlocked",
)


class BuildPy(build_py):
    def run(self) -> None:  # type: ignore[override]
        super().run()
        root = Path(__file__).resolve().parent
        destination = Path(self.build_lib) / "cybertools" / "_tools"
        for name in TOOL_DIRS:
            source = root / name
            if not source.is_dir():
                continue
            target = destination / name
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(source, target, ignore=IGNORE)


setup(cmdclass={"build_py": BuildPy})
