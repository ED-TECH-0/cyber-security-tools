"""Configuration for the Cyber Security Tools launcher.

The launcher reads ``~/.cybertools.toml`` (override with ``CYBERTOOLS_CONFIG``).
Every setting has a safe default, and a broken or partial file never stops a
tool from running: problems are collected in ``Config.errors`` and reported by
``cybertools doctor`` / ``cybertools config``.

Example::

    [ui]
    color = "auto"          # auto | always | never
    quiet = false

    [log]
    enabled = true
    path = "~/.local/state/cybertools/cybertools.jsonl"

    [defaults]
    port-check = ["127.0.0.1", "--common"]
"""

from __future__ import annotations

import importlib
import os
import sys

from dataclasses import dataclass, field
from pathlib import Path

# tomllib is in the standard library from 3.11; the packaging metadata pulls
# in tomli on 3.10. Importing through importlib keeps both paths valid.
tomllib = importlib.import_module("tomllib" if sys.version_info >= (3, 11) else "tomli")

DEFAULT_CONFIG = """\
# Cyber Security Tools configuration
# Location: ~/.cybertools.toml (or $CYBERTOOLS_CONFIG)

[ui]
# auto = colour only in a terminal; always; never
color = "auto"
quiet = false

[log]
enabled = true
# path = "~/.local/state/cybertools/cybertools.jsonl"

# Optional default arguments used when a tool is started with no arguments.
# [defaults]
# port-check = ["127.0.0.1", "--common"]
# packet-lens = ["data/office.pcap", "--summary"]
"""

VALID_COLORS = {"auto", "always", "never"}


def default_config_path() -> Path:
    override = os.environ.get("CYBERTOOLS_CONFIG")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".cybertools.toml"


def default_state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME")
    if base:
        return Path(base).expanduser() / "cybertools"
    return Path.home() / ".local" / "state" / "cybertools"


def default_log_path() -> Path:
    return default_state_dir() / "cybertools.jsonl"


@dataclass
class Config:
    color: str = "auto"
    quiet: bool = False
    log_enabled: bool = True
    log_path: Path = field(default_factory=default_log_path)
    defaults: dict[str, list[str]] = field(default_factory=dict)
    source: Path | None = None
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "source": str(self.source) if self.source else None,
            "ui": {"color": self.color, "quiet": self.quiet},
            "log": {"enabled": self.log_enabled, "path": str(self.log_path)},
            "defaults": self.defaults,
            "errors": self.errors,
        }


def _as_bool(value, name: str, errors: list[str], default: bool) -> bool:
    if isinstance(value, bool):
        return value
    errors.append(f"{name} should be true or false")
    return default


def _as_color(value, errors: list[str]) -> str:
    if isinstance(value, str) and value.lower() in VALID_COLORS:
        return value.lower()
    errors.append('ui.color should be one of "auto", "always" or "never"')
    return "auto"


def load_config(path: Path | None = None) -> Config:
    config = Config(source=Path(path).expanduser() if path else default_config_path())
    if not config.source.exists():
        return config
    try:
        data = tomllib.loads(config.source.read_text(encoding="utf-8"))
    except OSError as err:
        config.errors.append(f"could not read {config.source}: {err}")
        return config
    except tomllib.TOMLDecodeError as err:
        config.errors.append(f"{config.source} is not valid TOML: {err}")
        return config

    ui = data.get("ui", {})
    if isinstance(ui, dict):
        if "color" in ui:
            config.color = _as_color(ui["color"], config.errors)
        if "quiet" in ui:
            config.quiet = _as_bool(ui["quiet"], "ui.quiet", config.errors, config.quiet)
    else:
        config.errors.append("[ui] should be a table")

    log = data.get("log", {})
    if isinstance(log, dict):
        if "enabled" in log:
            config.log_enabled = _as_bool(log["enabled"], "log.enabled", config.errors, config.log_enabled)
        if "path" in log and isinstance(log["path"], str) and log["path"].strip():
            config.log_path = Path(log["path"]).expanduser()
        elif "path" in log:
            config.errors.append("log.path should be a non-empty string")
    else:
        config.errors.append("[log] should be a table")

    defaults = data.get("defaults", {})
    if isinstance(defaults, dict):
        for tool, value in defaults.items():
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                config.errors.append(f"defaults.{tool} should be an array of strings")
                continue
            config.defaults[str(tool)] = list(value)
    else:
        config.errors.append("[defaults] should be a table")
    return config


def write_default_config(path: Path | None = None, force: bool = False) -> Path:
    target = Path(path).expanduser() if path else default_config_path()
    if target.exists() and not force:
        raise FileExistsError(f"{target} already exists (use --force to replace it)")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(DEFAULT_CONFIG, encoding="utf-8")
    return target
