"""Structured JSON-lines logging for launcher actions.

One JSON object per line, UTF-8, UTC timestamps, append-only. Values that look
like secrets are redacted before they reach the file.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

SECRET_PATTERN = re.compile(r"(?i)(password|passphrase|secret|token|api[_-]?key)\s*[=:]\s*\S+")


def redact(text: str) -> str:
    return SECRET_PATTERN.sub(lambda m: m.group(0).split(m.group(1))[0] + m.group(1) + "=[redacted]", text)


def redact_args(args: list[str]) -> list[str]:
    cleaned: list[str] = []
    hide_next = False
    for item in args:
        if hide_next:
            cleaned.append("[redacted]")
            hide_next = False
            continue
        if item.lower() in {"--password", "--passphrase", "--secret", "--token"}:
            cleaned.append(item)
            hide_next = True
            continue
        cleaned.append(redact(item))
    return cleaned


class JsonLogger:
    """Append structured events to a JSON-lines file.

    Logging is best-effort: a read-only or missing location must never stop a
    security tool from running, so write failures are swallowed after the first
    attempt to create the file.
    """

    def __init__(self, path: Path | None, enabled: bool = True):
        self.path = Path(path).expanduser() if path else None
        self.enabled = bool(enabled and self.path)
        self._broken = False

    def log(self, event: str, **fields) -> None:
        if not self.enabled or self._broken or self.path is None:
            return
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
            **fields,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        except OSError:
            self._broken = True

    def tail(self, count: int = 20) -> list[dict]:
        if not self.enabled or self.path is None or not self.path.exists():
            return []
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        records: list[dict] = []
        for line in lines[-max(count, 0):]:
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                records.append(value)
        return records
