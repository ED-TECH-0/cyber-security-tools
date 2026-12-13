"""Run, demo, check and inspect the seven tools."""

from __future__ import annotations

import re
import subprocess
import sys
import time

from . import __version__, ui
from .config import Config
from .logs import JsonLogger, redact_args
from .registry import ALIASES, TOOLS, tool_dir, tool_root, tool_script

COUNT_RE = re.compile(r"(\d+) of (\d+) checks passed")


def prepare_args(tool: dict, args: list[str], config: Config) -> list[str]:
    """Apply configured defaults and launcher-wide flags, without surprising the tool."""
    prepared = list(args)
    if not prepared and tool["key"] in config.defaults:
        prepared = list(config.defaults[tool["key"]])
    flags: list[str] = []
    if config.quiet and not any(item in ("-q", "--quiet") for item in prepared):
        flags.append("--quiet")
    if config.color == "never" and "--no-color" not in prepared:
        flags.append("--no-color")
    return [*flags, *prepared]


def run_tool(tool: dict, args: list[str], config: Config, logger: JsonLogger | None = None) -> int:
    script = tool_script(tool)
    if not script.exists():
        print(ui.bad(f"ERROR: {tool['name']} is missing: {script}"))
        print(ui.dim("       Set CYBERTOOLS_HOME to the folder that holds the tool directories."))
        return 1
    prepared = prepare_args(tool, args, config)
    cmd = [sys.executable, str(script), *prepared]
    started = time.monotonic()
    if logger:
        logger.log("tool.start", tool=tool["key"], args=redact_args(prepared), cwd=str(script.parent))
    try:
        code = subprocess.run(cmd, cwd=script.parent).returncode
    except KeyboardInterrupt:
        print()
        print(ui.warn("Stopped."))
        code = 130
    except OSError as err:
        print(ui.bad(f"ERROR: could not start {tool['name']}: {err}"))
        code = 1
    if logger:
        logger.log(
            "tool.finish",
            tool=tool["key"],
            exit=code,
            duration_ms=round((time.monotonic() - started) * 1000, 1),
        )
    return code


def _select_tools(names: list[str]) -> list[dict] | None:
    if not names:
        return list(TOOLS)
    selected: list[dict] = []
    for name in names:
        tool = ALIASES.get(name.lower())
        if tool is None:
            print(ui.bad(f"ERROR: no such tool: {name}"))
            return None
        if tool not in selected:
            selected.append(tool)
    return selected


def run_demo(names: list[str], config: Config, logger: JsonLogger | None = None) -> int:
    selected = _select_tools(names)
    if selected is None:
        return 2
    failures = 0
    for index, tool in enumerate(selected, 1):
        print()
        print(ui.bold(f"[{index}/{len(selected)}] {tool['name']}"))
        print(ui.rule())
        code = run_tool(tool, list(tool["demo"]), config, logger)
        if code == 0:
            print(ui.ok(f"  OK  {tool['name']} demo finished."))
        else:
            failures += 1
            print(ui.bad(f"  FAIL  {tool['name']} demo exited with code {code}."))
            print(ui.dim(f"        Try: {tool['example']}"))
    print()
    if failures:
        print(ui.bad(f"{failures} of {len(selected)} demos failed."))
        if logger:
            logger.log("demo.finish", tools=[t["key"] for t in selected], failures=failures)
        return 1
    print(ui.ok(f"All {len(selected)} demos finished."))
    if logger:
        logger.log("demo.finish", tools=[t["key"] for t in selected], failures=0)
    return 0


def run_checks(config: Config, logger: JsonLogger | None = None) -> int:
    ui.banner(__version__)
    failures = 0
    for tool in TOOLS:
        print(ui.bold(f"  {tool['name']}"))
        check = tool_dir(tool) / "check.py"
        if not check.exists():
            print(ui.bad("    FAIL  check.py is missing"))
            failures += 1
            continue
        try:
            done = subprocess.run(
                [sys.executable, "check.py"],
                cwd=tool_dir(tool),
                capture_output=True,
                text=True,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            print(ui.bad("    FAIL  timed out after 300 seconds"))
            failures += 1
            continue
        match = COUNT_RE.search(done.stdout)
        if done.returncode == 0 and match and match.group(1) == match.group(2):
            print(ui.ok(f"    PASS  {match.group(1)}/{match.group(2)} checks"))
        else:
            failures += 1
            print(ui.bad(f"    FAIL  exit {done.returncode}"))
            for line in (done.stdout or done.stderr).strip().splitlines()[-3:]:
                print(ui.dim("          " + line))
    print()
    if failures:
        print(ui.bad(f"{failures} of {len(TOOLS)} tools have failing checks."))
        if logger:
            logger.log("check.finish", failures=failures, total=len(TOOLS))
        return 1
    print(ui.ok(f"All {len(TOOLS)} tools pass their checks."))
    if logger:
        logger.log("check.finish", failures=0, total=len(TOOLS))
    return 0


def run_doctor(config: Config, logger: JsonLogger | None = None) -> int:
    ui.banner(__version__)
    problems = 0

    version = sys.version_info
    if version >= (3, 10):
        print(ui.ok(f"  OK    Python {version.major}.{version.minor}.{version.micro}"))
    else:
        problems += 1
        print(ui.bad(f"  FAIL  Python {version.major}.{version.minor} found; 3.10 or newer is needed."))

    try:
        import cryptography
        from importlib.metadata import version as package_version

        print(ui.ok(f"  OK    cryptography {package_version('cryptography')} installed"))
    except Exception:
        problems += 1
        print(ui.warn("  WARN  cryptography is not installed."))
        print(ui.dim("        File Lock and Folder Vault need it: pip install -e '.[crypto]'"))

    try:
        from importlib.metadata import version as package_version

        print(ui.ok(f"  OK    cybertools {package_version('cybertools')} installed"))
    except Exception:
        print(ui.dim(f"  INFO  running from source (cybertools {__version__})"))

    root = tool_root()
    print(ui.dim(f"  INFO  tool root: {root}"))
    for tool in TOOLS:
        script = tool_script(tool)
        if script.exists() and (tool_dir(tool) / "check.py").exists():
            print(ui.ok(f"  OK    {tool['name']:<20} {tool['key']}/"))
        else:
            problems += 1
            print(ui.bad(f"  FAIL  {tool['name']:<20} missing files in {tool['key']}/"))

    print(ui.dim(f"  INFO  config: {config.source}"))
    if config.errors:
        for error in config.errors:
            print(ui.warn(f"  WARN  config: {error}"))
    print(ui.dim(f"  INFO  log: {config.log_path if config.log_enabled else 'disabled'}"))

    print()
    if problems:
        print(ui.bad(f"{problems} problem(s) found."))
        if logger:
            logger.log("doctor.finish", problems=problems)
        return 1
    print(ui.ok("This machine is ready."))
    print(ui.dim("  Next: cybertools list   or   cybertools demo"))
    if logger:
        logger.log("doctor.finish", problems=0)
    return 0


def list_tools() -> None:
    ui.banner(__version__)
    rows = []
    for number, tool in enumerate(TOOLS, 1):
        rows.append((number, tool["name"], tool["key"] + "/", tool["blurb"]))
    print(ui.table(("#", "Tool", "Folder", "What it does"), rows))
    print()
    print(ui.dim("  Run one:"), "cybertools <tool> [args]")
    print(ui.dim("  Example:"), TOOLS[0]["example"])
    print(ui.dim("  Help:   "), "cybertools <tool> --help")
    print()


def show_tool_help(tool: dict) -> None:
    ui.banner(__version__)
    print(ui.bold(f"  {tool['name']}"))
    print(f"  {tool['blurb']}")
    print()
    print(ui.dim("  folder:"), tool_dir(tool))
    print(ui.dim("  script:"), tool_script(tool))
    print(ui.dim("  run:   "), tool["example"])
    print()
    print("  Pass any tool option after the tool name; for example:")
    print(f"    {tool['example']} --help")
    print()
    print(ui.dim("  Full help is printed by the tool itself: cybertools <tool> --help"))
