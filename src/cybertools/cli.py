"""Command-line entry point for `cybertools` and `python -m cybertools`."""

from __future__ import annotations

import json
import sys

from . import __version__, ui
from .config import Config, load_config, write_default_config
from .logs import JsonLogger
from .registry import ALIASES, TOOLS, tool_root
from .runner import (
    list_tools,
    run_checks,
    run_demo,
    run_doctor,
    run_tool,
    show_tool_help,
)

HELP = """\
usage: cybertools [command] [args...]

commands
  list                     list the seven tools
  <tool> [args...]         run a tool (names and aliases below)
  demo [tool ...]          run the quick demo of all or some tools
  check                    run every tool's checker
  doctor                   check Python, cryptography, config and project files
  config [--init]          show the configuration, or write a starter file
  logs [--tail N]          show the launcher's structured log
  menu                     open the interactive menu (default in a terminal)
  version                  print the version
  help [tool]              this help, or a short page for one tool

tools
{lines}

examples
{examples}

Every tool has its own help: cybertools <tool> --help
Configuration: ~/.cybertools.toml (override with CYBERTOOLS_CONFIG)
"""


def _help_text() -> str:
    width = max(len(tool["key"]) for tool in TOOLS)
    lines = []
    for tool in TOOLS:
        aliases = ", ".join(a for a in tool["aliases"] if not a.isdigit())
        lines.append(f"  {tool['key']:<{width}}  {tool['blurb']}\n  {'':<{width}}  aliases: {aliases}")
    examples = "\n".join("  " + tool["example"] for tool in TOOLS)
    return HELP.format(lines="\n".join(lines), examples=examples)


def print_help() -> None:
    ui.banner(__version__)
    print(_help_text())


def _warn_config(config: Config) -> None:
    for error in config.errors:
        print(ui.warn(f"WARN  config: {error}"), file=sys.stderr)


def cmd_config(args: list[str], config: Config) -> int:
    if "--init" in args:
        force = "--force" in args
        try:
            target = write_default_config(config.source, force=force)
        except FileExistsError as err:
            print(ui.bad(f"ERROR: {err}"))
            return 1
        except OSError as err:
            print(ui.bad(f"ERROR: could not write {config.source}: {err}"))
            return 1
        print(ui.ok(f"OK    wrote {target}"))
        return 0
    if "--json" in args:
        print(json.dumps(config.as_dict(), indent=2, ensure_ascii=False))
        return 0
    ui.banner(__version__)
    print(ui.bold("  Configuration"))
    print(ui.dim(f"  file: {config.source}"))
    print()
    rows = [
        ("ui.color", config.color),
        ("ui.quiet", "true" if config.quiet else "false"),
        ("log.enabled", "true" if config.log_enabled else "false"),
        ("log.path", str(config.log_path)),
        ("defaults", json.dumps(config.defaults) if config.defaults else "(none)"),
    ]
    print(ui.table(("Key", "Value"), rows))
    print()
    if config.errors:
        for error in config.errors:
            print(ui.warn(f"  WARN  {error}"))
        print()
    print(ui.dim("  Write a starter file: cybertools config --init"))
    print(ui.dim("  Location override:    CYBERTOOLS_CONFIG=/path/to/config.toml"))
    return 0


def cmd_logs(args: list[str], config: Config) -> int:
    count = 20
    if "--tail" in args:
        try:
            index = args.index("--tail")
            count = max(1, int(args[index + 1]))
        except (ValueError, IndexError):
            print(ui.bad("ERROR: --tail needs a number, for example --tail 50"))
            return 2
    logger = JsonLogger(config.log_path, config.log_enabled)
    records = logger.tail(count)
    if "--json" in args:
        print(json.dumps(records, indent=2, ensure_ascii=False))
        return 0
    ui.banner(__version__)
    print(ui.dim(f"  {config.log_path}"))
    print()
    if not records:
        print(ui.warn("  No log entries yet. Run a tool or `cybertools demo` first."))
        return 0
    for record in records:
        stamp = str(record.get("ts", ""))
        event = str(record.get("event", "event"))
        rest = {k: v for k, v in record.items() if k not in ("ts", "event")}
        print(f"  {ui.dim(stamp)}  {ui.bold(event):<28} {json.dumps(rest, ensure_ascii=False)}")
    return 0


def menu(config: Config, logger: JsonLogger) -> int:
    while True:
        ui.banner(__version__)
        for number, tool in enumerate(TOOLS, 1):
            print(f"  {number}. {ui.bold(tool['name']):<31} {ui.dim(tool['blurb'])}")
        print()
        print(f"  {ui.info('d')} demo all     {ui.info('c')} check all     "
              f"{ui.info('l')} list tools     {ui.info('q')} quit")
        print()
        try:
            choice = input(ui.bold("  Choose a tool (1-7), or d/c/l/q: ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        print()
        if choice in ("q", "quit", "exit"):
            print(ui.dim("  Bye."))
            return 0
        if choice in ("d", "demo"):
            run_demo([], config, logger)
        elif choice in ("c", "check"):
            run_checks(config, logger)
        elif choice in ("l", "list"):
            list_tools()
        elif choice in ALIASES:
            tool = ALIASES[choice]
            print(ui.bold(f"  {tool['name']}"))
            print(ui.dim(f"  {tool['example']}"))
            print()
            run_tool(tool, [], config, logger)
        else:
            print(ui.warn("  Please choose 1-7, d, c, l or q."))
            continue
        ui.pause()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    no_color = "--no-color" in args
    args = [item for item in args if item != "--no-color"]
    config = load_config()
    color_mode = "never" if no_color else config.color
    ui.set_color(ui.supports_color(no_color, color_mode))
    logger = JsonLogger(config.log_path, config.log_enabled)

    if config.errors:
        _warn_config(config)

    if not args:
        if sys.stdin.isatty():
            return menu(config, logger)
        print_help()
        return 0

    first = args[0].lower()
    if first in ("-h", "--help", "help"):
        if len(args) > 1 and args[1].lower() in ALIASES:
            show_tool_help(ALIASES[args[1].lower()])
        else:
            print_help()
        return 0
    if first in ("-V", "--version", "version"):
        print(f"Cyber Security Tools {__version__}")
        return 0
    if first in ("list", "ls", "--list"):
        list_tools()
        return 0
    if first == "menu":
        return menu(config, logger)
    if first == "demo":
        return run_demo([item.lower() for item in args[1:]], config, logger)
    if first in ("check", "test"):
        return run_checks(config, logger)
    if first == "doctor":
        return run_doctor(config, logger)
    if first == "config":
        return cmd_config(args[1:], config)
    if first in ("logs", "log"):
        return cmd_logs(args[1:], config)
    if first == "run":
        if len(args) < 2:
            print(ui.bad("ERROR: run needs a tool name. Try `cybertools list`."))
            return 2
        args = args[1:]
        first = args[0].lower()
    if first in ALIASES:
        return run_tool(ALIASES[first], args[1:], config, logger)

    print(ui.bad(f"ERROR: unknown tool or command: {args[0]}"))
    print(ui.dim("       Run `cybertools list` to see the tools."))
    return 2


def run() -> None:
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print()
        raise SystemExit(130)


if __name__ == "__main__":
    run()
