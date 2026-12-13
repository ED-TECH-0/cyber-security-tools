from __future__ import annotations

from cybertools.registry import ALIASES, BY_KEY, TOOLS, TOOL_DIRS, tool_dir, tool_root, tool_script


def test_seven_tools_with_unique_aliases():
    assert len(TOOLS) == 7
    assert len(TOOL_DIRS) == 7
    assert len(ALIASES) == len(set(ALIASES))
    assert set(BY_KEY) == set(TOOL_DIRS)


def test_every_tool_has_the_same_shape():
    for tool in TOOLS:
        assert {"key", "aliases", "name", "script", "blurb", "example", "demo"} <= set(tool)
        assert tool["script"].startswith(tool["key"] + "/")
        assert tool["demo"] == ["--demo"]
        assert str(tool["key"][0]).isdigit() is False


def test_tool_root_and_scripts_exist():
    root = tool_root()
    assert (root / "password-coach" / "coach.py").is_file()
    for tool in TOOLS:
        assert tool_script(tool).is_file(), tool["name"]
        assert tool_dir(tool).is_dir(), tool["name"]


def test_numeric_aliases_are_kept():
    assert ALIASES["1"] is BY_KEY["password-coach"]
    assert ALIASES["7"] is BY_KEY["packet-lens"]
