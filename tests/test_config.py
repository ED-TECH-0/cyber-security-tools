from __future__ import annotations

from pathlib import Path

from cybertools.config import Config, default_log_path, load_config, write_default_config


def test_defaults_without_a_file(tmp_path: Path):
    missing = tmp_path / "nope.toml"
    config = load_config(missing)
    assert config.color == "auto"
    assert config.quiet is False
    assert config.log_enabled is True
    assert config.log_path == default_log_path()
    assert config.defaults == {}
    assert config.errors == []


def test_reads_all_sections(tmp_path: Path):
    path = tmp_path / "config.toml"
    path.write_text(
        """
[ui]
color = "never"
quiet = true

[log]
enabled = false
path = "~/logs/tools.jsonl"

[defaults]
port-check = ["127.0.0.1", "--common"]
packet-lens = ["data/office.pcap", "--summary"]
""",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.color == "never"
    assert config.quiet is True
    assert config.log_enabled is False
    assert config.log_path == Path("~/logs/tools.jsonl").expanduser()
    assert config.defaults["port-check"] == ["127.0.0.1", "--common"]
    assert config.errors == []


def test_bad_values_never_stop_the_launcher(tmp_path: Path):
    path = tmp_path / "broken.toml"
    path.write_text(
        """
[ui]
color = "rainbow"
quiet = "yes"

[log]
enabled = 1

[defaults]
mail-check = "data/inbox"
""",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.color == "auto"
    assert config.quiet is False
    assert config.log_enabled is True
    assert "mail-check" not in config.defaults
    assert len(config.errors) == 4


def test_invalid_toml_is_reported(tmp_path: Path):
    path = tmp_path / "bad.toml"
    path.write_text("[ui\ncolor = ", encoding="utf-8")
    config = load_config(path)
    assert config.errors
    assert "not valid TOML" in config.errors[0]


def test_write_default_config_refuses_to_overwrite(tmp_path: Path):
    target = tmp_path / "config.toml"
    written = write_default_config(target)
    assert written == target
    assert "color" in target.read_text(encoding="utf-8")
    try:
        write_default_config(target)
    except FileExistsError:
        pass
    else:
        raise AssertionError("expected FileExistsError")
    write_default_config(target, force=True)


def test_as_dict_is_json_friendly(tmp_path: Path):
    config = load_config(tmp_path / "missing.toml")
    data = config.as_dict()
    assert data["ui"]["color"] == "auto"
    assert data["log"]["enabled"] is True
    assert isinstance(data["errors"], list)


def test_config_type_defaults():
    config = Config()
    assert config.source is None
    assert config.log_path == default_log_path()
