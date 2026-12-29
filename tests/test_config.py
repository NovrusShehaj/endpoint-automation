from __future__ import annotations

import ast
import re
from dataclasses import fields
from pathlib import Path

import pytest

from endpointctl import config as config_module
from endpointctl.config import (
    ConfigError,
    DiskConfig,
    EncryptionConfig,
    LoggingConfig,
    ProcessConfig,
    SecurityConfig,
    default_config,
    load_config,
    remediation_enabled,
)


def write_config(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "endpointctl.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_defaults_are_os_correct(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_module.os, "name", "posix")
    assert config_module.default_disk_paths() == ("/",)
    monkeypatch.setattr(config_module.os, "name", "nt")
    assert config_module.default_disk_paths() == ("C:\\",)


def test_default_threshold_preserved() -> None:
    assert default_config().disk.warning_threshold == 85


def test_toml_file_overrides_defaults(tmp_path: Path) -> None:
    path = write_config(
        tmp_path,
        """
        [disk]
        paths = ["/", "/home"]
        warning_threshold = 70

        [process]
        timeout_seconds = 5
        """,
    )
    config = load_config(path)
    assert config.disk.paths == ("/", "/home")
    assert config.disk.warning_threshold == 70
    assert config.process.timeout_seconds == 5.0
    assert config.source == path


def test_env_overrides_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write_config(tmp_path, "[disk]\nwarning_threshold = 70\n")
    monkeypatch.setenv("ENDPOINTCTL_DISK_WARNING_THRESHOLD", "42")
    assert load_config(path).disk.warning_threshold == 42


def test_missing_explicit_config_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "absent.toml")


@pytest.mark.parametrize(
    "body",
    [
        "[disk]\nwarning_threshold = 0\n",
        "[disk]\nwarning_threshold = 100\n",
        "[disk]\nwarning_threshold = 'high'\n",
        "[disk]\npaths = ['relative/path']\n",
        "[disk]\npaths = []\n",
        "[process]\ntimeout_seconds = 0\n",
        "[process]\ntimeout_seconds = -3\n",
        "[logging]\nmax_bytes = 0\n",
        "[logging]\nbackup_count = -1\n",
        "[security]\nprotection_processes = []\n",
        "[security]\nprotection_processes = ['.exe']\n",
        "[unknown]\nkey = 1\n",
        "[disk]\npaths = 'not-a-list'\n",
    ],
)
def test_invalid_configuration_fails_startup(tmp_path: Path, body: str) -> None:
    path = write_config(tmp_path, body)
    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize(
    "body",
    [
        "[disk]\nwarnign_threshold = 70\n",
        "[encryption]\nwindows_volume = ['C:']\n",
        "[security]\nprotection_process = ['clamd']\n",
        "[process]\ntimeout = 5\n",
        "[logging]\nfile_path = '/tmp/endpoint.log'\n",
    ],
)
def test_unknown_keys_inside_a_section_fail_startup(tmp_path: Path, body: str) -> None:
    path = write_config(tmp_path, body)
    with pytest.raises(ConfigError, match="unknown key"):
        load_config(path)


def test_invalid_toml_syntax_is_reported(tmp_path: Path) -> None:
    path = write_config(tmp_path, "[disk\n")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(path)


def test_windows_absolute_paths_accepted_on_any_host(tmp_path: Path) -> None:
    path = write_config(tmp_path, '[disk]\npaths = ["C:\\\\"]\n')
    assert load_config(path).disk.paths == ("C:\\",)


def test_invalid_env_value_fails_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENDPOINTCTL_PROCESS_TIMEOUT", "soon")
    with pytest.raises(ConfigError, match="ENDPOINTCTL_PROCESS_TIMEOUT"):
        load_config()


def test_process_names_are_normalised(tmp_path: Path) -> None:
    path = write_config(
        tmp_path, "[security]\nprotection_processes = ['  MsMpEng.EXE  ', 'falcond']\n"
    )
    assert load_config(path).security.protection_processes == ("msmpeng", "falcond")


def test_process_names_are_deduplicated_after_normalisation(tmp_path: Path) -> None:
    path = write_config(
        tmp_path, "[security]\nprotection_processes = ['MsMpEng', 'msmpeng.exe', 'falcond']\n"
    )
    assert load_config(path).security.protection_processes == ("msmpeng", "falcond")


def test_dot_exe_alone_names_the_offending_entry(tmp_path: Path) -> None:
    path = write_config(tmp_path, "[security]\nprotection_processes = ['.exe']\n")
    with pytest.raises(ConfigError, match=r"protection_processes.*'\.exe'"):
        load_config(path)


def test_unknown_key_error_names_the_config_file(tmp_path: Path) -> None:
    path = write_config(tmp_path, "[disk]\nwarnign_threshold = 70\n")
    with pytest.raises(ConfigError, match=re.escape(str(path))):
        load_config(path)


def test_section_keys_match_the_config_dataclasses() -> None:
    """Adding a config field without adding its key to _SECTION_KEYS fails here."""
    classes = {
        "disk": DiskConfig,
        "encryption": EncryptionConfig,
        "security": SecurityConfig,
        "process": ProcessConfig,
        "logging": LoggingConfig,
    }
    expected = {name: frozenset(f.name for f in fields(cls)) for name, cls in classes.items()}
    assert dict(config_module._SECTION_KEYS) == expected  # noqa: SLF001


def test_apply_document_only_reads_declared_section_keys() -> None:
    """Every key _apply_document reads must be declared, or startup would reject it."""
    source = (Path(config_module.__file__)).read_text(encoding="utf-8")
    tree = ast.parse(source)
    applies = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_apply_document"
    )
    read: set[str] = set()
    for node in ast.walk(applies):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            read.add(node.args[0].value)
    declared = set().union(*config_module._SECTION_KEYS.values())  # noqa: SLF001
    assert read == declared


@pytest.mark.parametrize(
    ("value", "expected"),
    [("1", True), ("true", True), ("YES", True), ("0", False), ("", False), ("maybe", False)],
)
def test_remediation_flag_fails_closed(value: str, expected: bool) -> None:
    assert remediation_enabled({"ENDPOINTCTL_ENABLE_REMEDIATION": value}) is expected


def test_remediation_disabled_when_unset() -> None:
    assert remediation_enabled({}) is False
    assert default_config().remediation.enabled is False


def test_log_file_default_is_not_the_working_directory() -> None:
    log_file = default_config().logging.file
    assert log_file.is_absolute()
    assert Path.cwd() not in log_file.parents


def test_default_logging_config_applies_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENDPOINTCTL_LOG_FILE", "/tmp/endpoint-test.log")
    monkeypatch.setenv("ENDPOINTCTL_LOG_MAX_BYTES", "1234")
    monkeypatch.setenv("ENDPOINTCTL_LOG_BACKUP_COUNT", "2")
    logging_config = config_module.default_logging_config()
    assert logging_config.file == Path("/tmp/endpoint-test.log")
    assert logging_config.max_bytes == 1234
    assert logging_config.backup_count == 2


def test_default_logging_config_rejects_invalid_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENDPOINTCTL_LOG_MAX_BYTES", "0")
    with pytest.raises(ConfigError):
        config_module.default_logging_config()
