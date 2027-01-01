"""Encryption parsing, including the false-positive this release exists to fix."""

from __future__ import annotations

import pytest
from helpers import FakeToolResult

from endpointctl.config import default_config
from endpointctl.models import Status
from endpointctl.scanner import encryption as encryption_module
from endpointctl.scanner.encryption import (
    check_encryption,
    parse_fdesetup_status,
    parse_lsblk_json,
    parse_manage_bde_status,
)


def test_bitlocker_off_is_not_encrypted(fixture_text) -> None:
    """Regression lock: the old substring check reported this output as encrypted."""
    text = fixture_text("manage_bde_off.txt")
    assert "on" in text.lower()  # inside "Protection Off"/"Conversion"
    assert "encrypted" in text.lower()  # "Percentage Encrypted: 0.0%"

    state = parse_manage_bde_status(text)
    assert state.encrypted is False
    assert state.fields["percentage_encrypted"] == "0.0%"


def test_bitlocker_on_is_encrypted(fixture_text) -> None:
    state = parse_manage_bde_status(fixture_text("manage_bde_on.txt"))
    assert state.encrypted is True
    assert state.fields["conversion_status"] == "Fully Encrypted"


def test_suspended_bitlocker_is_not_encrypted(fixture_text) -> None:
    """Fully encrypted but unprotected: the key is not protected, so not compliant."""
    state = parse_manage_bde_status(fixture_text("manage_bde_suspended.txt"))
    assert state.encrypted is False


def test_unrecognised_bitlocker_output_is_unknown(fixture_text) -> None:
    state = parse_manage_bde_status(fixture_text("manage_bde_unrecognised.txt"))
    assert state.encrypted is None
    assert "Protection Status" in state.detail


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("fdesetup_on.txt", True),
        ("fdesetup_off.txt", False),
        ("fdesetup_in_progress.txt", True),
        ("fdesetup_deferred.txt", False),
        ("fdesetup_unrecognised.txt", None),
    ],
)
def test_filevault_parsing(fixture_text, name: str, expected: bool | None) -> None:
    assert parse_fdesetup_status(fixture_text(name)).encrypted is expected


def test_filevault_progress_is_captured(fixture_text) -> None:
    state = parse_fdesetup_status(fixture_text("fdesetup_in_progress.txt"))
    assert state.fields["percent_completed"] == "42"


def test_unknown_platform_is_unsupported_not_a_guess(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(encryption_module.platform, "system", lambda: "FreeBSD")
    result = check_encryption(default_config())
    assert result.status is Status.UNSUPPORTED
    assert result.data["detector"] is None
    assert "encrypted" not in result.data


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("lsblk_luks_lvm.json", True),
        ("lsblk_luks_plain.json", True),
        ("lsblk_dmcrypt_plain.json", True),
        ("lsblk_btrfs_multimount.json", True),
        ("lsblk_unencrypted.json", False),
    ],
)
def test_luks_parsing(fixture_text, name: str, expected: bool | None) -> None:
    assert parse_lsblk_json(fixture_text(name)).encrypted is expected


def test_luks_lvm_reports_the_root_device(fixture_text) -> None:
    state = parse_lsblk_json(fixture_text("lsblk_luks_lvm.json"))
    assert state.fields["devices"] == ["vg-root"]
    assert state.fields["device"] == "vg-root"
    assert state.fields["fstype"] == "ext4"


def test_multiple_mountpoints_still_find_root(fixture_text) -> None:
    """Btrfs subvolumes can put a non-root mount first in the old MOUNTPOINT column."""
    state = parse_lsblk_json(fixture_text("lsblk_btrfs_multimount.json"))
    assert state.encrypted is True
    assert state.fields["devices"] == ["cryptroot"]
    assert state.fields["fstype"] == "btrfs"


def test_lsblk_without_root_is_unknown(fixture_text) -> None:
    state = parse_lsblk_json(fixture_text("lsblk_no_root.json"))
    assert state.encrypted is None
    assert "/" in state.detail


def test_lsblk_unrecognised_output_is_unknown(fixture_text) -> None:
    state = parse_lsblk_json(fixture_text("lsblk_unrecognised.txt"))
    assert state.encrypted is None
    assert "JSON" in state.detail


def test_linux_scan_uses_lsblk_json(monkeypatch: pytest.MonkeyPatch, fixture_text) -> None:
    calls: list[list[str]] = []

    def fake_run(argv, timeout):  # test double
        calls.append(list(argv))
        return FakeToolResult(stdout=fixture_text("lsblk_luks_plain.json"))

    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(encryption_module, "run_os_tool", fake_run)

    result = check_encryption(default_config())
    assert calls == [["lsblk", "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINTS"]]
    assert result.status is Status.OK
    assert result.data["detector"] == "lsblk"
    assert result.data["encrypted"] is True


def test_linux_falls_back_to_legacy_mountpoint_column(
    monkeypatch: pytest.MonkeyPatch, fixture_text
) -> None:
    calls: list[list[str]] = []

    def fake_run(argv, timeout):  # test double
        calls.append(list(argv))
        if argv[-1] == "NAME,TYPE,FSTYPE,MOUNTPOINTS":
            return FakeToolResult(returncode=1, stderr="lsblk: unknown column: MOUNTPOINTS")
        return FakeToolResult(stdout=fixture_text("lsblk_luks_plain.json"))

    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(encryption_module, "run_os_tool", fake_run)

    result = check_encryption(default_config())
    assert calls == [
        ["lsblk", "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINTS"],
        ["lsblk", "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINT"],
    ]
    assert result.status is Status.OK
    assert result.data["encrypted"] is True


def test_linux_non_column_failure_is_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv, timeout):  # test double
        calls.append(list(argv))
        return FakeToolResult(returncode=1, stderr="lsblk: failed to access sysfs directory")

    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(encryption_module, "run_os_tool", fake_run)

    result = check_encryption(default_config())
    assert len(calls) == 1
    assert result.status is Status.ERROR


def test_linux_unencrypted_is_a_warning(monkeypatch: pytest.MonkeyPatch, fixture_text) -> None:
    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        encryption_module,
        "run_os_tool",
        lambda argv, timeout: FakeToolResult(stdout=fixture_text("lsblk_unencrypted.json")),
    )
    result = check_encryption(default_config())
    assert result.status is Status.WARNING
    assert result.data["encrypted"] is False
    assert "root-filesystem encryption is NOT active on /" in result.message


def test_linux_encrypted_message_claims_only_the_root_filesystem(
    monkeypatch: pytest.MonkeyPatch, fixture_text
) -> None:
    """Linux inspects the root filesystem's device chain, not every disk.

    A separate unencrypted /home disk must not be reported as covered by
    "full-disk encryption is active".
    """
    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        encryption_module,
        "run_os_tool",
        lambda argv, timeout: FakeToolResult(stdout=fixture_text("lsblk_luks_plain.json")),
    )
    result = check_encryption(default_config())
    assert result.status is Status.OK
    assert result.message == "root-filesystem encryption is active on /"
    assert "full-disk" not in result.message


def test_windows_message_keeps_full_disk_scope(
    monkeypatch: pytest.MonkeyPatch, fixture_text
) -> None:
    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        encryption_module,
        "run_os_tool",
        lambda argv, timeout: FakeToolResult(stdout=fixture_text("manage_bde_on.txt")),
    )
    result = check_encryption(default_config())
    assert result.message == "full-disk encryption is active on C:"


@pytest.mark.parametrize(
    ("tool_result", "needle"),
    [
        (FakeToolResult(failure="not_found", returncode=None), "not available"),
        (FakeToolResult(failure="timeout", returncode=None), "timed out"),
        (
            FakeToolResult(returncode=1, stderr="lsblk: failed to access sysfs directory"),
            "exited with status 1",
        ),
    ],
)
def test_linux_tool_failures_are_errors_not_false_negatives(
    monkeypatch: pytest.MonkeyPatch, tool_result: FakeToolResult, needle: str
) -> None:
    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(encryption_module, "run_os_tool", lambda argv, timeout: tool_result)

    result = check_encryption(default_config())
    assert result.status is Status.ERROR
    assert result.data["encrypted"] is None
    assert needle in (result.error or "")


def test_windows_scan_uses_status_only(monkeypatch: pytest.MonkeyPatch, fixture_text) -> None:
    calls: list[list[str]] = []

    def fake_run(argv, timeout):  # test double
        calls.append(list(argv))
        return FakeToolResult(stdout=fixture_text("manage_bde_off.txt"))

    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(encryption_module, "run_os_tool", fake_run)

    result = check_encryption(default_config())
    assert calls == [["manage-bde", "-status", "C:"]]
    assert result.status is Status.WARNING
    assert result.data["encrypted"] is False
    assert "NOT active" in result.message


def test_windows_scan_reports_ok_when_protected(
    monkeypatch: pytest.MonkeyPatch, fixture_text
) -> None:
    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        encryption_module,
        "run_os_tool",
        lambda argv, timeout: FakeToolResult(stdout=fixture_text("manage_bde_on.txt")),
    )
    result = check_encryption(default_config())
    assert result.status is Status.OK
    assert result.data["encrypted"] is True


@pytest.mark.parametrize(
    ("tool_result", "needle"),
    [
        (FakeToolResult(failure="not_found", returncode=None), "not available"),
        (FakeToolResult(failure="timeout", returncode=None), "timed out"),
        (FakeToolResult(failure="decode_error", returncode=None), "could not be decoded"),
        (FakeToolResult(returncode=1, stderr="Access is denied."), "exited with status 1"),
    ],
)
def test_tool_failures_are_errors_not_false_negatives(
    monkeypatch: pytest.MonkeyPatch, tool_result: FakeToolResult, needle: str
) -> None:
    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(encryption_module, "run_os_tool", lambda argv, timeout: tool_result)

    result = check_encryption(default_config())
    assert result.status is Status.ERROR
    assert result.data["encrypted"] is None
    assert needle in (result.error or "")


def test_macos_scan(monkeypatch: pytest.MonkeyPatch, fixture_text) -> None:
    calls: list[list[str]] = []

    def fake_run(argv, timeout):  # test double
        calls.append(list(argv))
        return FakeToolResult(stdout=fixture_text("fdesetup_off.txt"))

    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(encryption_module, "run_os_tool", fake_run)

    result = check_encryption(default_config())
    assert calls == [["fdesetup", "status"]]
    assert result.status is Status.WARNING
    assert result.data["encrypted"] is False


def test_scan_never_enables_encryption(monkeypatch: pytest.MonkeyPatch, fixture_text) -> None:
    """No scan path may pass an enabling verb to an OS tool."""
    seen: list[list[str]] = []

    def fake_run(argv, timeout):  # test double
        seen.append(list(argv))
        return FakeToolResult(stdout=fixture_text("manage_bde_on.txt"))

    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(encryption_module, "run_os_tool", fake_run)
    check_encryption(default_config())

    flattened = [token.lower() for argv in seen for token in argv]
    assert "-on" not in flattened
    assert "enable" not in flattened


@pytest.mark.parametrize(
    ("protection", "conversion", "percentage", "expected"),
    [
        ("Protection On", "Encryption in Progress", "37.0%", False),
        ("Protection On", "Encryption Paused", "99.9%", False),
        ("Protection On", "Decryption in Progress", "90.0%", False),
        ("Protection On", "Decryption Paused", "100.0%", False),
        ("Protection On", "Used Space Only Encrypted", "100.0%", True),
        ("Protection On", "Fully Encrypted", "100%", True),
        ("Protection On", "Fully Encrypted", "0.0%", None),
        ("Protection On", "Fully Encrypted", "99.9999999999999999%", None),
        ("Protection On", "Fully Decrypted", "0.0%", None),
        ("Protection On", "Fully Encrypted", "101%", None),
        ("Protection On", "Fully Encrypted", "NaN%", None),
        ("Protection On", "Fully Encrypted", "100,0%", None),
        ("Protection On", "Unknown", "100.0%", None),
        ("Protection On", "", "", None),
        ("Protection On", "Fully Encrypted", "", None),
        ("Protection On�", "Fully Encrypted", "100.0%", None),
        ("Protection Onfoobar", "Fully Encrypted", "100.0%", None),
        ("Protection Off", "", "", False),
        ("Protection Off (1 reboots left)", "Fully Encrypted", "100.0%", False),
        ("Protection Off (15 reboots left)", "Used Space Only Encrypted", "100.0%", False),
        ("Protection Off (unknown)", "Fully Encrypted", "100.0%", None),
        ("Protection Offline", "Fully Encrypted", "100.0%", None),
    ],
)
def test_bitlocker_requires_complete_consistent_evidence(
    protection: str, conversion: str, percentage: str, expected: bool | None
) -> None:
    output = f"Protection Status: {protection}\n"
    if conversion:
        output += f"Conversion Status: {conversion}\n"
    if percentage:
        output += f"Percentage Encrypted: {percentage}\n"
    assert parse_manage_bde_status(output).encrypted is expected


@pytest.mark.parametrize(
    "extra",
    [
        "Protection Status: Protection Off",
        "Protection Status: Protection On",
        "Conversion Status: Fully Decrypted",
        "Percentage Encrypted: 0%",
    ],
)
def test_repeated_critical_fields_cannot_silently_override_state(fixture_text, extra: str) -> None:
    state = parse_manage_bde_status(fixture_text("manage_bde_on.txt") + "\n" + extra)
    assert state.encrypted is None
    assert "repeated" in state.detail


def test_windows_incomplete_conversion_is_warning_not_completed_encryption(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands: list[list[str]] = []

    def fake_run(argv, timeout):
        commands.append(list(argv))
        return FakeToolResult(
            stdout=(
                "Protection Status: Protection On\n"
                "Conversion Status: Encryption in Progress\n"
                "Percentage Encrypted: 42.0%\n"
            )
        )

    monkeypatch.setattr(encryption_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(encryption_module, "run_os_tool", fake_run)
    result = check_encryption(default_config())
    assert commands == [["manage-bde", "-status", "C:"]]
    assert result.status is Status.WARNING
    assert result.data["encrypted"] is False
    assert "incomplete" in result.data["volumes"][0]["detail"]
