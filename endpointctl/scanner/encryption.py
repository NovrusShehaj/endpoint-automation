"""Full-disk-encryption detection (detect-only; nothing is ever enabled here).

The parsers read documented fields or structured output - ``Protection Status:``
from ``manage-bde``, the ``FileVault is On/Off.`` sentence from ``fdesetup``,
and the device tree from ``lsblk --json`` for LUKS/dm-crypt on Linux - rather
than searching the whole output for the substrings ``on`` or ``encrypted``,
which matched ``Protection`` and ``Percentage Encrypted: 0.0%`` and reported
decrypted Windows volumes as encrypted.

Unrecognised output is ``ERROR``, never an optimistic ``encrypted: true``.
"""

from __future__ import annotations

import json
import platform
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from endpointctl.config import Config, default_config
from endpointctl.models import ScanResult, Status
from endpointctl.process import ToolResult, run_os_tool

__all__ = [
    "EncryptionState",
    "check_encryption",
    "parse_fdesetup_status",
    "parse_lsblk_json",
    "parse_manage_bde_status",
]

_MANAGE_BDE_FIELD = re.compile(r"^\s*([A-Za-z][A-Za-z /-]+?):\s*(.+?)\s*$")
_FILEVAULT_STATE = re.compile(r"^\s*FileVault is (On|Off)\b(.*)$", re.IGNORECASE | re.MULTILINE)
_LSBLK_COLUMNS = "NAME,TYPE,FSTYPE,MOUNTPOINTS"
_LSBLK_LEGACY_COLUMNS = "NAME,TYPE,FSTYPE,MOUNTPOINT"
#: Linux only inspects the root filesystem's device chain, so its report says that
#: rather than claiming the whole disk is encrypted.
_LINUX_SCOPE = "root-filesystem"


@dataclass(frozen=True)
class EncryptionState:
    """Parsed state of one volume.

    ``encrypted`` is ``None`` when the tool output did not contain the field we
    require - the honest "we do not know" that keeps a decrypted host from
    being reported as compliant.
    """

    encrypted: bool | None
    detail: str
    fields: dict[str, Any] = field(default_factory=dict)


def parse_manage_bde_status(output: str) -> EncryptionState:
    """Parse ``manage-bde -status <volume>`` output for one volume.

    A volume counts as encrypted only when protection is on, conversion is
    complete and the reported percentage is 100. Suspended protection or
    a known incomplete conversion is non-compliant. Contradictory or missing
    evidence is unknown, never reported as fully protected.
    """
    fields: dict[str, Any] = {}
    critical_fields = {"protection_status", "conversion_status", "percentage_encrypted"}
    repeated: set[str] = set()
    for line in output.splitlines():
        match = _MANAGE_BDE_FIELD.match(line)
        if match:
            key = match.group(1).strip().lower().replace(" ", "_")
            if key in critical_fields and key in fields:
                repeated.add(key)
            fields[key] = match.group(2).strip()

    if repeated:
        return EncryptionState(
            None, f"repeated BitLocker state fields: {', '.join(sorted(repeated))}", fields
        )
    protection = fields.get("protection_status")
    if protection is None:
        return EncryptionState(None, "no 'Protection Status' field in manage-bde output", fields)

    normalised = protection.strip().lower()
    # A suspended volume can carry a suffix: "Protection Off (1 reboots left)".
    if re.fullmatch(r"protection off(?: \(\d+ reboots? left\))?", normalised):
        return EncryptionState(False, protection, fields)
    if normalised != "protection on":
        return EncryptionState(None, f"unrecognised protection status: {protection!r}", fields)

    conversion = fields.get("conversion_status")
    percentage = fields.get("percentage_encrypted")
    if conversion is None or percentage is None:
        return EncryptionState(
            None, "Protection On without Conversion Status and Percentage Encrypted", fields
        )
    # manage-bde fields are English. Do not interpret the percent from arbitrary
    # text (NaN, infinity, signs, a different decimal locale, etc.).
    match = re.fullmatch(r"([0-9]{1,3}(?:\.[0-9]+)?)\s*%", percentage)
    if not match:
        return EncryptionState(None, "invalid Percentage Encrypted in manage-bde output", fields)
    percent = Decimal(match.group(1))
    if not 0 <= percent <= 100:
        return EncryptionState(None, "invalid Percentage Encrypted in manage-bde output", fields)
    conversion = conversion.lower()
    if conversion in {"fully encrypted", "used space only encrypted"}:
        if percent == 100:
            return EncryptionState(True, protection, fields)
        return EncryptionState(None, "complete conversion contradicts Percentage Encrypted", fields)
    if conversion in {
        "encryption in progress",
        "decryption in progress",
        "encryption paused",
        "decryption paused",
    }:
        return EncryptionState(False, f"BitLocker conversion is incomplete ({percentage})", fields)
    if conversion == "fully decrypted":
        return EncryptionState(None, "Protection On contradicts Fully Decrypted conversion", fields)
    return EncryptionState(None, f"unrecognised conversion status: {conversion!r}", fields)


def parse_fdesetup_status(output: str) -> EncryptionState:
    """Parse ``fdesetup status`` output (English locale)."""
    match = _FILEVAULT_STATE.search(output)
    if not match:
        return EncryptionState(None, "no 'FileVault is On/Off' sentence in fdesetup output", {})

    state = match.group(1).lower()
    detail = match.group(0).strip()
    fields: dict[str, Any] = {"filevault": state}
    progress = re.search(r"Percent completed\s*=\s*([0-9.]+)", output, re.IGNORECASE)
    if progress:
        fields["percent_completed"] = progress.group(1)
    return EncryptionState(state == "on", detail, fields)


def parse_lsblk_json(output: str) -> EncryptionState:
    """Parse ``lsblk --json`` output and inspect the ancestry of ``/`` for LUKS/dm-crypt.

    The root filesystem counts as encrypted when a device on its chain is a
    ``crypt`` mapping or carries the ``crypto_LUKS`` filesystem type. This
    covers plain LUKS, LUKS on LVM and LVM on LUKS without guessing from
    unrelated disks.

    Multiple mountpoints per device (for example Btrfs subvolumes mounted at
    ``/`` and ``/home``) are inspected via the ``mountpoints`` array, with a
    fallback to the singular ``mountpoint`` field from older util-linux.
    """
    try:
        document = json.loads(output)
    except json.JSONDecodeError as exc:
        return EncryptionState(None, f"lsblk output is not valid JSON: {exc}", {})

    devices = document.get("blockdevices") if isinstance(document, dict) else None
    if not isinstance(devices, list):
        return EncryptionState(None, "no 'blockdevices' list in lsblk output", {})

    roots = list(_root_filesystems(devices))
    if not roots:
        return EncryptionState(None, "no filesystem mounted at '/' in lsblk output", {})

    encrypted_states = [_chain_is_encrypted(chain) for _, chain in roots]
    primary = roots[0][0]
    fields: dict[str, Any] = {
        "devices": [str(node.get("name")) for node, _ in roots],
        "device": primary.get("name"),
        "fstype": primary.get("fstype"),
    }

    if all(encrypted_states):
        return EncryptionState(
            True,
            "root filesystem is backed by a dm-crypt/LUKS device",
            fields,
        )
    if any(encrypted_states):
        return EncryptionState(
            False,
            "not every root filesystem device is backed by dm-crypt/LUKS",
            fields,
        )
    return EncryptionState(
        False,
        "no dm-crypt/LUKS device backs the root filesystem",
        fields,
    )


def _root_filesystems(
    devices: list[Any], chain: tuple[dict[str, Any], ...] = ()
) -> Iterator[tuple[dict[str, Any], tuple[dict[str, Any], ...]]]:
    for device in devices:
        if not isinstance(device, dict):
            continue
        current = (*chain, device)
        if "/" in _mountpoints(device):
            yield device, current
        children = device.get("children")
        if isinstance(children, list):
            yield from _root_filesystems(children, current)


def _mountpoints(device: dict[str, Any]) -> set[str]:
    mountpoints: set[str] = set()
    raw = device.get("mountpoints")
    if isinstance(raw, str):
        mountpoints.add(raw)
    elif isinstance(raw, list):
        mountpoints.update(entry for entry in raw if isinstance(entry, str))
    single = device.get("mountpoint")
    if isinstance(single, str):
        mountpoints.add(single)
    return mountpoints


def _chain_is_encrypted(chain: tuple[dict[str, Any], ...]) -> bool:
    for device in chain:
        device_type = str(device.get("type") or "").lower()
        fstype = str(device.get("fstype") or "").lower()
        if device_type == "crypt" or fstype == "crypto_luks":
            return True
    return False


def check_encryption(config: Config | None = None) -> ScanResult:
    """Detect full-disk encryption on the running host."""
    config = config or default_config()
    os_name = platform.system()

    if os_name == "Windows":
        return _check_windows(config)
    if os_name == "Darwin":
        return _check_macos(config)
    if os_name == "Linux":
        return _check_linux(config)
    return ScanResult(
        name="disk_encryption",
        status=Status.UNSUPPORTED,
        message=(f"disk-encryption detection is not implemented for {os_name or 'this platform'}"),
        data={"platform": os_name, "detector": None},
    )


def _check_windows(config: Config) -> ScanResult:
    timeout = config.process.timeout_seconds
    volumes: list[dict[str, Any]] = []
    statuses: list[Status] = []
    errors: list[str] = []

    for volume in config.encryption.windows_volumes:
        result = run_os_tool(["manage-bde", "-status", volume], timeout=timeout)
        entry: dict[str, Any] = {"volume": volume, "tool": "manage-bde"}

        failure = _tool_failure(result, "manage-bde")
        if failure is not None:
            statuses.append(Status.ERROR)
            errors.append(f"{volume}: {failure}")
            entry.update(status=Status.ERROR.value, encrypted=None, detail=failure)
            volumes.append(entry)
            continue

        state = parse_manage_bde_status(result.stdout)
        status = _state_status(state)
        statuses.append(status)
        if state.encrypted is None:
            errors.append(f"{volume}: {state.detail}")
        entry.update(
            status=status.value,
            encrypted=state.encrypted,
            detail=state.detail,
            conversion_status=state.fields.get("conversion_status"),
            percentage_encrypted=state.fields.get("percentage_encrypted"),
            encryption_method=state.fields.get("encryption_method"),
            raw_output=result.stdout.strip(),
        )
        volumes.append(entry)

    return _build_result("manage-bde", volumes, statuses, errors)


def _check_macos(config: Config) -> ScanResult:
    result = run_os_tool(["fdesetup", "status"], timeout=config.process.timeout_seconds)
    entry: dict[str, Any] = {"volume": "system", "tool": "fdesetup"}

    failure = _tool_failure(result, "fdesetup")
    if failure is not None:
        entry.update(status=Status.ERROR.value, encrypted=None, detail=failure)
        return _build_result("fdesetup", [entry], [Status.ERROR], [failure])

    state = parse_fdesetup_status(result.stdout)
    status = _state_status(state)
    entry.update(
        status=status.value,
        encrypted=state.encrypted,
        detail=state.detail,
        raw_output=result.stdout.strip(),
        **{k: v for k, v in state.fields.items() if k != "filevault"},
    )
    errors = [] if state.encrypted is not None else [state.detail]
    return _build_result("fdesetup", [entry], [status], errors)


def _run_lsblk(config: Config) -> ToolResult:
    timeout = config.process.timeout_seconds
    result = run_os_tool(
        ["lsblk", "--json", "--output", _LSBLK_COLUMNS],
        timeout=timeout,
    )
    if _lsblk_lacks_mountpoints(result):
        result = run_os_tool(
            ["lsblk", "--json", "--output", _LSBLK_LEGACY_COLUMNS],
            timeout=timeout,
        )
    return result


def _lsblk_lacks_mountpoints(result: ToolResult) -> bool:
    if result.failure is not None or result.returncode == 0:
        return False
    stderr = result.stderr.lower()
    return "unknown column" in stderr or "invalid column" in stderr


def _check_linux(config: Config) -> ScanResult:
    result = _run_lsblk(config)
    entry: dict[str, Any] = {"volume": "/", "tool": "lsblk"}

    failure = _tool_failure(result, "lsblk")
    if failure is not None:
        entry.update(status=Status.ERROR.value, encrypted=None, detail=failure)
        return _build_result("lsblk", [entry], [Status.ERROR], [failure], scope=_LINUX_SCOPE)

    state = parse_lsblk_json(result.stdout)
    status = _state_status(state)
    entry.update(
        status=status.value,
        encrypted=state.encrypted,
        detail=state.detail,
        device=state.fields.get("device"),
        fstype=state.fields.get("fstype"),
        devices=state.fields.get("devices"),
        raw_output=result.stdout.strip(),
    )
    errors = [] if state.encrypted is not None else [state.detail]
    return _build_result("lsblk", [entry], [status], errors, scope=_LINUX_SCOPE)


def _tool_failure(result: Any, tool: str) -> str | None:
    """Map a :class:`~endpointctl.process.ToolResult` to an error string, or ``None``."""
    if result.failure == "not_found":
        return f"{tool} is not available on this host"
    if result.failure == "timeout":
        return f"{tool} timed out"
    if result.failure == "decode_error":
        return f"{tool} output could not be decoded using the host locale"
    if result.failure is not None:
        return f"{tool} could not be executed: {result.error}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        first_line = detail[0] if detail else "no output"
        return f"{tool} exited with status {result.returncode}: {first_line}"
    return None


def _state_status(state: EncryptionState) -> Status:
    if state.encrypted is None:
        return Status.ERROR
    return Status.OK if state.encrypted else Status.WARNING


def _build_result(
    detector: str,
    volumes: list[dict[str, Any]],
    statuses: list[Status],
    errors: list[str],
    *,
    scope: str = "full-disk",
) -> ScanResult:
    aggregate = max(statuses, key=lambda s: s.severity) if statuses else Status.ERROR
    encrypted_values = [v.get("encrypted") for v in volumes]
    if encrypted_values and all(value is True for value in encrypted_values):
        encrypted: bool | None = True
    elif any(value is None for value in encrypted_values) or not encrypted_values:
        encrypted = None
    else:
        encrypted = False

    return ScanResult(
        name="disk_encryption",
        status=aggregate,
        message=_encryption_message(encrypted, volumes, scope),
        data={"detector": detector, "encrypted": encrypted, "volumes": volumes},
        error="; ".join(errors) or None,
    )


def _encryption_message(encrypted: bool | None, volumes: list[dict[str, Any]], scope: str) -> str:
    """Wording matches what was verified: ``scope`` is ``full-disk`` only where the
    tool reports the whole host (manage-bde, fdesetup); Linux inspects the root
    filesystem's device chain, so it says ``root-filesystem`` and claims no more.
    """
    names = ", ".join(str(v.get("volume")) for v in volumes) or "no volumes"
    if encrypted is True:
        return f"{scope} encryption is active on {names}"
    if encrypted is False:
        return f"{scope} encryption is NOT active on {names}"
    return f"{scope} encryption state of {names} could not be determined"
