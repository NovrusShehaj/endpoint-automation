# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/); it is pre-1.0, so the CLI contract
may still change between minor versions.

## [Unreleased]

### Added

* `SECURITY.md` private vulnerability reporting policy, and weekly Dependabot
  updates for `uv` and GitHub Actions (`.github/dependabot.yml`).

### Changed

* Windows `disk_encryption` is `OK` only when `manage-bde` reports protection on,
  a completed conversion (fully or used-space-only encrypted) and 100% encrypted.
  A volume that is still converting, or paused, is now `WARNING`. Missing, repeated
  or contradictory fields are `ERROR`. Endpoints that were `OK` can change status.
* Raw-output stripping in the renderer now covers any `Mapping`, not only
  `dict`, so a non-dict mapping cannot smuggle `raw_output` through to JSON. A
  static guard in `tests/test_source_hygiene.py` keeps scanners from storing raw
  OS-tool output under any key other than `raw_output`. Without `--verbose` the
  `raw_output` key is absent, not `null` (README now says so).

### Fixed

* OS-tool output that cannot be decoded with the host locale is now reported as
  `ERROR` (failure `decode_error`). On Windows it could previously look like a
  successful run with empty output.
* Linux `disk_encryption` messages now say `root-filesystem encryption` instead of
  `full-disk encryption`. The scan inspects the root filesystem's device chain and
  cannot see a separate unencrypted data disk, so the message no longer claims more
  than was verified. Windows (`manage-bde`) and macOS (`fdesetup`) messages keep
  `full-disk`.
* Unknown-key and unknown-section configuration errors now name the offending
  config file, matching the other configuration errors.
* `security.protection_processes` is de-duplicated after normalisation
  (`MsMpEng` and `msmpeng.exe` are one entry), and the blank-entry error names
  the offending value and covers `.exe`-only entries.
* Tests in `tests/test_config.py` assert `_SECTION_KEYS` matches the config
  dataclasses and that `_apply_document` reads no undeclared key, so a setting
  cannot silently become rejected at startup.

## [0.1.0] — 2026-12-28

First production-readiness pass. The tool is now **scan-only**: previous
versions shipped live remediations that could delete the contents of `/tmp` and
`/var/tmp` or enable BitLocker/FileVault behind nothing but a typed `yes`.

### Security

* `remediate` is no longer registered on the default command line. It appears
  only when `ENDPOINTCTL_ENABLE_REMEDIATION=1` is set, and even then it cannot
  apply changes: the temp-file cleanup is preview-only and `--apply` is refused.
* Removed all deletion code from the temp-cleanup path. The preview filters by
  age (7 days minimum), skips protected names and symlinks, and requires each
  candidate to resolve inside its temp root.
* Full-disk-encryption enablement is no longer callable. `manage-bde -on` and
  `fdesetup enable` are not executed by this tool; the command explains the
  recovery-key escrow requirement instead.
* Elevation is now checked on Windows with `IsUserAnAdmin()` instead of being
  skipped, and fails closed when it cannot be determined.
* Every OS-tool call goes through a single helper with a fixed argv, no shell
  and a hard timeout.
* Raw OS-tool output (`raw_output` fields at any depth in `data`) is omitted
  from both JSON and human-readable output unless `--verbose` is given. It was
  previously always embedded in the `--json` payload.

### Fixed

* **BitLocker false positive:** encryption detection tested whether the strings
  `on` or `encrypted` appeared anywhere in `manage-bde` output, which matched
  `Protection Off` and `Percentage Encrypted: 0.0%`. A fully decrypted Windows
  volume was reported as encrypted. Detection now parses the documented
  `Protection Status` field, and unrecognised output is `ERROR`, never a guess.
* FileVault detection now matches the documented `FileVault is On/Off.`
  sentence, including the deferred-enablement and in-progress variants.
* Non-zero exit codes, missing binaries and timeouts from OS tools are reported
  as `ERROR` instead of being read as "not encrypted".
* Unknown keys inside a configuration section are rejected at startup instead
  of being silently ignored, so a typo'd setting cannot fall back to a default.
* `security.protection_processes` entries now have a trailing `.exe` stripped
  the same way running process names are, so `MsMpEng.exe` in configuration
  matches; entries that normalise to an empty string are rejected.
* Disk usage no longer hardcodes `/`; the default is OS-correct and the paths
  and threshold are configuration.
* `scan security` no longer aborts when a process is inaccessible, and matches
  agent names exactly instead of substring-searching a concatenation of every
  process name.
* `enable_encryption` raised `NameError` on Linux (`RunTimeError`); unsupported
  paths now raise a typed error.
* Module-level `logger.info("... completed")` calls that fired on import and
  claimed scans had run were removed.
* A bare invocation now prints help and exits non-zero instead of doing nothing
  and exiting 0.
* Usage and configuration failures now write the same structured audit record as
  scans, honouring `--log-file`, `ENDPOINTCTL_LOG_FILE` and `--no-log`.
* Cancellation, EOF on a non-interactive stdin and Ctrl-C no longer produce
  tracebacks.
* Human-readable output escapes tool output, messages and errors so Rich never
  interprets untrusted text as markup.

### Added

* `scan os` as a first-class target; `scan all` is best-effort and reports every
  scanner's result even when one fails.
* Linux full-disk-encryption detection via `lsblk --json`: the root filesystem
  counts as encrypted when its device ancestry includes a `crypt` mapping or
  `crypto_LUKS` device (plain LUKS, LVM on LUKS and dm-crypt). Multi-mount
  devices (e.g. Btrfs subvolumes) are handled via `MOUNTPOINTS`, with a
  fallback to `MOUNTPOINT` on util-linux < 2.37. Unrecognised output and
  missing/timed-out/failing `lsblk` are `ERROR`, never a guess.
* `--json` automation contract, `--version`, `--verbose`, `--quiet`,
  `--config`, `--log-file`, `--no-log`; global flags work before or after the
  subcommand.
* Documented exit codes: 0 ok, 1 usage/refused, 2 warning, 3 error, 4 unexpected.
* Single result schema (`ScanResult`/`ScanReport`) and a scanner registry, so a
  new check needs no argparse change.
* Configuration layer (`endpointctl.toml` + `ENDPOINTCTL_*` env overrides) with
  validation that fails startup rather than clamping.
* Rotating JSON-lines audit log with one record per invocation (version, argv,
  uid/euid, command, status, exit code, duration). OS-tool output is never
  logged.
* Packaging: `pyproject.toml` (hatchling), `uv.lock`, `endpointctl` console
  script, `python -m endpointctl`, `__version__`.
* MIT `LICENSE` and matching `project.license` / classifier metadata.
* Test suite (pytest) with recorded `manage-bde`/`fdesetup` fixtures, plus
  static guards against `shell=True`, direct `subprocess` use and any delete
  call in the remediation package.
* GitHub Actions CI: ruff, ruff format, mypy, tests on Linux 3.11-3.14 and
  Windows/macOS 3.12, plus a wheel build and clean-venv smoke test.
* Documentation: rewritten README, operations runbook, configuration reference,
  architecture notes and open decisions.
* `.gitignore`; bytecode and the stale `logs/endpoint.log` are no longer tracked.

### Known limitations

* Windows and macOS behaviour, and Linux LUKS parsing, are verified against
  recorded fixtures, not on hardware.
* Encryption parsing assumes English tool output (`manage-bde` / `fdesetup`);
  Linux uses structured `lsblk --json` output.
