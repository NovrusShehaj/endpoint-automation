"""The only sanctioned way to run an operating-system tool.

Every call is argv-based (never ``shell=True``), always has a timeout, and never
raises for a failing tool: the caller inspects :class:`ToolResult` and decides.
A test asserts that no other module calls :func:`subprocess.run` directly.
"""

from __future__ import annotations

import locale
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass

from endpointctl.reporting.logger import get_logger

__all__ = ["ToolResult", "run_os_tool"]

logger = get_logger(__name__)


@dataclass(frozen=True)
class ToolResult:
    """Outcome of one OS-tool invocation.

    ``failure`` is ``None`` when the tool ran to completion (even with a
    non-zero ``returncode``); otherwise it is ``not_found``, ``timeout``,
    ``os_error`` or ``decode_error``.
    """

    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    failure: str | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.failure is None and self.returncode == 0

    @property
    def command(self) -> str:
        return " ".join(self.argv)


def _output_encoding() -> str:
    """Match stdlib subprocess text defaults, including Python UTF-8 mode."""
    return "utf-8" if sys.flags.utf8_mode else locale.getencoding()


def _decode_output(output: bytes, encoding: str) -> str:
    """Decode strictly and retain the former text-mode newline normalization."""
    return output.decode(encoding, errors="strict").replace("\r\n", "\n").replace("\r", "\n")


def run_os_tool(argv: Sequence[str], timeout: float) -> ToolResult:
    """Run ``argv`` with a hard timeout and capture its output.

    Raises :class:`ValueError` for an empty argv or a non-positive timeout -
    both are programming errors rather than host conditions.
    """
    command = tuple(argv)
    if not command:
        raise ValueError("argv must not be empty")
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    logger.debug("running os tool", extra={"argv": list(command), "timeout": timeout})

    try:
        completed = subprocess.run(  # fixed argv, never shell=True
            command,
            capture_output=True,
            # Decode in the calling thread, not subprocess's Windows pipe
            # readers: their decode exceptions can otherwise be lost and a
            # successful exit incorrectly reported with empty output.
            text=False,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        return ToolResult(command, None, "", "", "not_found", str(exc))
    except PermissionError as exc:
        return ToolResult(command, None, "", "", "os_error", str(exc))
    except subprocess.TimeoutExpired as exc:
        return ToolResult(command, None, "", "", "timeout", f"timed out after {timeout:g}s: {exc}")
    except OSError as exc:
        return ToolResult(command, None, "", "", "os_error", str(exc))

    # Native output can use a different code page. Never substitute invalid
    # bytes or expose partially decoded security status as successful output.
    try:
        encoding = _output_encoding()
        stdout = _decode_output(completed.stdout or b"", encoding)
        stderr = _decode_output(completed.stderr or b"", encoding)
    except UnicodeDecodeError as exc:
        return ToolResult(command, None, "", "", "decode_error", exc.reason)

    return ToolResult(
        argv=command,
        returncode=completed.returncode,
        stdout=stdout,
        stderr=stderr,
    )
