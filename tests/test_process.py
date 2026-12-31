from __future__ import annotations

import subprocess
import sys

import pytest

from endpointctl.process import run_os_tool


def test_successful_tool_run() -> None:
    result = run_os_tool([sys.executable, "-c", "print('hello')"], timeout=30)
    assert result.ok is True
    assert result.returncode == 0
    assert "hello" in result.stdout
    assert result.failure is None


def test_non_zero_exit_is_reported_not_raised() -> None:
    result = run_os_tool([sys.executable, "-c", "raise SystemExit(3)"], timeout=30)
    assert result.ok is False
    assert result.returncode == 3
    assert result.failure is None


def test_missing_binary_is_not_found() -> None:
    result = run_os_tool(["endpointctl-does-not-exist"], timeout=5)
    assert result.failure == "not_found"
    assert result.returncode is None
    assert result.ok is False


def test_timeout_is_surfaced(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd="slow", timeout=1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = run_os_tool(["slow"], timeout=1)
    assert result.failure == "timeout"
    assert result.ok is False
    assert "timed out" in (result.error or "")


def test_os_error_is_surfaced(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert run_os_tool(["blocked"], timeout=1).failure == "os_error"


def test_never_uses_a_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(
        argv: list[str] | tuple[str, ...], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        captured["argv"] = argv
        captured.update(kwargs)
        return subprocess.CompletedProcess(args=list(argv), returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    run_os_tool(["tool", "--flag"], timeout=7)
    assert captured["shell"] is False
    assert captured["timeout"] == 7
    assert captured["check"] is False
    assert captured["text"] is False
    assert "errors" not in captured
    assert "encoding" not in captured
    assert captured["argv"] == ("tool", "--flag")


@pytest.mark.parametrize(("argv", "timeout"), [([], 5), (["x"], 0), (["x"], -1)])
def test_programming_errors_raise(argv: list[str], timeout: float) -> None:
    with pytest.raises(ValueError):
        run_os_tool(argv, timeout=timeout)


@pytest.mark.parametrize(
    ("encoding", "expected_failure"),
    [
        ("utf-8", "decode_error"),
        ("cp1252", "decode_error"),
        ("latin-1", None),
    ],
)
def test_native_tool_non_ascii_output_never_crashes_text_decoding(
    monkeypatch: pytest.MonkeyPatch,
    encoding: str,
    expected_failure: str | None,
) -> None:
    # Force the formerly failing Windows code page on every platform without
    # changing the actual terminal or machine locale.
    monkeypatch.setattr("endpointctl.process._output_encoding", lambda: encoding)
    result = run_os_tool(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'status\\xff\\x81')"],
        timeout=30,
    )
    assert result.failure == expected_failure
    if expected_failure is None:
        assert result.ok
        assert result.stdout == "statusÿ\x81"
    else:
        assert not result.ok
        assert result.stdout == result.stderr == ""
        assert result.returncode is None


@pytest.mark.parametrize(("stdout", "stderr"), [(b"\xff", b"valid"), (b"valid", b"\xff")])
def test_undecodable_tool_output_is_structured_failure(
    monkeypatch: pytest.MonkeyPatch,
    stdout: bytes,
    stderr: bytes,
) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(["tool"], 0, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("endpointctl.process._output_encoding", lambda: "utf-8")
    result = run_os_tool(["tool"], timeout=1)
    assert result.failure == "decode_error"
    assert result.stdout == result.stderr == ""
    assert result.returncode is None
    assert not result.ok


def test_decoded_streams_preserve_non_ascii_and_normalize_native_newlines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("endpointctl.process._output_encoding", lambda: "cp1252")
    result = run_os_tool(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'caf\\xe9\\r\\nline\\r'); "
            "sys.stderr.buffer.write(b'avertissement\\r\\n')",
        ],
        timeout=30,
    )
    assert result.ok
    assert result.stdout == "café\nline\n"
    assert result.stderr == "avertissement\n"
