from __future__ import annotations

import json

from rich.console import Console

from endpointctl.models import ScanReport, ScanResult, Status
from endpointctl.reporting.render import render_json, render_text

REPORT = ScanReport(
    (
        ScanResult(
            name="disk_encryption",
            status=Status.WARNING,
            message="not active",
            data={
                "encrypted": False,
                "raw_output": "SECRET-LOOKING TOOL OUTPUT",
                "volumes": [
                    {
                        "volume": "C:",
                        "encrypted": False,
                        "raw_output": "NESTED SECRET TOOL OUTPUT",
                    }
                ],
            },
        ),
    )
)


def test_json_is_parseable_and_stable() -> None:
    payload = json.loads(render_json(REPORT))
    assert payload["status"] == "WARNING"
    assert payload["results"][0]["data"]["encrypted"] is False


def test_json_hides_raw_output_unless_verbose() -> None:
    text = render_json(REPORT)
    assert "SECRET-LOOKING TOOL OUTPUT" not in text
    assert "NESTED SECRET TOOL OUTPUT" not in text
    payload = json.loads(text)
    assert "raw_output" not in payload["results"][0]["data"]
    assert "raw_output" not in payload["results"][0]["data"]["volumes"][0]


def test_json_includes_raw_output_when_verbose() -> None:
    text = render_json(REPORT, verbose=True)
    assert "SECRET-LOOKING TOOL OUTPUT" in text
    assert "NESTED SECRET TOOL OUTPUT" in text


def test_text_hides_raw_output_unless_verbose() -> None:
    console = Console(record=True, width=120, force_terminal=False)
    render_text(REPORT, console)
    output = console.export_text()
    assert "SECRET-LOOKING TOOL OUTPUT" not in output
    assert "NESTED SECRET TOOL OUTPUT" not in output

    console = Console(record=True, width=120, force_terminal=False)
    render_text(REPORT, console, verbose=True)
    output = console.export_text()
    assert "SECRET-LOOKING TOOL OUTPUT" in output
    assert "NESTED SECRET TOOL OUTPUT" in output


def test_text_does_not_interpret_markup_in_tool_output() -> None:
    report = ScanReport(
        (
            ScanResult(
                name="disk_usage",
                status=Status.ERROR,
                message="[bold]untrusted[/bold]",
                data={"detail": "[/notbold]"},
                error="[oops]",
            ),
        )
    )
    console = Console(record=True, width=120, force_terminal=False)
    render_text(report, console)
    output = console.export_text()
    assert "[bold]untrusted[/bold]" in output
    assert "[/notbold]" in output
    assert "[oops]" in output


def test_text_shows_the_aggregate_status() -> None:
    console = Console(record=True, width=120, force_terminal=False)
    render_text(REPORT, console)
    output = console.export_text()
    assert "Overall status" in output
    assert "WARNING" in output


def test_errors_are_rendered() -> None:
    console = Console(record=True, width=120, force_terminal=False)
    render_text(
        ScanReport((ScanResult(name="x", status=Status.ERROR, error="tool missing"),)), console
    )
    assert "tool missing" in console.export_text()
