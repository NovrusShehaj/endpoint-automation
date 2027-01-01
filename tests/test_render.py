from __future__ import annotations

import csv
import io
import json

from rich.console import Console

from endpointctl.models import ScanReport, ScanResult, Status
from endpointctl.reporting.render import CSV_COLUMNS, render_csv, render_json, render_text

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


def test_csv_is_one_row_per_result_with_documented_columns() -> None:
    text = render_csv(REPORT)
    header = next(csv.reader(io.StringIO(text)))
    rows = list(csv.DictReader(io.StringIO(text)))
    assert header == list(CSV_COLUMNS)
    assert len(rows) == 1
    row = rows[0]
    assert list(row) == list(CSV_COLUMNS)
    assert row["name"] == "disk_encryption"
    assert row["status"] == "WARNING"
    assert row["message"] == "not active"
    assert row["error"] == ""
    data = json.loads(row["data"])
    assert data["encrypted"] is False
    assert data["volumes"][0]["volume"] == "C:"


def test_csv_writes_one_row_for_each_result() -> None:
    report = ScanReport(
        (
            ScanResult(name="os_info", status=Status.OK, message="ok"),
            ScanResult(name="disk_usage", status=Status.WARNING, message="full"),
        )
    )
    rows = list(csv.DictReader(io.StringIO(render_csv(report))))
    assert [row["name"] for row in rows] == ["os_info", "disk_usage"]
    assert [row["status"] for row in rows] == ["OK", "WARNING"]


def test_csv_hides_raw_output_unless_verbose() -> None:
    text = render_csv(REPORT)
    assert "SECRET-LOOKING TOOL OUTPUT" not in text
    assert "NESTED SECRET TOOL OUTPUT" not in text
    data = json.loads(next(csv.DictReader(io.StringIO(text)))["data"])
    assert "raw_output" not in data
    assert "raw_output" not in data["volumes"][0]


def test_csv_includes_raw_output_when_verbose() -> None:
    text = render_csv(REPORT, verbose=True)
    assert "SECRET-LOOKING TOOL OUTPUT" in text
    assert "NESTED SECRET TOOL OUTPUT" in text
    data = json.loads(next(csv.DictReader(io.StringIO(text)))["data"])
    assert data["raw_output"] == "SECRET-LOOKING TOOL OUTPUT"
    assert data["volumes"][0]["raw_output"] == "NESTED SECRET TOOL OUTPUT"


def test_csv_empty_report_is_header_only() -> None:
    text = render_csv(ScanReport(()))
    assert text == "name,status,message,error,data\n"
    assert list(csv.DictReader(io.StringIO(text))) == []


def test_csv_data_is_compact_sorted_json() -> None:
    data_field = next(csv.DictReader(io.StringIO(render_csv(REPORT))))["data"]
    parsed = json.loads(data_field)
    assert data_field == json.dumps(parsed, separators=(",", ":"), sort_keys=True, default=str)
    assert ": " not in data_field
    assert ", " not in data_field


def test_csv_neutralizes_spreadsheet_formulas() -> None:
    report = ScanReport(
        (
            ScanResult(
                name="disk_usage",
                status=Status.WARNING,
                message="=1+1",
                data={"note": "+cmd", "path": "/"},
                error="@SUM(A1)",
            ),
        )
    )
    text = render_csv(report)
    row = next(csv.DictReader(io.StringIO(text)))
    assert row["message"] == "'=1+1"
    assert row["error"] == "'@SUM(A1)"
    assert not any(line.lstrip().startswith(("=", "+", "-", "@")) for line in text.splitlines()[1:])
    nested = json.loads(row["data"])
    assert nested["note"] == "+cmd"
    assert nested["path"] == "/"


def test_csv_quotes_commas_and_newlines_in_fields() -> None:
    report = ScanReport(
        (
            ScanResult(
                name="disk_usage",
                status=Status.WARNING,
                message="high, really\nhigh",
                data={"path": "/"},
                error='needed "more" space',
            ),
        )
    )
    rows = list(csv.DictReader(io.StringIO(render_csv(report))))
    assert rows[0]["message"] == "high, really\nhigh"
    assert rows[0]["error"] == 'needed "more" space'


def test_errors_are_rendered() -> None:
    console = Console(record=True, width=120, force_terminal=False)
    render_text(
        ScanReport((ScanResult(name="x", status=Status.ERROR, error="tool missing"),)), console
    )
    assert "tool missing" in console.export_text()
