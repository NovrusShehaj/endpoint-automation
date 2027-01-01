"""Presentation. Scanners return data; only this module formats it.

``render_text`` is for humans (Rich). ``render_json`` and ``render_csv`` are
automation contracts: JSON is one object per invocation; CSV is one row per
result. Both share the same result key set and the same ``raw_output`` rule.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Mapping
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from endpointctl import __version__
from endpointctl.models import ScanReport, ScanResult, Status

__all__ = ["CSV_COLUMNS", "render_csv", "render_json", "render_text", "report_payload"]

#: Header / field order for ``--csv``. Matches the JSON result key set.
CSV_COLUMNS: tuple[str, ...] = ("name", "status", "message", "error", "data")

#: Spreadsheet formula prefixes (OWASP CSV Injection). A leading apostrophe
#: stops Excel / Sheets from executing host-derived ``message`` / ``error`` text.
_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")

_STATUS_STYLES: dict[Status, str] = {
    Status.OK: "bold green",
    Status.INFO: "bold cyan",
    Status.UNSUPPORTED: "bold yellow",
    Status.WARNING: "bold yellow",
    Status.ERROR: "bold red",
}


def report_payload(report: ScanReport, *, verbose: bool = False) -> dict[str, Any]:
    """The JSON document for one invocation.

    ``raw_output`` fields are removed at every depth unless ``verbose`` is set,
    so OS-tool output never leaks into the automation payload by default.
    """
    payload = report.to_dict()
    if not verbose:
        payload["results"] = [
            {**result, "data": _without_raw_output(result["data"])} for result in payload["results"]
        ]
    return {"tool": "endpointctl", "version": __version__, **payload}


def render_json(report: ScanReport, *, verbose: bool = False) -> str:
    return json.dumps(report_payload(report, verbose=verbose), indent=2, default=str)


def render_csv(report: ScanReport, *, verbose: bool = False) -> str:
    """One CSV document: a header plus one row per result.

    Columns are :data:`CSV_COLUMNS`. ``data`` is compact, key-sorted JSON so
    nested fields stay machine-readable and rows are diff-stable. A JSON
    ``error`` of ``null`` becomes an empty field. ``raw_output`` is stripped at
    every depth unless ``verbose`` is set.

    Cells that would be spreadsheet formulas are prefixed with ``'`` (OWASP
    CSV Injection). The aggregate report status is not a column; callers gate
    on the process exit code, or use ``--json`` for the envelope.
    """
    payload = report_payload(report, verbose=verbose)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for result in payload["results"]:
        writer.writerow(
            {
                "name": _csv_cell(result["name"]),
                "status": _csv_cell(result["status"]),
                "message": _csv_cell(result["message"]),
                "error": _csv_cell("" if result["error"] is None else result["error"]),
                "data": _csv_cell(
                    json.dumps(
                        result["data"],
                        default=str,
                        separators=(",", ":"),
                        sort_keys=True,
                    )
                ),
            }
        )
    return buffer.getvalue()


def render_text(report: ScanReport, console: Console, *, verbose: bool = False) -> None:
    for result in report.results:
        console.rule(f"[bold blue]{escape(result.name)}")
        console.print(_status_line(result))
        if result.message:
            console.print(escape(result.message))
        if result.error:
            console.print(f"[red]error:[/red] {escape(result.error)}")
        data = result.data if verbose else _without_raw_output(result.data)
        if data:
            console.print(_data_table(data))
    console.rule("[bold blue]Summary")
    style = _STATUS_STYLES[report.status]
    console.print(f"Overall status: [{style}]{report.status.value}[/{style}]")


def _status_line(result: ScanResult) -> str:
    style = _STATUS_STYLES[result.status]
    return f"Status: [{style}]{result.status.value}[/{style}]"


def _data_table(data: dict[str, Any]) -> Table:
    table = Table(show_header=True, header_style="bold")
    table.add_column("field")
    table.add_column("value", overflow="fold")
    for key, value in data.items():
        table.add_row(escape(str(key)), escape(_format_value(value)))
    return table


def _format_value(value: Any) -> str:
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, indent=2, default=str)
    if value is None:
        return "unknown"
    return str(value)


def _csv_cell(value: str) -> str:
    if value.startswith(_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _without_raw_output(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _without_raw_output(item) for key, item in value.items() if key != "raw_output"
        }
    if isinstance(value, list):
        return [_without_raw_output(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_without_raw_output(item) for item in value)
    return value
