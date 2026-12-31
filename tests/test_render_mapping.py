"""Non-dict mappings must not smuggle raw OS-tool output past the renderer."""

from __future__ import annotations

import csv
import io
import json
from types import MappingProxyType

from endpointctl.models import ScanReport, ScanResult, Status
from endpointctl.reporting.render import render_csv, render_json


def test_json_strips_raw_output_inside_non_dict_mappings() -> None:
    nested = MappingProxyType({"volume": "C:", "encrypted": False, "raw_output": "NESTED SECRET"})
    report = ScanReport(
        (
            ScanResult(
                name="disk_encryption",
                status=Status.WARNING,
                data=MappingProxyType(
                    {
                        "encrypted": False,
                        "raw_output": "TOP SECRET",
                        "volumes": [nested],
                    }
                ),
            ),
        )
    )
    text = render_json(report)
    assert "TOP SECRET" not in text
    assert "NESTED SECRET" not in text
    payload = json.loads(text)
    assert "raw_output" not in payload["results"][0]["data"]
    assert "raw_output" not in payload["results"][0]["data"]["volumes"][0]


def test_csv_strips_raw_output_inside_non_dict_mappings() -> None:
    nested = MappingProxyType({"volume": "C:", "encrypted": False, "raw_output": "NESTED SECRET"})
    report = ScanReport(
        (
            ScanResult(
                name="disk_encryption",
                status=Status.WARNING,
                data=MappingProxyType(
                    {
                        "encrypted": False,
                        "raw_output": "TOP SECRET",
                        "volumes": [nested],
                    }
                ),
            ),
        )
    )
    text = render_csv(report)
    assert "TOP SECRET" not in text
    assert "NESTED SECRET" not in text
    data = json.loads(next(csv.DictReader(io.StringIO(text)))["data"])
    assert "raw_output" not in data
    assert "raw_output" not in data["volumes"][0]
