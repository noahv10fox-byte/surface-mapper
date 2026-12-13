"""Tests for the diff command."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from surface_mapper.cli import main


def _write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _report(subs, hosts, findings=None):
    return {
        "target": "example.com",
        "data": {
            "dns": {"subdomains": subs},
            "http": [{"host": h} for h in hosts],
        },
        "findings": findings or [],
    }


def test_diff_no_drift(tmp_path):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    _write(a, _report(["x.example.com"], ["x.example.com"]))
    _write(b, _report(["x.example.com"], ["x.example.com"]))
    runner = CliRunner()
    result = runner.invoke(main, ["diff", str(a), str(b)])
    assert result.exit_code == 0
    assert "Subdomains added: none" in result.output


def test_diff_detects_new_subdomain(tmp_path):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    _write(a, _report(["x.example.com"], ["x.example.com"]))
    _write(b, _report(["x.example.com", "y.example.com"], ["x.example.com", "y.example.com"]))
    runner = CliRunner()
    result = runner.invoke(main, ["diff", str(a), str(b)])
    assert result.exit_code == 1
    assert "y.example.com" in result.output


def test_diff_bad_file(tmp_path):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text("not json", encoding="utf-8")
    _write(b, _report(["x.example.com"], ["x.example.com"]))
    runner = CliRunner()
    result = runner.invoke(main, ["diff", str(a), str(b)])
    assert result.exit_code == 2


def test_diff_json_schema_version(tmp_path):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    _write(a, _report(["x.example.com"], ["x.example.com"]))
    _write(b, _report(["x.example.com"], ["x.example.com"]))
    runner = CliRunner()
    result = runner.invoke(main, ["diff", str(a), str(b), "-f", "json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["schema_version"] == "1.0"
