import pytest
from typer.testing import CliRunner

import main
from core.git_engine import GitEngineError
from core.llm_client import OllamaError
from core.schemas import Finding, ScanReport
from main import app

runner = CliRunner()


def make_finding(severity: str = "High") -> Finding:
    return Finding(
        file="app.py",
        line=12,
        cwe="CWE-89",
        owasp="A03:2021 - Injection",
        severity=severity,
        description="test",
        fix_diff="",
    )


@pytest.fixture
def set_report(monkeypatch):
    def _set(*severities: str) -> None:
        report = ScanReport(findings=[make_finding(s) for s in severities])
        monkeypatch.setattr(main, "scan_staged", lambda **kwargs: report)

    return _set


@pytest.fixture
def writes(monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr(main, "write_report", lambda r, p: calls.append((r, p)))
    return calls


def test_scan_help():
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    assert "--output" in result.output


def test_fix_help():
    result = runner.invoke(app, ["fix", "--help"])
    assert result.exit_code == 0
    assert "--apply" in result.output


def test_scan_no_findings(set_report, writes, tmp_path):
    set_report()
    result = runner.invoke(app, ["scan", "--output", str(tmp_path / "report.md")])
    assert result.exit_code == 0
    assert "No vulnerabilities found" in result.output


def test_scan_high_finding_exits_1(set_report, writes, tmp_path):
    set_report("High")
    out = tmp_path / "report.md"
    result = runner.invoke(app, ["scan", "--output", str(out)])
    assert result.exit_code == 1
    assert len(writes) == 1
    assert writes[0][1] == str(out)
    assert "Total findings: 1" in result.output


def test_scan_low_finding_exits_0(set_report, writes, tmp_path):
    set_report("Low")
    result = runner.invoke(app, ["scan", "--output", str(tmp_path / "report.md")])
    assert result.exit_code == 0


def test_fix_dry_run_by_default(set_report, monkeypatch):
    set_report("High")
    seen: list[bool] = []

    def fake(report, dry_run):
        seen.append(dry_run)
        return ["app.py:12 - dry-run: patch applies"]

    monkeypatch.setattr(main, "apply_fixes", fake)
    result = runner.invoke(app, ["fix"])
    assert result.exit_code == 0
    assert seen == [True]
    assert "Dry run: no files were changed" in result.output


def test_fix_apply(set_report, monkeypatch):
    set_report("High")
    seen: list[bool] = []

    def fake(report, dry_run):
        seen.append(dry_run)
        return ["app.py:12 - applied"]

    monkeypatch.setattr(main, "apply_fixes", fake)
    result = runner.invoke(app, ["fix", "--apply"])
    assert result.exit_code == 0
    assert seen == [False]
    assert "Dry run" not in result.output


def test_scan_git_error(monkeypatch, tmp_path):
    def boom(**kwargs):
        raise GitEngineError("not a git repository")

    monkeypatch.setattr(main, "scan_staged", boom)
    result = runner.invoke(app, ["scan", "--output", str(tmp_path / "report.md")])
    assert result.exit_code == 2
    assert "Error: not a git repository" in result.output
    assert "Traceback" not in result.output


def test_fix_ollama_error(monkeypatch):
    def boom(**kwargs):
        raise OllamaError("connection refused")

    monkeypatch.setattr(main, "scan_staged", boom)
    result = runner.invoke(app, ["fix"])
    assert result.exit_code == 2
