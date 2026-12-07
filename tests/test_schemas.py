import pytest
from pydantic import ValidationError

from core.schemas import Finding, ScanReport

VALID = {
    "file": "app.py",
    "line": 3,
    "cwe": "CWE-89",
    "owasp": "A03:2021 - Injection",
    "severity": "High",
    "description": "SQL injection.",
    "fix_diff": "",
}


def test_valid_finding_and_report():
    finding = Finding(**VALID)
    report = ScanReport(findings=[finding])
    assert report.findings[0].cwe == "CWE-89"


def test_invalid_severity_rejected():
    with pytest.raises(ValidationError):
        Finding(**{**VALID, "severity": "Severe"})


def test_missing_field_rejected():
    data = {k: v for k, v in VALID.items() if k != "cwe"}
    with pytest.raises(ValidationError):
        Finding(**data)
