"""Pydantic schemas for the structured security scan report."""

from typing import Literal

from pydantic import BaseModel


class Finding(BaseModel):
    """A single security vulnerability found in a git diff."""

    file: str
    line: int
    cwe: str
    owasp: str
    severity: Literal["Critical", "High", "Medium", "Low", "Info"]
    description: str
    fix_diff: str


class ScanReport(BaseModel):
    """The full list of findings returned by a security agent."""

    findings: list[Finding] = []
