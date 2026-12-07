"""Security report generator: renders a ScanReport as Markdown and writes it to disk."""

from core.schemas import Finding, ScanReport

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def _escape_cell(text: str) -> str:
    """Escape text for use inside a Markdown table cell."""
    return text.replace("|", "\\|").replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    """Return a new list sorted by severity, then file, then line."""
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.index(f.severity), f.file, f.line),
    )


def render_markdown(report: ScanReport) -> str:
    """Render the report as a Markdown string with "\n" line endings."""
    lines: list[str] = ["# Security Report", "", "## Summary", ""]

    if not report.findings:
        lines.append("No vulnerabilities found.")
        return "\n".join(lines) + "\n"

    findings = _sort_findings(report.findings)

    lines.append(f"Total findings: {len(findings)}")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for severity in SEVERITY_ORDER:
        count = sum(1 for f in findings if f.severity == severity)
        lines.append(f"| {severity} | {count} |")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    lines.append("| # | File | Line | Severity | CWE | OWASP |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for n, f in enumerate(findings, start=1):
        cells = [
            str(n),
            _escape_cell(f.file),
            str(f.line),
            _escape_cell(f.severity),
            _escape_cell(f.cwe),
            _escape_cell(f.owasp),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")

    lines.append("## Details")
    lines.append("")
    for n, f in enumerate(findings, start=1):
        lines.append(f"### {n}. {f.file}:{f.line}")
        lines.append("")
        lines.append(f"- **CWE:** {f.cwe}")
        lines.append(f"- **OWASP:** {f.owasp}")
        lines.append(f"- **Severity:** {f.severity}")
        lines.append("")
        lines.append(f.description)
        lines.append("")
        if f.fix_diff.strip():
            lines.append("```diff")
            lines.append(f.fix_diff)
            lines.append("```")
            lines.append("")

    return "\n".join(lines).rstrip("\n") + "\n"


def write_report(report: ScanReport, path: str = "SECURITY_REPORT.md") -> None:
    """Write the rendered Markdown report to the given path."""
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_markdown(report))
