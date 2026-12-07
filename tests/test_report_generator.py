from core.report_generator import render_markdown, write_report
from core.schemas import Finding, ScanReport


def make(file="a.py", line=1, severity="High", description="desc", fix_diff=""):
    return Finding(
        file=file,
        line=line,
        cwe="CWE-89",
        owasp="A03:2021 - Injection",
        severity=severity,
        description=description,
        fix_diff=fix_diff,
    )


def test_summary_counts_include_zeros():
    md = render_markdown(ScanReport(findings=[make(severity="High"), make(severity="Low")]))
    assert "Total findings: 2" in md
    assert "| Critical | 0 |" in md
    assert "| High | 1 |" in md
    assert "| Medium | 0 |" in md
    assert "| Low | 1 |" in md
    assert "| Info | 0 |" in md


def test_empty_report():
    md = render_markdown(ScanReport(findings=[]))
    assert "No vulnerabilities found." in md
    assert "## Findings" not in md
    assert "## Details" not in md


def test_sorting():
    report = ScanReport(
        findings=[
            make(file="z.py", severity="Info"),
            make(file="b.py", line=5, severity="High"),
            make(file="b.py", line=2, severity="High"),
            make(file="a.py", severity="Critical"),
        ]
    )
    md = render_markdown(report)
    order = ["### 1. a.py:1", "### 2. b.py:2", "### 3. b.py:5", "### 4. z.py:1"]
    positions = [md.index(item) for item in order]
    assert positions == sorted(positions)


def test_pipe_escaped_in_table_cells():
    md = render_markdown(ScanReport(findings=[make(file="a|b.py", description="x | y")]))
    assert r"| a\|b.py |" in md
    assert "x | y" in md  # description is plain text in the details section


def test_diff_block_only_when_fix_present():
    with_fix = render_markdown(ScanReport(findings=[make(fix_diff="--- a\n+++ b")]))
    assert "```diff\n--- a\n+++ b\n```" in with_fix
    without = render_markdown(ScanReport(findings=[make(fix_diff="  \n")]))
    assert "```diff" not in without


def test_write_report(tmp_path):
    report = ScanReport(findings=[make(fix_diff="--- a\n+++ b")])
    target = tmp_path / "report.md"
    write_report(report, str(target))
    assert target.read_bytes().decode("utf-8") == render_markdown(report)
    assert b"\r" not in target.read_bytes()


def test_render_does_not_modify_input_order():
    findings = [make(file="z.py", severity="Low"), make(file="a.py", severity="Critical")]
    report = ScanReport(findings=findings)
    render_markdown(report)
    assert [f.file for f in report.findings] == ["z.py", "a.py"]
