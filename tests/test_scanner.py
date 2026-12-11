import pytest

import core.scanner as scanner
from core.git_engine import GitEngineError
from core.schemas import Finding, ScanReport

DIFF_A = "diff --git a/a.py b/a.py\n+x = 1\n"
DIFF_B = "diff --git a/b.py b/b.py\n+y = 2\n"


class FakeAgent:
    def __init__(self):
        self.diffs = []

    def analyze(self, diff):
        self.diffs.append(diff)
        finding = Finding(
            file="f.py",
            line=len(self.diffs),
            cwe="CWE-89",
            owasp="A03:2021 - Injection",
            severity="High",
            description="d",
            fix_diff="",
        )
        return ScanReport(findings=[finding])


def test_split_two_files():
    parts = scanner.split_diff_by_file(DIFF_A + DIFF_B)
    assert parts == [DIFF_A, DIFF_B]
    assert all(p.startswith("diff --git ") for p in parts)


def test_split_empty():
    assert scanner.split_diff_by_file("") == []


def test_group_packs_small_diffs():
    assert scanner.group_chunks([DIFF_A, DIFF_B], 1000) == [DIFF_A + DIFF_B]


def test_group_new_chunk_when_exceeding():
    limit = len(DIFF_A) + len(DIFF_B) - 1
    assert scanner.group_chunks([DIFF_A, DIFF_B], limit) == [DIFF_A, DIFF_B]


def test_group_oversized_kept_whole():
    big = "diff --git a/big b/big\n" + "+" * 500 + "\n"
    chunks = scanner.group_chunks([DIFF_A, big, DIFF_B], 100)
    assert big in chunks
    assert len(chunks) == 3


def test_scan_empty_diff_skips_agent(monkeypatch):
    monkeypatch.setattr(scanner, "get_staged_diff", lambda: "  \n")
    agent = FakeAgent()
    assert scanner.scan_staged(agent=agent).findings == []
    assert agent.diffs == []


def test_scan_calls_agent_per_chunk(monkeypatch):
    monkeypatch.setattr(scanner, "get_staged_diff", lambda: DIFF_A + DIFF_B)
    agent = FakeAgent()
    report = scanner.scan_staged(max_chars=len(DIFF_A), agent=agent)
    assert agent.diffs == [DIFF_A, DIFF_B]
    assert [f.line for f in report.findings] == [1, 2]


def test_scan_propagates_git_error(monkeypatch):
    def boom():
        raise GitEngineError("no git")

    monkeypatch.setattr(scanner, "get_staged_diff", boom)
    with pytest.raises(GitEngineError):
        scanner.scan_staged(agent=FakeAgent())


def test_annotate_numbers_added_lines_from_hunk_header():
    diff = (
        "diff --git a/a.py b/a.py\n"
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -10,2 +40,3 @@\n"
        " ctx\n"
        "+one\n"
        "+two\n"
    )
    result = scanner.annotate_added_lines(diff)
    assert "+[new:41] one\n" in result
    assert "+[new:42] two\n" in result
    assert "+++ b/a.py\n" in result


def test_annotate_leaves_removed_and_context_lines_unchanged():
    diff = "@@ -1,3 +1,3 @@\n ctx\n-old\n+new\n tail\n+last\n"
    result = scanner.annotate_added_lines(diff)
    assert result == (
        "@@ -1,3 +1,3 @@\n ctx\n-old\n+[new:2] new\n tail\n+[new:4] last\n"
    )


def test_annotate_returns_input_unchanged_without_hunk_header():
    assert scanner.annotate_added_lines(DIFF_A) == DIFF_A


def test_annotate_keeps_plus_as_first_character():
    result = scanner.annotate_added_lines("@@ -0,0 +12,1 @@\n+query = 1\n")
    assert result == "@@ -0,0 +12,1 @@\n+[new:12] query = 1\n"


def test_strip_annotation_handles_both_forms():
    assert scanner.strip_annotation("+[new:12] query = 1") == "+query = 1"
    assert scanner.strip_annotation("[new:12] +query = 1") == "+query = 1"
    assert scanner.strip_annotation("+query = 1") == "+query = 1"


def test_strip_annotation_round_trips_two_hunks():
    diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        "@@ -1,2 +1,3 @@\n ctx\n-old\n+new\n+more\n"
        "@@ -20,1 +21,2 @@\n ctx2\n+tail\n"
    ).replace("\n", "\r\n")
    assert scanner.strip_annotation(scanner.annotate_added_lines(diff)) == diff


def test_scan_strips_annotation_from_fix_diff(monkeypatch):
    class AnnotatedFixAgent:
        def analyze(self, diff):
            fix = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+[new:1] y\n"
            return ScanReport(
                findings=[
                    Finding(
                        file="a.py",
                        line=1,
                        cwe="CWE-89",
                        owasp="A03:2021 - Injection",
                        severity="High",
                        description="d",
                        fix_diff=fix,
                    )
                ]
            )

    monkeypatch.setattr(scanner, "get_staged_diff", lambda: DIFF_A)
    report = scanner.scan_staged(agent=AnnotatedFixAgent())
    assert "[new:" not in report.findings[0].fix_diff
    assert report.findings[0].fix_diff.endswith("+y\n")


SECRET_DIFF = (
    "diff --git a/app.py b/app.py\n"
    "new file mode 100644\n"
    "--- /dev/null\n"
    "+++ b/app.py\n"
    "@@ -0,0 +1,4 @@\n"
    "+import os\n"
    "+\n"
    '+API_KEY = "sk-live-1234567890abcdef"\n'
    '+name = "short"\n'
)


def _secret_finding(line, cwe="CWE-798"):
    return Finding(
        file="app.py",
        line=line,
        cwe=cwe,
        owasp="A07:2021 - Identification and Authentication Failures",
        severity="High",
        description="d",
        fix_diff="",
    )


class StaticAgent:
    def __init__(self, findings):
        self.findings = findings

    def analyze(self, diff):
        return ScanReport(findings=list(self.findings))


def test_detect_secrets_finds_api_key_on_right_line():
    found = scanner.detect_secrets(SECRET_DIFF)
    assert [(f.file, f.line, f.cwe) for f in found] == [("app.py", 3, "CWE-798")]
    assert found[0].severity == "High"
    assert found[0].fix_diff == ""


def test_detect_secrets_ignores_short_values_and_removed_lines():
    diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        "@@ -1,2 +1,2 @@\n"
        '-password = "hunter2hunter2"\n'
        '+password = "abc"\n'
        ' token = "context-line-value"\n'
    )
    assert scanner.detect_secrets(diff) == []


def test_scan_reports_secret_when_model_finds_nothing(monkeypatch):
    monkeypatch.setattr(scanner, "get_staged_diff", lambda: SECRET_DIFF)
    report = scanner.scan_staged(agent=StaticAgent([]))
    assert [(f.line, f.cwe) for f in report.findings] == [(3, "CWE-798")]


def test_scan_does_not_duplicate_model_secret_finding(monkeypatch):
    monkeypatch.setattr(scanner, "get_staged_diff", lambda: SECRET_DIFF)
    report = scanner.scan_staged(agent=StaticAgent([_secret_finding(3)]))
    assert len(report.findings) == 1
