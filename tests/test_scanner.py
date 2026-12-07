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
