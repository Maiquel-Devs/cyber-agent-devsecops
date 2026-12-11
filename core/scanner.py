"""Diff scanner: splits the staged git diff into chunks and sends them to the agent."""

import re
from collections.abc import Iterator

from core.agents.security_agent import AegisAgent
from core.git_engine import GitEngineError, get_staged_diff  # noqa: F401
from core.schemas import Finding, ScanReport

DEFAULT_MAX_CHARS = 8000
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_MARKER_RE = re.compile(r"^(?:\[new:\d+\] |([+\- ])\[new:\d+\] )", re.MULTILINE)
_SECRET_RE = re.compile(
    r"""[\w-]*(?:api[_-]?key|secret|token|password|passwd|pwd)[\w-]*\s*[=:]\s*["'][^"']{4,}["']""",
    re.IGNORECASE,
)
SECRET_CWE = "CWE-798"
SECRET_OWASP = "A07:2021 - Identification and Authentication Failures"


def strip_annotation(text: str) -> str:
    """Remove "[new:<n>] " markers added by annotate_added_lines.

    Handles the marker directly after the diff prefix ("+[new:1] x") and, for a
    model that copies it wrongly, at the very start of a line ("[new:1] +x").
    """
    return _MARKER_RE.sub(lambda m: m.group(1) or "", text)


def _walk_diff(diff: str) -> Iterator[tuple[str, str, int | None]]:
    """Yield (line, file path, new-file line number) for every line of a diff.

    The number is None unless the line is an added line inside a hunk.
    """
    path = ""
    new_line: int | None = None
    for line in diff.splitlines(keepends=True):
        match = _HUNK_RE.match(line)
        if line.startswith("diff --git "):
            new_line = None
        elif new_line is None and line.startswith("+++ "):
            path = line[4:].strip().removeprefix("b/")
        elif match:
            new_line = int(match.group(1))
        elif new_line is not None and line.startswith("+"):
            yield line, path, new_line
            new_line += 1
            continue
        elif new_line is not None and line.startswith(" "):
            new_line += 1
        yield line, path, None


def annotate_added_lines(diff: str) -> str:
    """Insert "[new:<n>] " after the "+" of each added line (n = new-file line number).

    Headers, removed lines and context lines are left unchanged. A diff without
    hunk headers is returned unchanged.
    """
    return "".join(
        f"+[new:{number}] {line[1:]}" if number is not None else line
        for line, _path, number in _walk_diff(diff)
    )


def iter_added_lines(diff: str) -> Iterator[tuple[str, int, str]]:
    """Yield (file path, new-file line number, line text) for each added line."""
    for line, path, number in _walk_diff(diff):
        if number is not None:
            yield path, number, line[1:].rstrip("\r\n")


def detect_secrets(diff: str) -> list[Finding]:
    """Find hardcoded secrets in added lines with a deterministic pattern."""
    return [
        Finding(
            file=path,
            line=number,
            cwe=SECRET_CWE,
            owasp=SECRET_OWASP,
            severity="High",
            description="Hardcoded secret assigned to a string literal (detected by pattern)",
            fix_diff="",
        )
        for path, number, text in iter_added_lines(diff)
        if _SECRET_RE.search(text)
    ]


def merge_secret_findings(findings: list[Finding], secrets: list[Finding]) -> list[Finding]:
    """Append secret findings the model did not already report (same file, line, CWE-798)."""
    seen = {(f.file, f.line) for f in findings if f.cwe.upper() == SECRET_CWE}
    return findings + [s for s in secrets if (s.file, s.line) not in seen]


def split_diff_by_file(diff: str) -> list[str]:
    """Split a git diff into one string per file, preserving the original text."""
    if not diff.strip():
        return []
    parts: list[str] = []
    current: list[str] = []
    for line in diff.splitlines(keepends=True):
        if line.startswith("diff --git ") and current:
            parts.append("".join(current))
            current = []
        current.append(line)
    if current:
        parts.append("".join(current))
    return parts


def group_chunks(file_diffs: list[str], max_chars: int = DEFAULT_MAX_CHARS) -> list[str]:
    """Pack consecutive file diffs into chunks of at most max_chars characters."""
    chunks: list[str] = []
    current = ""
    for file_diff in file_diffs:
        if current and len(current) + len(file_diff) > max_chars:
            chunks.append(current)
            current = ""
        current += file_diff
    if current:
        chunks.append(current)
    # Limitation: a single file diff larger than max_chars is kept whole as its
    # own chunk (never truncated or split), so such a chunk may exceed max_chars.
    return chunks


def _is_excluded(file_diff: str, prefixes: tuple[str, ...]) -> bool:
    """Return True if the file diff header matches any excluded path prefix."""
    return any(file_diff.startswith(f"diff --git a/{p}") for p in prefixes)


def scan_staged(
    max_chars: int = DEFAULT_MAX_CHARS,
    agent=None,
    exclude_prefixes: tuple[str, ...] = (),
) -> ScanReport:
    """Scan the staged diff and return the merged report.

    exclude_prefixes: file diffs whose path starts with any of these prefixes
    are dropped before scanning. If nothing remains, the agent is not called.

    GitEngineError, OllamaError and AgentError are intentionally not caught.
    """
    if agent is None:
        agent = AegisAgent()
    diff = get_staged_diff()
    if not diff.strip():
        return ScanReport(findings=[])
    file_diffs = split_diff_by_file(diff)
    if exclude_prefixes:
        file_diffs = [d for d in file_diffs if not _is_excluded(d, exclude_prefixes)]
        if not file_diffs:
            return ScanReport(findings=[])
    secrets = detect_secrets("".join(file_diffs))
    findings = []
    file_diffs = [annotate_added_lines(d) for d in file_diffs]
    for chunk in group_chunks(file_diffs, max_chars):
        for finding in agent.analyze(chunk).findings:
            finding.fix_diff = strip_annotation(finding.fix_diff)
            findings.append(finding)
    return ScanReport(findings=merge_secret_findings(findings, secrets))
