"""Diff scanner: splits the staged git diff into chunks and sends them to the agent."""

from core.agents.security_agent import AegisAgent
from core.git_engine import GitEngineError, get_staged_diff  # noqa: F401
from core.schemas import ScanReport

DEFAULT_MAX_CHARS = 8000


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


def scan_staged(max_chars: int = DEFAULT_MAX_CHARS, agent=None) -> ScanReport:
    """Scan the staged diff and return the merged report.

    GitEngineError, OllamaError and AgentError are intentionally not caught.
    """
    if agent is None:
        agent = AegisAgent()
    diff = get_staged_diff()
    if not diff.strip():
        return ScanReport(findings=[])
    chunks = group_chunks(split_diff_by_file(diff), max_chars)
    findings = []
    for chunk in chunks:
        findings.extend(agent.analyze(chunk).findings)
    return ScanReport(findings=findings)
