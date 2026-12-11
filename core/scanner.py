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
    findings = []
    for chunk in group_chunks(file_diffs, max_chars):
        findings.extend(agent.analyze(chunk).findings)
    return ScanReport(findings=findings)
