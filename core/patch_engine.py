"""Apply the fixes suggested in a ScanReport with git apply. Every patch is checked before it is applied. Dry run is the default."""

import subprocess

from core.schemas import ScanReport

_GIT_MISSING = "Git is not installed or not available in PATH."


class PatchError(Exception):
    """Raised when git is unavailable or a patch cannot be applied."""


def _run_git(args: list[str], patch: str) -> subprocess.CompletedProcess:
    """Run git with the patch on stdin, translating a missing git binary."""
    try:
        return subprocess.run(
            ["git", *args],
            input=patch.encode("utf-8"),
            capture_output=True,
        )
    except FileNotFoundError as exc:
        raise PatchError(_GIT_MISSING) from exc


def check_patch(patch: str) -> bool:
    """Return True if the patch applies cleanly to the working directory."""
    if not patch.strip():
        return False
    return _run_git(["apply", "--check", "-"], patch).returncode == 0


def apply_patch(patch: str) -> None:
    """Apply the patch, raising PatchError if it cannot be applied."""
    if not check_patch(patch):
        raise PatchError("Patch does not apply cleanly; nothing was changed.")
    result = _run_git(["apply", "-"], patch)
    if result.returncode != 0:
        raise PatchError(result.stderr.decode("utf-8", errors="replace"))


def apply_fixes(report: ScanReport, dry_run: bool = True) -> list[str]:
    """Return one status string per finding, in report order."""
    results: list[str] = []
    for finding in report.findings:
        prefix = f"{finding.file}:{finding.line} - "
        results.append(prefix + _fix_status(finding.fix_diff, dry_run))
    return results


def _fix_status(patch: str, dry_run: bool) -> str:
    """Compute the status text for a single patch."""
    if not patch.strip():
        return "skipped: no fix available"
    if dry_run:
        if check_patch(patch):
            return "dry-run: patch applies"
        return "dry-run: patch does not apply"
    if not check_patch(patch):
        return "skipped: patch does not apply"
    try:
        apply_patch(patch)
    except PatchError as exc:
        return f"failed: {exc}"
    return "applied"
