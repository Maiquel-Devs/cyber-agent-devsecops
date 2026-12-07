"""Git helpers that read repository state, such as the diff of staged changes."""

import subprocess


class GitEngineError(Exception):
    """Raised when git is not installed or a git command fails (e.g. not a repository)."""


def get_staged_diff() -> str:
    """Return the diff of the changes staged for commit."""
    try:
        check = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=False,
        )
    except FileNotFoundError as exc:
        raise GitEngineError("Git is not installed or not available in PATH.") from exc

    if (
        check.returncode != 0
        or check.stdout.decode("utf-8", errors="replace").strip() != "true"
    ):
        raise GitEngineError("Not a git repository. Run this command inside a git repository.")

    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--no-color"],
            capture_output=True,
            text=False,
        )
    except FileNotFoundError as exc:
        raise GitEngineError("Git is not installed or not available in PATH.") from exc

    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise GitEngineError(
            f"Git failed: {stderr}. Is the current directory a git repository?"
        )

    return result.stdout.decode("utf-8", errors="replace")
