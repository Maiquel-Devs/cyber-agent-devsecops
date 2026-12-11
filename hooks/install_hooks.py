"""Install a Git pre-commit hook that scans the staged diff with Aegis."""

import os
import sys
from pathlib import Path

HOOK_TEMPLATE = """#!/bin/sh
# Installed by Aegis. Scans the staged diff before each commit.
# Skip once with: git commit --no-verify
"{python}" -m main scan --exclude vulnerable_app/ --output .git/aegis-report.md
status=$?
if [ "$status" -eq 2 ]; then
  echo "Aegis: scan could not run (Ollama unreachable or error). Commit allowed."
  exit 0
fi
exit "$status"
"""


class HookError(Exception):
    """Raised when the target is not a Git repository."""


def render_hook(python: str) -> str:
    """Return the hook script text using a forward-slash interpreter path."""
    return HOOK_TEMPLATE.format(python=Path(python).as_posix())


def install_hook(
    repo_root: Path = Path("."),
    python: str = sys.executable,
    force: bool = False,
) -> Path:
    """Write the pre-commit hook into the repository and return its path."""
    git_dir = repo_root / ".git"
    if not git_dir.exists():
        raise HookError("Not a git repository. Run this command inside a git repository.")
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook = hooks_dir / "pre-commit"
    if hook.exists() and not force:
        raise FileExistsError("A pre-commit hook already exists. Use --force to overwrite it.")
    with open(hook, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_hook(python))
    if os.name != "nt":
        os.chmod(hook, 0o755)
    return hook
