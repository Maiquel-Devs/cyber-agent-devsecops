import subprocess

import pytest

from core import patch_engine
from core.patch_engine import PatchError, apply_fixes, apply_patch, check_patch
from core.schemas import Finding, ScanReport

VALID = (
    "diff --git a/app.txt b/app.txt\n"
    "--- a/app.txt\n"
    "+++ b/app.txt\n"
    "@@ -1 +1 @@\n"
    "-hello\n"
    "+world\n"
)
INVALID = VALID.replace("-hello", "-goodbye")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "core.autocrlf", "false"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    (tmp_path / "app.txt").write_bytes(b"hello\n")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def make_report(*diffs: str) -> ScanReport:
    return ScanReport(
        findings=[
            Finding(
                file="app.txt",
                line=1,
                cwe="CWE-000",
                owasp="A00:2021 - Test",
                severity="Low",
                description="test",
                fix_diff=diff,
            )
            for diff in diffs
        ]
    )


def test_check_patch_valid(repo):
    assert check_patch(VALID) is True
    assert (repo / "app.txt").read_bytes() == b"hello\n"


def test_check_patch_invalid(repo):
    assert check_patch(INVALID) is False


def test_check_patch_empty(repo):
    assert check_patch("") is False


def test_apply_patch_valid(repo):
    apply_patch(VALID)
    assert (repo / "app.txt").read_bytes() == b"world\n"


def test_apply_patch_invalid(repo):
    with pytest.raises(PatchError):
        apply_patch(INVALID)
    assert (repo / "app.txt").read_bytes() == b"hello\n"


def test_apply_fixes_dry_run_valid(repo, monkeypatch):
    def fail(patch):
        pytest.fail("apply_patch must not be called in dry-run")

    monkeypatch.setattr(patch_engine, "apply_patch", fail)
    result = apply_fixes(make_report(VALID))
    assert result == ["app.txt:1 - dry-run: patch applies"]
    assert (repo / "app.txt").read_bytes() == b"hello\n"


def test_apply_fixes_dry_run_invalid(repo):
    result = apply_fixes(make_report(INVALID))
    assert result == ["app.txt:1 - dry-run: patch does not apply"]


def test_apply_fixes_empty_diff_does_not_call_git(repo, monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("git must not be called")

    monkeypatch.setattr(patch_engine.subprocess, "run", fail)
    result = apply_fixes(make_report("  \n"))
    assert result == ["app.txt:1 - skipped: no fix available"]


def test_apply_fixes_real_run_continues_after_skip(repo):
    result = apply_fixes(make_report(INVALID, VALID), dry_run=False)
    assert result == [
        "app.txt:1 - skipped: patch does not apply",
        "app.txt:1 - applied",
    ]
    assert (repo / "app.txt").read_bytes() == b"world\n"


def test_missing_git(monkeypatch):
    def boom(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(patch_engine.subprocess, "run", boom)
    with pytest.raises(PatchError, match="Git is not installed"):
        check_patch(VALID)
    with pytest.raises(PatchError, match="Git is not installed"):
        apply_patch(VALID)
