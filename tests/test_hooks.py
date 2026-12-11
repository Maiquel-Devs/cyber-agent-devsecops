import os

import pytest
from typer.testing import CliRunner

import core.scanner as scanner
from core.schemas import ScanReport
from hooks.install_hooks import HookError, install_hook
from main import app

runner = CliRunner()
PYTHON = "C:\\Python\\python.exe"


@pytest.fixture
def repo(tmp_path):
    (tmp_path / ".git").mkdir()
    return tmp_path


class FakeAgent:
    def __init__(self):
        self.calls: list[str] = []

    def analyze(self, chunk: str) -> ScanReport:
        self.calls.append(chunk)
        return ScanReport(findings=[])


def diff_for(path: str) -> str:
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n"


def test_install_writes_hook(repo):
    hook = install_hook(repo, python=PYTHON)
    text = hook.read_text(encoding="utf-8")
    assert "--exclude vulnerable_app/" in text
    assert '"C:/Python/python.exe"' in text


def test_hook_format(repo):
    data = install_hook(repo, python=PYTHON).read_bytes()
    assert data.startswith(b"#!/bin/sh")
    assert data.endswith(b"\n") and not data.endswith(b"\n\n")
    assert b"\r" not in data


def test_second_install_without_force(repo):
    hook = install_hook(repo, python=PYTHON)
    old = hook.read_bytes()
    with pytest.raises(FileExistsError):
        install_hook(repo, python="/other/python")
    assert hook.read_bytes() == old


def test_second_install_with_force(repo):
    hook = install_hook(repo, python=PYTHON)
    install_hook(repo, python="/other/python", force=True)
    assert "/other/python" in hook.read_text(encoding="utf-8")


def test_no_git_directory(tmp_path):
    with pytest.raises(HookError):
        install_hook(tmp_path, python=PYTHON)


@pytest.mark.skipif(os.name == "nt", reason="executable bit is not used on Windows")
def test_executable_bit(repo):
    hook = install_hook(repo, python=PYTHON)
    assert hook.stat().st_mode & 0o777 == 0o755


def test_scan_excludes_prefix(monkeypatch):
    monkeypatch.setattr(
        scanner,
        "get_staged_diff",
        lambda: diff_for("vulnerable_app/app.py") + diff_for("core/x.py"),
    )
    agent = FakeAgent()
    scanner.scan_staged(agent=agent, exclude_prefixes=("vulnerable_app/",))
    assert len(agent.calls) == 1
    assert "core/x.py" in agent.calls[0]
    assert "vulnerable_app" not in agent.calls[0]


def test_scan_all_excluded(monkeypatch):
    monkeypatch.setattr(scanner, "get_staged_diff", lambda: diff_for("vulnerable_app/app.py"))
    agent = FakeAgent()
    report = scanner.scan_staged(agent=agent, exclude_prefixes=("vulnerable_app/",))
    assert report.findings == []
    assert agent.calls == []


def test_install_hook_command(repo, monkeypatch):
    monkeypatch.chdir(repo)
    first = runner.invoke(app, ["install-hook"])
    assert first.exit_code == 0
    assert (repo / ".git" / "hooks" / "pre-commit").exists()
    second = runner.invoke(app, ["install-hook"])
    assert second.exit_code == 2
    assert "Error:" in second.output
