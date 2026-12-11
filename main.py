"""Aegis CLI entry point."""

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from core.agents.base_agent import AgentError
from core.git_engine import GitEngineError
from core.llm_client import OllamaError
from core.patch_engine import PatchError, apply_fixes
from core.report_generator import write_report
from core.scanner import scan_staged
from core.schemas import ScanReport
from hooks.install_hooks import HookError, install_hook

app = typer.Typer(help="Aegis: defensive code security auditor.")
console = Console()
err_console = Console(stderr=True)

NO_FINDINGS_MESSAGE = "No vulnerabilities found in the staged changes."


@app.callback()
def main() -> None:
    """Aegis: defensive code security auditor."""


def _print_table(report: ScanReport) -> None:
    """Print the findings as a Rich table."""
    table = Table()
    for column in ("File", "Line", "Severity", "CWE", "OWASP"):
        table.add_column(column)
    for f in report.findings:
        table.add_row(f.file, str(f.line), f.severity, f.cwe, f.owasp)
    console.print(table)


@app.command()
def scan(
    output: Path = typer.Option(
        Path("SECURITY_REPORT.md"), help="Where to write the Markdown report."
    ),
    exclude: list[str] = typer.Option(
        [],
        help="Skip files whose path starts with this prefix. Repeat for several prefixes.",
    ),
) -> None:
    """Scan the staged changes and write a security report."""
    try:
        report = scan_staged(exclude_prefixes=tuple(exclude))
        write_report(report, str(output))
        if not report.findings:
            console.print(NO_FINDINGS_MESSAGE)
            return
        _print_table(report)
        console.print(
            f"Total findings: {len(report.findings)}. Report written to {output}."
        )
        if any(f.severity in ("High", "Critical") for f in report.findings):
            raise typer.Exit(code=1)
    except (GitEngineError, OllamaError, AgentError, PatchError) as exc:
        err_console.print(f"Error: {exc}", style="bold red", markup=False)
        raise typer.Exit(code=2)


@app.command()
def fix(
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Apply the suggested patches. Without this flag, only a dry run is shown.",
    ),
) -> None:
    """Show or apply the fixes suggested for the staged changes."""
    try:
        report = scan_staged()
        if not report.findings:
            console.print(NO_FINDINGS_MESSAGE)
            return
        for status in apply_fixes(report, dry_run=not apply):
            console.print(status, markup=False)
        if not apply:
            console.print(
                "Dry run: no files were changed. Use --apply to apply the patches.",
                style="yellow",
            )
    except (GitEngineError, OllamaError, AgentError, PatchError) as exc:
        err_console.print(f"Error: {exc}", style="bold red", markup=False)
        raise typer.Exit(code=2)


@app.command("install-hook")
def install_hook_command(
    force: bool = typer.Option(False, "--force", help="Overwrite an existing pre-commit hook."),
) -> None:
    """Install the Git pre-commit hook. Skip the hook once with: git commit --no-verify"""
    try:
        hook = install_hook(force=force)
    except (HookError, FileExistsError) as exc:
        err_console.print(f"Error: {exc}", markup=False)
        raise typer.Exit(code=2)
    console.print(f"Pre-commit hook installed at {hook}.", markup=False)


if __name__ == "__main__":
    app()
