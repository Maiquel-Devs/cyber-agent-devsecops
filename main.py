"""Aegis CLI entry point."""

import typer

app = typer.Typer(help="Aegis: defensive code security auditor.")


@app.callback()
def main() -> None:
    """Aegis: defensive code security auditor."""
