"""Thin Typer CLI layer for CmdRecall.

All parsing, redaction, and storage logic lives in dedicated core modules.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Annotated

import typer

from cmdrecall.importers import detect_shell, import_history_file
from cmdrecall.models import ShellType
from cmdrecall.paths import get_default_db_path, get_default_history_path
from cmdrecall.storage import HistoryStore, SchemaVersionError


def _get_version() -> str:
    try:
        return version("cmdrecall")
    except PackageNotFoundError:
        return "0.1.0"


def _version_callback(show_version: bool) -> None:
    if show_version:
        typer.echo(f"cmdrecall {_get_version()}")
        raise typer.Exit()


app = typer.Typer(
    name="cmdrecall",
    help="Local-first, intent-searchable shell history.",
    no_args_is_help=True,
    add_completion=False,
)


@app.callback()
def _root_options(
    show_version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show the CmdRecall version and exit.",
        ),
    ] = False,
) -> None:
    """Global CLI options."""


@app.command(name="import")
def import_command(
    shell: Annotated[
        ShellType | None,
        typer.Option(
            "--shell",
            "-s",
            case_sensitive=False,
            help="Shell format to import (bash or zsh). Auto-detected when possible.",
        ),
    ] = None,
    file: Annotated[
        Path | None,
        typer.Option(
            "--file",
            "-f",
            help="Path to the shell history file. Defaults to the shell's standard file.",
        ),
    ] = None,
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Path to the SQLite database. Defaults to the user data directory.",
        ),
    ] = None,
) -> None:
    """Import Bash or Zsh shell history into the local redacted database."""
    target_file = file
    resolved_shell = shell

    if resolved_shell is None:
        if target_file is None:
            typer.echo(
                "Error: specify --shell (bash or zsh) or --file so the format "
                "can be determined.",
                err=True,
            )
            raise typer.Exit(code=1)
        if not target_file.exists():
            typer.echo(f"Error: history file not found: {target_file}", err=True)
            raise typer.Exit(code=1)
        if target_file.is_dir():
            typer.echo(f"Error: path is a directory: {target_file}", err=True)
            raise typer.Exit(code=1)
        try:
            sample = target_file.read_bytes()[:4096]
        except OSError as exc:
            typer.echo(f"Error: could not read history file: {exc}", err=True)
            raise typer.Exit(code=1) from exc
        resolved_shell = detect_shell(target_file, sample)
        if resolved_shell is None:
            typer.echo(
                f"Error: could not detect shell format for {target_file}. "
                "Pass --shell bash or --shell zsh.",
                err=True,
            )
            raise typer.Exit(code=1)

    if target_file is None:
        target_file = get_default_history_path(resolved_shell)

    if not target_file.exists():
        typer.echo(f"Error: history file not found: {target_file}", err=True)
        raise typer.Exit(code=1)
    if target_file.is_dir():
        typer.echo(f"Error: path is a directory: {target_file}", err=True)
        raise typer.Exit(code=1)

    db_path = db if db is not None else get_default_db_path()

    try:
        with HistoryStore(db_path) as store:
            result = import_history_file(target_file, resolved_shell, store)
    except SchemaVersionError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except OSError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(
        f"Imported {result.shell.value} history from {result.path}\n"
        f"  Parsed:     {result.parsed}\n"
        f"  Inserted:   {result.inserted}\n"
        f"  Duplicates: {result.duplicates}\n"
        f"  Skipped:    {result.skipped}\n"
        f"  Redacted:   {result.redacted}\n"
        f"  Database:   {db_path}"
    )


def main() -> None:
    """Console script entry point."""
    app()
