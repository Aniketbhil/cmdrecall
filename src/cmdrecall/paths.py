"""User data directory and default path resolution."""

from __future__ import annotations

from pathlib import Path

from platformdirs import user_data_path

from cmdrecall.models import ShellType

APP_NAME = "cmdrecall"
DB_FILENAME = "history.db"


def get_data_dir() -> Path:
    """Return the platform-appropriate user data directory for CmdRecall."""
    return user_data_path(appname=APP_NAME, appauthor=False)


def get_default_db_path() -> Path:
    """Return the default SQLite database path inside the user data directory."""
    return get_data_dir() / DB_FILENAME


def get_default_history_path(shell: ShellType) -> Path:
    """Return the standard history file location for the given shell."""
    home = Path.home()
    if shell is ShellType.BASH:
        return home / ".bash_history"
    return home / ".zsh_history"
