"""Core domain models for CmdRecall.

These types are independent of any CLI, TUI, or storage backend.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class ShellType(str, Enum):
    """Supported shells for history import."""

    BASH = "bash"
    ZSH = "zsh"


class HistorySource(str, Enum):
    """Origin of a stored history record."""

    IMPORT = "import"


@dataclass(frozen=True)
class ParsedEntry:
    """A single command parsed from a shell history file before redaction."""

    command: str
    shell: ShellType
    timestamp: int | None = None
    cwd: str | None = None
    exit_code: int | None = None
    source: HistorySource = HistorySource.IMPORT


@dataclass(frozen=True)
class HistoryEntry:
    """A persisted, redacted command record loaded from storage."""

    id: int
    command: str
    shell: ShellType
    timestamp: int | None
    cwd: str | None
    exit_code: int | None
    source: str
    use_count: int


@dataclass(frozen=True)
class RedactionResult:
    """Outcome of running secret redaction over a command string."""

    text: str
    count: int


@dataclass(frozen=True)
class ImportResult:
    """Summary returned after importing a history file into storage."""

    shell: ShellType
    path: Path
    parsed: int
    inserted: int
    duplicates: int
    skipped: int
    redacted: int
