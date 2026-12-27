"""Versioned, owner-only SQLite storage for CmdRecall history."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from types import TracebackType

from cmdrecall.models import HistoryEntry, ParsedEntry, ShellType
from cmdrecall.redaction import redact_command

SCHEMA_VERSION = 1

_MIGRATIONS: dict[int, str] = {
    1: """
    CREATE TABLE IF NOT EXISTS commands (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        command TEXT NOT NULL,
        shell TEXT NOT NULL CHECK (shell IN ('bash', 'zsh')),
        timestamp INTEGER,
        cwd TEXT,
        exit_code INTEGER,
        source TEXT NOT NULL,
        use_count INTEGER NOT NULL DEFAULT 1 CHECK (use_count >= 1),
        fingerprint TEXT NOT NULL UNIQUE
    );
    CREATE INDEX IF NOT EXISTS idx_commands_timestamp
        ON commands (timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_commands_shell
        ON commands (shell);
    """,
}


class SchemaVersionError(RuntimeError):
    """Raised when the database schema is newer than this version of CmdRecall."""


def compute_fingerprint(
    shell: ShellType,
    timestamp: int | None,
    redacted_command: str,
) -> str:
    """Compute a deterministic deduplication key from redacted fields only.

    Computing the hash *after* redaction ensures no raw secret (or brute-forceable
    hash of a raw secret) is ever written to disk.
    """
    ts_part = "" if timestamp is None else str(timestamp)
    payload = f"{shell.value}\x00{ts_part}\x00{redacted_command}".encode()
    return hashlib.sha256(payload).hexdigest()


def _ensure_owner_only_file(path: Path) -> None:
    """Create the database file if missing and restrict it to owner read/write."""
    parent = path.parent
    parent_existed = parent.exists()
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not parent_existed and os.name == "posix":
        os.chmod(parent, 0o700)

    flags = os.O_CREAT | os.O_RDWR
    fd = os.open(path, flags, 0o600)
    os.close(fd)
    if os.name == "posix":
        os.chmod(path, 0o600)


class HistoryStore:
    """SQLite-backed storage for redacted shell history records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        _ensure_owner_only_file(db_path)
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA journal_mode = DELETE;")
        self._conn.execute("PRAGMA secure_delete = ON;")
        self._migrate()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> HistoryStore:  # noqa: PYI034
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def schema_version(self) -> int:
        """Return the current SQLite ``PRAGMA user_version``."""
        row = self._conn.execute("PRAGMA user_version;").fetchone()
        return int(row[0]) if row is not None else 0

    def _migrate(self) -> None:
        """Apply pending schema migrations sequentially."""
        current = self.schema_version
        if current > SCHEMA_VERSION:
            raise SchemaVersionError(
                f"Database schema version {current} is newer than supported "
                f"version {SCHEMA_VERSION}."
            )
        for version in range(current + 1, SCHEMA_VERSION + 1):
            sql = _MIGRATIONS[version]
            with self._conn:
                self._conn.executescript(sql)
                self._conn.execute(f"PRAGMA user_version = {version};")

    def insert_entries(
        self, entries: Iterable[ParsedEntry]
    ) -> tuple[int, int, int, int]:
        """Redact and insert parsed entries idempotently.

        Returns ``(inserted, duplicates, skipped, redacted)``.
        Re-inserting the same entries never creates duplicates or inflates
        ``use_count``.
        """
        inserted = 0
        duplicates = 0
        skipped = 0
        redacted = 0

        with self._conn:
            for entry in entries:
                if not entry.command or not entry.command.strip():
                    skipped += 1
                    continue

                result = redact_command(entry.command)
                if result.count > 0:
                    redacted += 1

                fingerprint = compute_fingerprint(
                    shell=entry.shell,
                    timestamp=entry.timestamp,
                    redacted_command=result.text,
                )
                cursor = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO commands
                        (command, shell, timestamp, cwd, exit_code, source,
                         use_count, fingerprint)
                    VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        result.text,
                        entry.shell.value,
                        entry.timestamp,
                        entry.cwd,
                        entry.exit_code,
                        entry.source.value,
                        fingerprint,
                    ),
                )
                if cursor.rowcount == 1:
                    inserted += 1
                else:
                    duplicates += 1

        if os.name == "posix":
            os.chmod(self.db_path, 0o600)

        return inserted, duplicates, skipped, redacted

    def list_entries(self) -> list[HistoryEntry]:
        """Return all stored entries ordered by insertion id."""
        rows = self._conn.execute(
            """
            SELECT id, command, shell, timestamp, cwd, exit_code, source, use_count
            FROM commands
            ORDER BY id ASC
            """
        ).fetchall()
        return [
            HistoryEntry(
                id=int(row["id"]),
                command=str(row["command"]),
                shell=ShellType(str(row["shell"])),
                timestamp=int(row["timestamp"])
                if row["timestamp"] is not None
                else None,
                cwd=str(row["cwd"]) if row["cwd"] is not None else None,
                exit_code=int(row["exit_code"])
                if row["exit_code"] is not None
                else None,
                source=str(row["source"]),
                use_count=int(row["use_count"]),
            )
            for row in rows
        ]

    def count(self) -> int:
        """Return the total number of stored command records."""
        row = self._conn.execute("SELECT COUNT(*) FROM commands;").fetchone()
        return int(row[0]) if row is not None else 0
