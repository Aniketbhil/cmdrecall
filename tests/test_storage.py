"""Unit tests for versioned, owner-only SQLite storage."""

from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path

import pytest

from cmdrecall.models import HistorySource, ParsedEntry, ShellType
from cmdrecall.storage import SCHEMA_VERSION, HistoryStore, SchemaVersionError


def test_schema_version_and_nullable_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "history.db"
    with HistoryStore(db_path) as store:
        assert store.schema_version == SCHEMA_VERSION
        inserted, duplicates, skipped, redacted = store.insert_entries(
            [
                ParsedEntry(
                    command="git status",
                    shell=ShellType.BASH,
                    timestamp=1700000001,
                    cwd=None,
                    exit_code=None,
                    source=HistorySource.IMPORT,
                ),
                ParsedEntry(
                    command="ls -la",
                    shell=ShellType.ZSH,
                    timestamp=None,
                    cwd="/tmp/project",
                    exit_code=0,
                    source=HistorySource.IMPORT,
                ),
                ParsedEntry(command="   ", shell=ShellType.BASH),
            ]
        )
        assert (inserted, duplicates, skipped, redacted) == (2, 0, 1, 0)

        rows = store.list_entries()
        assert len(rows) == 2
        assert rows[0].command == "git status"
        assert rows[0].shell is ShellType.BASH
        assert rows[0].timestamp == 1700000001
        assert rows[0].cwd is None
        assert rows[0].exit_code is None
        assert rows[0].source == "import"
        assert rows[0].use_count == 1
        assert rows[1].cwd == "/tmp/project"
        assert rows[1].exit_code == 0

    if os.name == "posix":
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(db_path.parent.stat().st_mode) == 0o700


def test_rejects_newer_schema_version(tmp_path: Path) -> None:
    db_path = tmp_path / "future.db"
    conn = sqlite3.connect(db_path)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1};")
    conn.commit()
    conn.close()

    with pytest.raises(SchemaVersionError):
        HistoryStore(db_path)


def test_reimport_never_duplicates_or_inflates_counts(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    batch = [
        ParsedEntry(command="git status", shell=ShellType.BASH, timestamp=1700000001),
        ParsedEntry(command="pytest", shell=ShellType.BASH, timestamp=None),
        ParsedEntry(command="pytest", shell=ShellType.BASH, timestamp=None),
    ]

    with HistoryStore(db_path) as store:
        first = store.insert_entries(batch)
        second = store.insert_entries(batch)
        rows = store.list_entries()

    assert first == (2, 1, 0, 0)
    assert second == (0, 3, 0, 0)
    assert len(rows) == 2
    assert all(row.use_count == 1 for row in rows)


def test_redacts_before_writing_to_disk(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    fake_secret = "fake-super-secret-value-98765"
    fake_token = "ghp_" + "Z" * 36

    with HistoryStore(db_path) as store:
        inserted, duplicates, skipped, redacted = store.insert_entries(
            [
                ParsedEntry(
                    command=f"mycli --password {fake_secret} --token {fake_token}",
                    shell=ShellType.BASH,
                    timestamp=1700000042,
                )
            ]
        )
        assert (inserted, duplicates, skipped, redacted) == (1, 0, 0, 1)

    raw_bytes = db_path.read_bytes()
    assert fake_secret.encode() not in raw_bytes
    assert fake_token.encode() not in raw_bytes
