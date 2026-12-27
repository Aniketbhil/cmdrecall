"""CLI tests using Typer's CliRunner and isolated temporary paths."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cmdrecall import app
from cmdrecall.storage import HistoryStore

runner = CliRunner()


def test_cli_version_and_entry_point() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "cmdrecall" in result.stdout

    proc = subprocess.run(
        [sys.executable, "-c", "from cmdrecall import main; main()", "--version"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert "cmdrecall" in proc.stdout


def test_cli_import_bash_idempotent_and_redacted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data_home = tmp_path / "xdg_data"
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    fake_pass = "fake-cli-password-123"
    history_file = tmp_path / "sample.bash_history"
    history_file.write_text(
        f"#1700000001\nmycli --password {fake_pass}\n#1700000002\ngit status\n",
        encoding="utf-8",
    )

    first = runner.invoke(app, ["import", "--file", str(history_file)])
    assert first.exit_code == 0, first.output
    assert "Inserted:   2" in first.stdout
    assert "Redacted:   1" in first.stdout

    second = runner.invoke(
        app, ["import", "--shell", "bash", "--file", str(history_file)]
    )
    assert second.exit_code == 0, second.output
    assert "Inserted:   0" in second.stdout
    assert "Duplicates: 2" in second.stdout

    db_path = data_home / "cmdrecall" / "history.db"
    assert db_path.exists()
    assert fake_pass.encode() not in db_path.read_bytes()
    if os.name == "posix":
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    with HistoryStore(db_path) as store:
        rows = store.list_entries()
    assert len(rows) == 2
    assert all(r.use_count == 1 for r in rows)


def test_cli_import_zsh_with_explicit_db(tmp_path: Path) -> None:
    db_path = tmp_path / "custom.db"
    history_file = tmp_path / "sample.history"
    history_file.write_bytes(
        b": 1700000200:0;echo one\\\n"
        b"two\n"
        b": 1700000205:1;curl -H 'Authorization: Bearer fake-zsh-tok' https://x.test\n"
        b"plain cmd \xff\n"
    )

    res = runner.invoke(
        app, ["import", "--file", str(history_file), "--db", str(db_path)]
    )
    assert res.exit_code == 0, res.output
    assert "Imported zsh history" in res.stdout
    assert "Inserted:   3" in res.stdout
    assert "Redacted:   1" in res.stdout
    assert b"fake-zsh-tok" not in db_path.read_bytes()


def test_cli_import_errors(tmp_path: Path) -> None:
    missing = runner.invoke(
        app, ["import", "--shell", "bash", "--file", str(tmp_path / "nope")]
    )
    assert missing.exit_code == 1
    assert "not found" in missing.output

    directory = runner.invoke(
        app, ["import", "--shell", "bash", "--file", str(tmp_path)]
    )
    assert directory.exit_code == 1
    assert "directory" in directory.output

    ambiguous_file = tmp_path / "plain.txt"
    ambiguous_file.write_text("git status\n", encoding="utf-8")
    ambiguous = runner.invoke(app, ["import", "--file", str(ambiguous_file)])
    assert ambiguous.exit_code == 1
    assert "--shell" in ambiguous.output
