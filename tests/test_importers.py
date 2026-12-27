"""Unit tests for Bash and Zsh history parsers."""

from __future__ import annotations

from pathlib import Path

from cmdrecall.importers import detect_shell, parse_bash_history, parse_zsh_history
from cmdrecall.models import ShellType


def test_parse_bash_plain_and_multiline() -> None:
    raw = (
        b"git status\n"
        b"docker run \\\n"
        b"  -it \\\n"
        b"  ubuntu bash\n"
        b'echo "hello\n'
        b'world"\n'
        b"echo ok # don't open quote\n"
        b"ls -la\n"
    )

    entries = parse_bash_history(raw)
    assert [e.command for e in entries] == [
        "git status",
        "docker run \\\n  -it \\\n  ubuntu bash",
        'echo "hello\nworld"',
        "echo ok # don't open quote",
        "ls -la",
    ]
    assert all(e.shell is ShellType.BASH for e in entries)
    assert all(e.timestamp is None for e in entries)


def test_parse_bash_with_timestamps_and_crlf() -> None:
    raw = (
        b"#1700000001\r\n"
        b"ls -la\r\n"
        b"#1700000002\r\n"
        b"echo 'line 1\r\n"
        b"line 2'\r\n"
        b"#1700000003\r\n"
        b"git diff\r\n"
    )

    entries = parse_bash_history(raw)
    assert len(entries) == 3
    assert entries[0].timestamp == 1700000001
    assert entries[0].command == "ls -la"
    assert entries[1].timestamp == 1700000002
    assert entries[1].command == "echo 'line 1\nline 2'"
    assert entries[2].timestamp == 1700000003
    assert entries[2].command == "git diff"


def test_parse_bash_stray_unclosed_quote_does_not_swallow_file() -> None:
    raw = b'echo "oops\ngit status\nls -la\n'
    entries = parse_bash_history(raw)
    assert [e.command for e in entries] == ['echo "oops', "git status", "ls -la"]


def test_parse_bash_bad_encoding_uses_replacement_char() -> None:
    raw = b"#1700000010\necho \xff\xfe ok\n#1700000011\npwd\n"
    entries = parse_bash_history(raw)
    assert len(entries) == 2
    assert "\ufffd" in entries[0].command
    assert entries[1].command == "pwd"


def test_parse_zsh_plain_and_multiline() -> None:
    raw = (
        b"git status\nfor i in 1 2 3; do\\\n  echo $i\\\ndone\necho trailing\\\\\npwd\n"
    )

    entries = parse_zsh_history(raw)
    assert [e.command for e in entries] == [
        "git status",
        "for i in 1 2 3; do\n  echo $i\ndone",
        "echo trailing\\\\",
        "pwd",
    ]
    assert all(e.shell is ShellType.ZSH for e in entries)
    assert all(e.timestamp is None for e in entries)


def test_parse_zsh_extended_multiline_and_metafication() -> None:
    # UTF-8 'à' is 0xC3 0xA0; Zsh metafies 0xA0 as 0x83 0x80 (since 0x80 ^ 0x20 == 0xA0).
    raw = (
        b": 1700000100:0;echo caf\xc3\x83\x80\n"
        b": 1700000105:12;docker run \\\n"
        b"  --rm \\\n"
        b"  alpine\n"
        b": 1700000110:0;bad \xff\xfe\x00bytes\n"
    )
    entries = parse_zsh_history(raw)
    assert len(entries) == 3
    assert entries[0].timestamp == 1700000100
    assert entries[0].command == "echo cafà"
    assert entries[1].timestamp == 1700000105
    assert entries[1].command == "docker run \n  --rm \n  alpine"
    assert entries[2].timestamp == 1700000110
    assert "\ufffd" in entries[2].command
    assert "\x00" not in entries[2].command


def test_detect_shell_by_name_and_content() -> None:
    assert detect_shell(Path("my.zsh_history")) is ShellType.ZSH
    assert detect_shell(Path("my.bash_history")) is ShellType.BASH
    assert detect_shell(Path("history.txt"), b": 1700000000:0;ls\n") is ShellType.ZSH
    assert detect_shell(Path("history.txt"), b"#1700000000\nls\n") is ShellType.BASH
    assert detect_shell(Path("history.txt"), b"ls -la\n") is None
