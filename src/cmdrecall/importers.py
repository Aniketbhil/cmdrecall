"""Parsers and import orchestration for Bash and Zsh history files.

All parsers decode raw bytes defensively so corrupted encodings never abort an
import, and none of them ever execute shell commands.
"""

from __future__ import annotations

import re
from pathlib import Path

from cmdrecall.models import HistorySource, ImportResult, ParsedEntry, ShellType
from cmdrecall.storage import HistoryStore

_BASH_TIMESTAMP_RE = re.compile(r"^#(\d{1,12})$")
_ZSH_EXTENDED_RE = re.compile(r"^: (\d{1,12}):(\d+);(.*)$")
_ZSH_META_BYTE = 0x83


def _normalize_newlines(text: str) -> list[str]:
    """Normalize line endings and split into lines without a trailing empty item."""
    normalized = text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _unmetafy_zsh(data: bytes) -> bytes:
    """Undo Zsh history metafication while preserving invalid bytes verbatim."""
    if _ZSH_META_BYTE not in data:
        return data

    out = bytearray()
    i = 0
    length = len(data)
    while i < length:
        byte = data[i]
        if byte == _ZSH_META_BYTE and i + 1 < length:
            unmasked = data[i + 1] ^ 0x20
            if unmasked == 0x00 or 0x83 <= unmasked <= 0xA2:
                out.append(unmasked)
                i += 2
                continue
        out.append(byte)
        i += 1
    return bytes(out)


def _decode_history_bytes(data: bytes, shell: ShellType) -> str:
    """Decode raw history bytes using UTF-8 with replacement for bad bytes."""
    if shell is ShellType.ZSH:
        data = _unmetafy_zsh(data)
    return data.decode("utf-8", errors="replace")


def _has_odd_trailing_backslashes(line: str) -> bool:
    """Return True if ``line`` ends with an odd number of backslashes."""
    count = 0
    for ch in reversed(line):
        if ch == "\\":
            count += 1
        else:
            break
    return (count % 2) == 1


def _update_quote_state(line: str, quote: str | None) -> str | None:
    """Track unclosed single/double quotes across lines of a Bash command."""
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if quote is None:
            if ch == "\\":
                i += 2
                continue
            if ch == "#" and (i == 0 or line[i - 1].isspace()):
                # Shell comment runs to end of line; ignore quotes inside it.
                break
            if ch in ("'", '"'):
                quote = ch
        elif quote == "'":
            if ch == "'":
                quote = None
        else:  # quote == '"'
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
        i += 1
    return quote


def _flush_bash_buffer_by_continuation(
    buffer: list[str],
    timestamp: int | None,
) -> list[ParsedEntry]:
    """Fallback splitter when a stray quote stays open until EOF."""
    entries: list[ParsedEntry] = []
    chunk: list[str] = []
    for line in buffer:
        chunk.append(line)
        if not _has_odd_trailing_backslashes(line):
            cmd = "\n".join(chunk)
            if cmd.strip():
                entries.append(
                    ParsedEntry(
                        command=cmd,
                        shell=ShellType.BASH,
                        timestamp=timestamp,
                        source=HistorySource.IMPORT,
                    )
                )
            chunk = []
            timestamp = None
    if chunk:
        cmd = "\n".join(chunk)
        if cmd.strip():
            entries.append(
                ParsedEntry(
                    command=cmd,
                    shell=ShellType.BASH,
                    timestamp=timestamp,
                    source=HistorySource.IMPORT,
                )
            )
    return entries


def parse_bash_history(data: bytes) -> list[ParsedEntry]:
    """Parse Bash history bytes (with or without ``HISTTIMEFORMAT`` timestamps)."""
    lines = _normalize_newlines(_decode_history_bytes(data, ShellType.BASH))
    entries: list[ParsedEntry] = []

    buffer: list[str] = []
    pending_ts: int | None = None
    entry_ts: int | None = None
    quote: str | None = None
    continued = False

    def flush(force_split_unclosed: bool = False) -> None:
        nonlocal buffer, entry_ts, quote, continued
        if not buffer:
            return
        if force_split_unclosed and quote is not None and len(buffer) > 1:
            entries.extend(_flush_bash_buffer_by_continuation(buffer, entry_ts))
        else:
            cmd = "\n".join(buffer)
            if cmd.strip():
                entries.append(
                    ParsedEntry(
                        command=cmd,
                        shell=ShellType.BASH,
                        timestamp=entry_ts,
                        source=HistorySource.IMPORT,
                    )
                )
        buffer = []
        entry_ts = None
        quote = None
        continued = False

    for line in lines:
        if not continued:
            ts_match = _BASH_TIMESTAMP_RE.match(line)
            if ts_match is not None:
                flush()
                pending_ts = int(ts_match.group(1))
                continue

        if not buffer:
            if not line.strip():
                continue
            entry_ts = pending_ts
            pending_ts = None

        buffer.append(line)
        # Inside single quotes, backslashes are literal and never continue lines.
        prev_quote = quote
        quote = _update_quote_state(line, quote)
        continued = (
            prev_quote != "'" or quote != "'"
        ) and _has_odd_trailing_backslashes(line)
        # If a single-quoted segment closed on this line, a trailing \ outside
        # quotes still continues; if still inside single quotes, it does not.
        if quote == "'":
            continued = False

        if quote is None and not continued:
            flush()

    flush(force_split_unclosed=True)
    return entries


def parse_zsh_history(data: bytes) -> list[ParsedEntry]:
    """Parse Zsh history bytes (plain and ``EXTENDED_HISTORY`` formats)."""
    lines = _normalize_newlines(_decode_history_bytes(data, ShellType.ZSH))
    entries: list[ParsedEntry] = []

    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        ext_match = _ZSH_EXTENDED_RE.match(line)
        if ext_match is not None:
            timestamp: int | None = int(ext_match.group(1))
            current = ext_match.group(3)
        else:
            if not line.strip():
                i += 1
                continue
            timestamp = None
            current = line

        parts: list[str] = []
        while _has_odd_trailing_backslashes(current) and i + 1 < total:
            parts.append(current[:-1])
            i += 1
            current = lines[i]
        parts.append(current)

        command = "\n".join(parts)
        if command.strip():
            entries.append(
                ParsedEntry(
                    command=command,
                    shell=ShellType.ZSH,
                    timestamp=timestamp,
                    source=HistorySource.IMPORT,
                )
            )
        i += 1

    return entries


def parse_history(data: bytes, shell: ShellType) -> list[ParsedEntry]:
    """Dispatch history parsing for the specified shell."""
    if shell is ShellType.BASH:
        return parse_bash_history(data)
    return parse_zsh_history(data)


def detect_shell(path: Path, data: bytes | None = None) -> ShellType | None:
    """Infer shell type from filename or sample content, or return ``None``."""
    name = path.name.lower()
    if "zsh" in name:
        return ShellType.ZSH
    if "bash" in name:
        return ShellType.BASH

    if data is not None:
        sample = data[:4096].decode("utf-8", errors="replace").replace("\r\n", "\n")
        for line in sample.split("\n"):
            if not line.strip():
                continue
            if _ZSH_EXTENDED_RE.match(line):
                return ShellType.ZSH
            if _BASH_TIMESTAMP_RE.match(line):
                return ShellType.BASH
            break

    return None


def import_history_file(
    path: Path,
    shell: ShellType,
    store: HistoryStore,
) -> ImportResult:
    """Read, parse, redact, and idempotently store a shell history file."""
    data = path.read_bytes()
    parsed_entries = parse_history(data, shell)
    inserted, duplicates, skipped, redacted = store.insert_entries(parsed_entries)
    return ImportResult(
        shell=shell,
        path=path,
        parsed=len(parsed_entries),
        inserted=inserted,
        duplicates=duplicates,
        skipped=skipped,
        redacted=redacted,
    )
