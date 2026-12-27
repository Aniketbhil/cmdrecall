"""Secret redaction applied before any command is hashed or written to disk.

All rules are deterministic, local-only, and idempotent: running
``redact_command`` on already-redacted text leaves it unchanged and reports
zero replacements.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from cmdrecall.models import RedactionResult

REDACTED = "[REDACTED]"
REDACTED_PRIVATE_KEY = "[REDACTED_PRIVATE_KEY]"

# Private key PEM blocks (closed blocks first, including literal \n escapes,
# then unclosed/truncated blocks up to the enclosing quote or end of input).
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]*?"
    r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
)
_PRIVATE_KEY_UNCLOSED_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[^\"']*"
)

# HTTP authorization and common API key headers.
_AUTH_SCHEME_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization)(\s*:\s*)"
    r"(bearer|basic|token|apikey|digest|negotiate)(\s+)"
    r"(?!\[REDACTED\])([^\s\"';]+)"
)
_AUTH_GENERIC_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization)(\s*:\s*)"
    r"(?!(?:bearer|basic|token|apikey|digest|negotiate)\s)"
    r"(?!\[REDACTED\])([^\s\"';]+)"
)
_API_KEY_HEADER_RE = re.compile(
    r"(?i)\b(x-api-key|x-auth-token|x-access-token|private-token|api-key)"
    r"(\s*:\s*)(?!\[REDACTED\])([^\s\"';]+)"
)

# Passwords embedded in URL userinfo: scheme://user:password@host
# Greedy password match stops before whitespace, slash, or quote so passwords
# containing '@' are redacted completely.
_URL_PASSWORD_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^:@/\s\"']+):((?!\[REDACTED\]@)[^\s/\"']+)@"
)

# Secrets in URL query parameters.
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|"
    r"password|passwd|secret|client_secret)=)"
    r"(?!\[REDACTED\])([^&\s\"']+)"
)

# Well-known API key and token formats.
_KNOWN_TOKEN_RES: tuple[re.Pattern[str], ...] = (
    # OpenAI / Anthropic / similar sk- keys
    re.compile(r"\bsk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{16,}\b"),
    # Stripe live/test keys
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    # GitHub classic and fine-grained PATs
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    # AWS access key IDs
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # Slack tokens
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    # Google API keys
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    # GitLab personal access tokens
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    # npm, PyPI, Hugging Face tokens
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    # JSON Web Tokens (three base64url segments starting with eyJ)
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)

# CLI flags carrying passwords, tokens, or secrets.
_SECRET_FLAG_NAMES = (
    r"password|passwd|pass|passphrase|token|access-token|auth-token|"
    r"refresh-token|api-key|apikey|api_key|client-secret|secret|secret-key|"
    r"private-key|db-password|pgpassword|aws-secret-access-key|bearer"
)
_SECRET_FLAG_RE = re.compile(
    rf"(?i)(--(?:{_SECRET_FLAG_NAMES}))(=|\s+)"
    r"""(?:"([^"]*)"|'([^']*)'|([^\s"';|&]+))"""
)

# Basic-auth style user:pass flags (e.g. curl -u alice:secret).
_USER_PASS_FLAG_RE = re.compile(
    r"(^|[\s;|&])(-u|--user|--proxy-user)(=|\s+)"
    r"""(['"]?)([^:\s'"]+):((?!\[REDACTED\])[^'"\s]+)\4"""
)

# Tool-specific short password flags.
_MYSQL_PASS_RE = re.compile(
    r"""(?i)\b(mysql(?:dump)?|mariadb)\b([^\n;|&]*?\s-p)"""
    r"""(?:"([^"]*)"|'([^']*)'|([^\s"';|&]+))"""
)
_TOOL_SHORT_PASS_RE = re.compile(
    r"""(?i)\b(sshpass\s+-p|redis-cli\b[^\n;|&]*?\s-a|un?zip\b[^\n;|&]*?\s-P)"""
    r"""(\s*)(?:"([^"]*)"|'([^']*)'|([^\s"';|&]+))"""
)

# Secret environment variable assignments (e.g. API_KEY=abc, export DB_PASSWORD="xyz").
_SECRET_ENV_RE = re.compile(
    r"(?i)(^|[\s;|&])"
    r"((?:[A-Z0-9_]*_)?(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|"
    r"ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|CREDENTIAL|CREDENTIALS|"
    r"MYSQL_PWD|PGPASSWORD))="
    r"""(?:"([^"]*)"|'([^']*)'|([^\s"';|&]+))"""
)


def _is_skippable_value(value: str) -> bool:
    """Return True for placeholders and shell variable references."""
    if not value or value == REDACTED or value == REDACTED_PRIVATE_KEY:
        return True
    return bool(
        re.fullmatch(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})", value)
    )


def _replace_quoted_value(
    double_quoted: str | None,
    single_quoted: str | None,
    unquoted: str | None,
) -> tuple[str | None, bool]:
    """Return the replacement token (preserving quote style) and whether it changed."""
    if double_quoted is not None:
        if _is_skippable_value(double_quoted):
            return None, False
        return f'"{REDACTED}"', True
    if single_quoted is not None:
        if _is_skippable_value(single_quoted):
            return None, False
        return f"'{REDACTED}'", True
    if unquoted is not None:
        if _is_skippable_value(unquoted) or unquoted.startswith("--"):
            return None, False
        return REDACTED, True
    return None, False


def _apply_sub(
    pattern: re.Pattern[str],
    repl: str | Callable[[re.Match[str]], str],
    text: str,
) -> tuple[str, int]:
    """Apply a regex substitution and return (new_text, replacement_count)."""
    return pattern.subn(repl, text)


def redact_command(command: str) -> RedactionResult:
    """Redact secrets from a shell command string.

    Order matters:
    1. Private keys (multi-line blocks first) so inner lines do not trigger noisy
       partial matches.
    2. URLs (userinfo passwords and secret query parameters) so values like
       ``DATABASE_URL=postgres://user:pass@host/db`` preserve host/database.
    3. Auth headers.
    4. CLI credential flags and tool-specific short password flags.
    5. Secret environment variable assignments.
    6. Well-known standalone API key and token formats (catch-all).
    """
    text = command
    total = 0

    def apply(
        pattern: re.Pattern[str],
        repl: str | Callable[[re.Match[str]], str],
    ) -> None:
        nonlocal text, total
        text, count = _apply_sub(pattern, repl, text)
        total += count

    # 1. Private keys.
    apply(_PRIVATE_KEY_BLOCK_RE, REDACTED_PRIVATE_KEY)
    apply(_PRIVATE_KEY_UNCLOSED_RE, REDACTED_PRIVATE_KEY)

    # 2. URL passwords and secret query parameters.
    apply(_URL_PASSWORD_RE, rf"\1\2:{REDACTED}@")
    apply(_URL_QUERY_SECRET_RE, rf"\1{REDACTED}")

    # 3. Authorization and API key headers.
    apply(_AUTH_SCHEME_HEADER_RE, rf"\1\2\3\4{REDACTED}")
    apply(_AUTH_GENERIC_HEADER_RE, rf"\1\2{REDACTED}")
    apply(_API_KEY_HEADER_RE, rf"\1\2{REDACTED}")

    # 4. CLI flags.
    def _sub_secret_flag(match: re.Match[str]) -> str:
        nonlocal total
        replacement, changed = _replace_quoted_value(
            match.group(3), match.group(4), match.group(5)
        )
        if not changed or replacement is None:
            return match.group(0)
        total += 1
        return f"{match.group(1)}{match.group(2)}{replacement}"

    text = _SECRET_FLAG_RE.sub(_sub_secret_flag, text)

    apply(_USER_PASS_FLAG_RE, rf"\1\2\3\4\5:{REDACTED}\4")

    def _sub_mysql_pass(match: re.Match[str]) -> str:
        nonlocal total
        replacement, changed = _replace_quoted_value(
            match.group(3), match.group(4), match.group(5)
        )
        if not changed or replacement is None:
            return match.group(0)
        total += 1
        return f"{match.group(1)}{match.group(2)}{replacement}"

    text = _MYSQL_PASS_RE.sub(_sub_mysql_pass, text)

    def _sub_tool_short_pass(match: re.Match[str]) -> str:
        nonlocal total
        replacement, changed = _replace_quoted_value(
            match.group(3), match.group(4), match.group(5)
        )
        if not changed or replacement is None:
            return match.group(0)
        total += 1
        return f"{match.group(1)}{match.group(2)}{replacement}"

    text = _TOOL_SHORT_PASS_RE.sub(_sub_tool_short_pass, text)

    # 5. Secret environment variable assignments.
    def _sub_env(match: re.Match[str]) -> str:
        nonlocal total
        replacement, changed = _replace_quoted_value(
            match.group(3), match.group(4), match.group(5)
        )
        if not changed or replacement is None:
            return match.group(0)
        total += 1
        return f"{match.group(1)}{match.group(2)}={replacement}"

    text = _SECRET_ENV_RE.sub(_sub_env, text)

    # 6. Well-known standalone API keys and tokens.
    for pattern in _KNOWN_TOKEN_RES:
        apply(pattern, REDACTED)

    return RedactionResult(text=text, count=total)
