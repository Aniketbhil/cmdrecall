"""Unit tests for secret redaction using synthetic fake secrets."""

from __future__ import annotations

import pytest

from cmdrecall.redaction import REDACTED, REDACTED_PRIVATE_KEY, redact_command


def _assert_idempotent(command: str) -> str:
    first = redact_command(command)
    second = redact_command(first.text)
    assert second.text == first.text
    assert second.count == 0
    return first.text


def test_redacts_api_keys_and_tokens() -> None:
    fake_openai = "sk-" + "proj-" + "a1b2c3d4e5f6g7h8i9j0k1l2"
    fake_github = "ghp_" + "A" * 36
    fake_aws = "AKIA" + "0123456789ABCDEF"
    fake_slack = "xoxb-" + "1234567890-abcdef"
    fake_google = "AIza" + "B" * 35
    fake_stripe = "sk_test_" + "1234567890abcdefgh"
    fake_gitlab = "glpat-" + "1234567890abcdefgh"
    fake_npm = "npm_" + "x" * 24
    fake_pypi = "pypi-" + "y" * 24
    fake_hf = "hf_" + "z" * 24
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLXVzZXIifQ.fakeSignature12345"

    for secret in (
        fake_openai,
        fake_github,
        fake_aws,
        fake_slack,
        fake_google,
        fake_stripe,
        fake_gitlab,
        fake_npm,
        fake_pypi,
        fake_hf,
        fake_jwt,
    ):
        cmd = f"echo {secret}"
        redacted = _assert_idempotent(cmd)
        assert secret not in redacted
        assert REDACTED in redacted


def test_redacts_url_passwords_and_query_secrets() -> None:
    cmd = "psql postgres://appuser:s3cr3t@p@ss@db.internal:5432/prod"
    redacted = _assert_idempotent(cmd)
    assert "s3cr3t@p@ss" not in redacted
    assert redacted == f"psql postgres://appuser:{REDACTED}@db.internal:5432/prod"

    url_query = (
        "curl 'https://api.example.com/v1/items?page=2&api_key=fake999&token=tok888'"
    )
    redacted_q = _assert_idempotent(url_query)
    assert "fake999" not in redacted_q
    assert "tok888" not in redacted_q
    assert "page=2" in redacted_q
    assert f"api_key={REDACTED}" in redacted_q
    assert f"token={REDACTED}" in redacted_q


def test_redacts_auth_headers() -> None:
    bearer = 'curl -H "Authorization: Bearer fake-bearer-token-123" https://example.com'
    out = _assert_idempotent(bearer)
    assert "fake-bearer-token-123" not in out
    assert f"Authorization: Bearer {REDACTED}" in out

    basic = "curl -H 'Proxy-Authorization: Basic ZmFrZTpwYXNz' https://example.com"
    out_basic = _assert_idempotent(basic)
    assert "ZmFrZTpwYXNz" not in out_basic
    assert f"Proxy-Authorization: Basic {REDACTED}" in out_basic

    api_key = 'curl -H "X-API-Key: fake-header-key" https://example.com'
    out_key = _assert_idempotent(api_key)
    assert "fake-header-key" not in out_key
    assert f"X-API-Key: {REDACTED}" in out_key

    raw_auth = 'curl -H "Authorization: raw-secret-value" https://example.com'
    out_raw = _assert_idempotent(raw_auth)
    assert "raw-secret-value" not in out_raw
    assert f"Authorization: {REDACTED}" in out_raw


@pytest.mark.parametrize(
    ("command", "secret"),
    [
        ("mycli login --password my-fake-pass", "my-fake-pass"),
        ("mycli login --password=my-fake-pass", "my-fake-pass"),
        ('mycli auth --token "my fake token"', "my fake token"),
        ("mycli run --api-key='fake-key-123'", "fake-key-123"),
        ("mycli run --client-secret fake-client-secret", "fake-client-secret"),
        ("curl -u alice:fake-curl-pass https://example.com", "fake-curl-pass"),
        ("mysql -u root -pfake-mysql-pass appdb", "fake-mysql-pass"),
        ("redis-cli -a fake-redis-pass ping", "fake-redis-pass"),
        ("sshpass -p fake-ssh-pass ssh user@host", "fake-ssh-pass"),
        ("unzip -P fake-zip-pass archive.zip", "fake-zip-pass"),
    ],
)
def test_redacts_password_and_token_flags(command: str, secret: str) -> None:
    redacted = _assert_idempotent(command)
    assert secret not in redacted
    assert REDACTED in redacted


def test_redacts_secret_env_assignments_and_preserves_database_url_host() -> None:
    env_cmd = (
        'export API_TOKEN="fake-env-token" && '
        "DB_PASSWORD='fake db password' "
        "AWS_SECRET_ACCESS_KEY=fake-aws-secret "
        "DATABASE_URL=postgres://admin:fake-db-pass@db.example.com/app "
        "pytest"
    )
    redacted = _assert_idempotent(env_cmd)
    for secret in (
        "fake-env-token",
        "fake db password",
        "fake-aws-secret",
        "fake-db-pass",
    ):
        assert secret not in redacted
    assert f'API_TOKEN="{REDACTED}"' in redacted
    assert f"DB_PASSWORD='{REDACTED}'" in redacted
    assert f"AWS_SECRET_ACCESS_KEY={REDACTED}" in redacted
    assert f"DATABASE_URL=postgres://admin:{REDACTED}@db.example.com/app" in redacted
    assert redacted.endswith("pytest")


def test_redacts_private_keys_multiline_escaped_and_truncated() -> None:
    pem = (
        "cat <<'EOF' > key.pem\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "FAKEKEYBODYLINEONE1234567890\n"
        "FAKEKEYBODYLINETWO0987654321\n"
        "-----END RSA PRIVATE KEY-----\n"
        "EOF"
    )
    redacted = _assert_idempotent(pem)
    assert "FAKEKEYBODYLINEONE" not in redacted
    assert REDACTED_PRIVATE_KEY in redacted
    assert redacted.endswith("EOF")

    escaped = (
        'export KEY="-----BEGIN OPENSSH PRIVATE KEY-----\\n'
        'FAKEOPENSSHLINE\\n-----END OPENSSH PRIVATE KEY-----"'
    )
    redacted_esc = _assert_idempotent(escaped)
    assert "FAKEOPENSSHLINE" not in redacted_esc
    assert REDACTED_PRIVATE_KEY in redacted_esc

    truncated = 'echo "-----BEGIN EC PRIVATE KEY-----\\nFAKETRUNCATEDBODY" > broken.pem'
    redacted_trunc = _assert_idempotent(truncated)
    assert "FAKETRUNCATEDBODY" not in redacted_trunc
    assert REDACTED_PRIVATE_KEY in redacted_trunc
    assert redacted_trunc.endswith("> broken.pem")


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "mkdir -p src/cmdrecall",
        "docker run -p 8080:80 nginx",
        "useradd -u 1000 developer",
        "curl https://alice@example.com/profile",
        "curl https://example.com:8443/health",
        "AUTH_TOKEN_FILE=/etc/cmdrecall/token",
        "PASSWORD_MIN_LENGTH=16",
        "export GITHUB_TOKEN=$GITHUB_TOKEN",
        "mycli login --password ${APP_PASSWORD}",
        "mysql -u root -p appdb",
        "mycli --token --help",
    ],
)
def test_leaves_non_secret_commands_unchanged(command: str) -> None:
    result = redact_command(command)
    assert result.text == command
    assert result.count == 0
