import hashlib
import hmac
import json
from pathlib import Path

import pytest

import server


def test_missing_secret_fails_closed(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_SECRET", raising=False)

    with pytest.raises(RuntimeError, match="required"):
        server.get_signing_secret()


def test_empty_secret_fails_closed(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SECRET", "   ")

    with pytest.raises(RuntimeError, match="required"):
        server.get_signing_secret()


def test_short_secret_is_rejected(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SECRET", "too-short")

    with pytest.raises(RuntimeError, match="at least"):
        server.get_signing_secret()


@pytest.mark.parametrize(
    "value",
    [
        "change-me",
        "changeme",
        "replace-me",
        "development",
        "test-secret",
    ],
)
def test_placeholder_secrets_are_rejected(monkeypatch, value):
    monkeypatch.setenv("AGENTGUARD_SECRET", f"  {value}  ")

    with pytest.raises(RuntimeError, match="placeholder"):
        server.get_signing_secret()


def test_historical_public_fallback_is_rejected(monkeypatch):
    monkeypatch.setenv(
        "AGENTGUARD_SECRET",
        "agentguard-feedoracle-2026",
    )

    with pytest.raises(RuntimeError, match="insecure"):
        server.get_signing_secret()


def test_valid_secret_is_accepted(monkeypatch):
    value = "secure-test-secret-with-more-than-thirty-two-bytes"
    monkeypatch.setenv("AGENTGUARD_SECRET", value)

    assert server.get_signing_secret() == value.encode("utf-8")


def test_sign_entry_uses_runtime_secret(monkeypatch):
    value = "another-secure-secret-with-more-than-thirty-two-bytes"
    data = {
        "request_id": "ag-test",
        "decision": "allowed",
    }

    monkeypatch.setenv("AGENTGUARD_SECRET", value)

    payload = json.dumps(data, sort_keys=True)
    expected = hmac.new(
        value.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]

    assert server.sign_entry(data) == expected


def test_validate_config_creates_private_runtime_directories(
    monkeypatch,
    tmp_path,
):
    secret = "secure-test-secret-with-more-than-thirty-two-bytes"
    data_dir = tmp_path / "data"
    db_path = tmp_path / "database" / "agentguard.db"
    log_path = tmp_path / "logs" / "agentguard.log"

    monkeypatch.setenv("AGENTGUARD_SECRET", secret)
    monkeypatch.setattr(server, "BASE_DIR", data_dir)
    monkeypatch.setattr(server, "DB_PATH", db_path)
    monkeypatch.setattr(server, "LOG_PATH", log_path)

    server.validate_config()

    assert data_dir.is_dir()
    assert db_path.parent.is_dir()
    assert log_path.parent.is_dir()


def test_default_host_is_loopback():
    assert server.HOST == "127.0.0.1"


def test_health_response_does_not_publish_database_path():
    source = Path("server.py").read_text(encoding="utf-8")

    assert '"db": str(DB_PATH)' not in source
    assert '"db_backend": "sqlite-wal"' in source
