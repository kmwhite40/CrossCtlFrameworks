"""Unit tests for the fail-closed secure-config guard (IA-01/IA-11) — no DB."""

from __future__ import annotations

import pytest

from ccf.config import Settings, enforce_secure_config, is_dev_env


def _settings(**over) -> Settings:
    base = dict(
        env="production",
        auth_enabled=True,
        auth_session_secret="a-real-secret",
        api_cors_origins=["https://app.example.gov"],
    )
    base.update(over)
    return Settings(**base)


def test_dev_env_is_noop_even_when_insecure() -> None:
    s = _settings(env="dev", auth_enabled=False, auth_session_secret="dev-insecure-change-me")
    assert enforce_secure_config(s) == []


def test_prod_auth_off_refuses_start() -> None:
    with pytest.raises(RuntimeError, match="auth is disabled"):
        enforce_secure_config(_settings(auth_enabled=False))


def test_prod_default_secret_refuses_start() -> None:
    with pytest.raises(RuntimeError, match="session secret"):
        enforce_secure_config(_settings(auth_session_secret="dev-insecure-change-me"))


def test_prod_secure_returns_no_problems() -> None:
    """A secure production config must not refuse startup.

    The return value is the *non-fatal warnings* list, which is now populated
    with deployment preconditions (TLS). Problems raise; warnings do not — so
    the assertion here is that nothing was raised, not that nothing was said.
    """
    warnings = enforce_secure_config(_settings())
    assert all("Refusing to start" not in w for w in warnings)


def test_prod_wildcard_cors_refuses_start() -> None:
    with pytest.raises(RuntimeError, match="CORS"):
        enforce_secure_config(_settings(api_cors_origins=["*"]))


def test_is_dev_env_true_for_dev_local_test() -> None:
    for env in ("dev", "local", "test"):
        assert is_dev_env(_settings(env=env)) is True


def test_is_dev_env_false_for_production_and_empty() -> None:
    assert is_dev_env(_settings(env="production")) is False
    assert is_dev_env(_settings(env="")) is False


def test_env_test_insecure_is_noop() -> None:
    s = _settings(
        env="test",
        auth_enabled=False,
        auth_session_secret="dev-insecure-change-me",
        api_cors_origins=["*"],
    )
    assert enforce_secure_config(s) == []


def test_non_dev_env_warns_that_tls_is_required() -> None:
    """SC-8: the Secure-cookie/TLS precondition is surfaced at startup, not silently."""
    warnings = enforce_secure_config(_settings())
    assert any("HTTPS" in w for w in warnings), warnings


def test_dev_env_emits_no_tls_warning() -> None:
    """Local work stays quiet — dev cookies are not Secure, so HTTP is fine."""
    assert enforce_secure_config(_settings(env="dev")) == []


def test_open_metrics_is_warned_about() -> None:
    warnings = enforce_secure_config(_settings(metrics_require_auth=False))
    assert any("/metrics" in w for w in warnings), warnings


def test_secure_defaults_do_not_warn_about_metrics() -> None:
    warnings = enforce_secure_config(_settings())
    assert not any("/metrics" in w for w in warnings)
