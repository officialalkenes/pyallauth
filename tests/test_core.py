"""
tests/test_core.py
~~~~~~~~~~~~~~~~~~

Tests for core infrastructure:
- PyAllAuth class initialisation
- Email backends (Console + SMTP)
- Security helpers (needs_rehash)
- Config validation
- Exception hierarchy
- PyAllauthConfig
"""

from __future__ import annotations

import asyncio
import pytest
import smtplib
from unittest.mock import AsyncMock, MagicMock, patch

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import ConsoleEmailBackend, SMTPEmailBackend, get_email_backend
from pyallauth.core.security import hash_password, needs_rehash, verify_password
from pyallauth.exceptions import (
    AuthenticationError,
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    ProviderNotConfiguredError,
    PyallauthException,
    TokenExpiredError,
    TokenInvalidError,
    ValidationError,
)


# ------------------------------------------------------------------ #
# Exception hierarchy                                                  #
# ------------------------------------------------------------------ #


def test_all_exceptions_inherit_from_base():
    """Every pyallauth exception is a subclass of PyallauthException."""
    for exc_cls in [
        AuthenticationError,
        NotFoundError,
        ConflictError,
        ValidationError,
        TokenExpiredError,
        TokenInvalidError,
        PermissionDeniedError,
    ]:
        exc = exc_cls()
        assert isinstance(exc, PyallauthException)


def test_exception_status_codes():
    """Each exception type maps to the correct HTTP status code."""
    assert AuthenticationError().status_code == 401
    assert NotFoundError().status_code == 404
    assert ConflictError().status_code == 409
    assert ValidationError().status_code == 422
    assert TokenExpiredError().status_code == 401
    assert TokenInvalidError().status_code == 401
    assert PermissionDeniedError().status_code == 403
    assert ProviderNotConfiguredError("google").status_code == 501


def test_provider_not_configured_error_message():
    """ProviderNotConfiguredError includes the provider name."""
    exc = ProviderNotConfiguredError("twitter")
    assert "twitter" in exc.detail


# ------------------------------------------------------------------ #
# Config validation                                                    #
# ------------------------------------------------------------------ #


def test_config_defaults():
    """Config fills in sensible defaults."""
    cfg = PyallauthConfig(secret_key="x", email_backend="console")
    assert cfg.algorithm == "HS256"
    assert cfg.access_token_expire == 15
    assert cfg.refresh_token_expire == 7
    assert cfg.email_verification == "mandatory"
    assert cfg.social_providers == []


def test_config_social_providers_comma_string():
    """Social providers can be set as a comma-separated string (env var style)."""
    cfg = PyallauthConfig(secret_key="x", email_backend="console", social_providers="google,github")
    assert cfg.social_providers == ["google", "github"]


def test_config_social_providers_unknown_raises():
    """Unknown social provider name raises ValidationError."""
    with pytest.raises(Exception, match="Unknown social providers"):
        PyallauthConfig(secret_key="x", email_backend="console", social_providers=["linkedin"])


# ------------------------------------------------------------------ #
# Security helpers                                                     #
# ------------------------------------------------------------------ #


def test_hash_and_verify_password():
    """hash_password and verify_password are inverse operations."""
    h = hash_password("MySecret1!")
    assert verify_password("MySecret1!", h)
    assert not verify_password("WrongPass1!", h)


def test_verify_password_malformed_hash():
    """verify_password returns False for a malformed hash (never raises)."""
    assert not verify_password("any-password", "not-a-hash")


def test_needs_rehash_returns_bool():
    """needs_rehash returns a boolean without raising."""
    h = hash_password("TestPass1!")
    result = needs_rehash(h)
    assert isinstance(result, bool)


# ------------------------------------------------------------------ #
# Email backends                                                       #
# ------------------------------------------------------------------ #


async def test_console_email_backend_sends_without_error(capsys):
    """ConsoleEmailBackend prints email to stdout."""
    backend = ConsoleEmailBackend()
    await backend.send_email(
        to_email="to@example.com",
        subject="Test Subject",
        html_body="<p>Hello</p>",
        text_body="Hello",
    )
    captured = capsys.readouterr()
    assert "to@example.com" in captured.out
    assert "Test Subject" in captured.out


async def test_console_email_backend_html_only(capsys):
    """ConsoleEmailBackend prints html_body when no text_body is given."""
    backend = ConsoleEmailBackend()
    await backend.send_email(
        to_email="to@example.com",
        subject="HTML Only",
        html_body="<p>HTML content</p>",
    )
    captured = capsys.readouterr()
    assert "HTML content" in captured.out


def test_get_email_backend_console():
    """get_email_backend returns ConsoleEmailBackend for 'console'."""
    cfg = PyallauthConfig(secret_key="x", email_backend="console")
    backend = get_email_backend(cfg)
    assert isinstance(backend, ConsoleEmailBackend)


def test_get_email_backend_smtp():
    """get_email_backend returns SMTPEmailBackend for 'smtp'."""
    cfg = PyallauthConfig(secret_key="x", email_backend="smtp")
    backend = get_email_backend(cfg)
    assert isinstance(backend, SMTPEmailBackend)


async def test_smtp_backend_send_uses_executor():
    """SMTPEmailBackend.send_email delegates to _send_sync in a thread."""
    cfg = PyallauthConfig(
        secret_key="x",
        email_backend="smtp",
        smtp_host="localhost",
        smtp_port=25,
        smtp_from_email="from@example.com",
        smtp_tls=False,
    )
    backend = SMTPEmailBackend(cfg)

    # Patch _send_sync so no real SMTP connection is made
    with patch.object(backend, "_send_sync") as mock_sync:
        await backend.send_email("to@example.com", "Subject", "<p>body</p>")
        mock_sync.assert_called_once_with("to@example.com", "Subject", "<p>body</p>", None)


# ------------------------------------------------------------------ #
# PyAllAuth class                                                      #
# ------------------------------------------------------------------ #


async def test_pyallauth_init_with_database_url(engine):
    """PyAllAuth initialises successfully with a database_url."""
    from pyallauth import PyAllAuth

    auth = PyAllAuth(
        secret_key="test-secret",
        database_url="sqlite+aiosqlite:///:memory:",
        email_verification="none",
        email_backend="console",
    )
    assert auth.router is not None
    assert auth.config.secret_key == "test-secret"


async def test_pyallauth_init_with_custom_adapter(db_adapter):
    """PyAllAuth accepts a pre-built adapter directly."""
    from pyallauth import PyAllAuth

    auth = PyAllAuth(
        secret_key="test-secret",
        adapter=db_adapter,
        email_verification="none",
        email_backend="console",
    )
    assert auth.adapter is db_adapter


def test_pyallauth_init_requires_db_or_adapter():
    """PyAllAuth raises ValueError when neither database_url nor adapter is given."""
    from pyallauth import PyAllAuth

    with pytest.raises(ValueError, match="database_url.*adapter"):
        PyAllAuth(secret_key="test-secret", email_backend="console")


async def test_pyallauth_register_exception_handlers():
    """register_exception_handlers wires the handler onto the FastAPI app."""
    from fastapi import FastAPI
    from pyallauth import PyAllAuth

    auth = PyAllAuth(
        secret_key="test-secret",
        database_url="sqlite+aiosqlite:///:memory:",
        email_backend="console",
    )
    app = FastAPI()
    # Should not raise
    auth.register_exception_handlers(app)


async def test_pyallauth_with_google_provider():
    """PyAllAuth correctly instantiates the Google provider."""
    from pyallauth import PyAllAuth

    auth = PyAllAuth(
        secret_key="test-secret",
        database_url="sqlite+aiosqlite:///:memory:",
        email_backend="console",
        social_providers=["google"],
        google_client_id="gid",
        google_client_secret="gsecret",
    )
    assert "google" in auth._providers


def test_pyallauth_provider_missing_credentials_raises():
    """PyAllAuth raises ProviderNotConfiguredError if credentials are missing."""
    from pyallauth import PyAllAuth

    with pytest.raises(ProviderNotConfiguredError):
        PyAllAuth(
            secret_key="test-secret",
            database_url="sqlite+aiosqlite:///:memory:",
            email_backend="console",
            social_providers=["google"],
            # No google_client_id / google_client_secret
        )


# ------------------------------------------------------------------ #
# Account service edge cases                                           #
# ------------------------------------------------------------------ #


async def test_get_profile_missing_user_raises(db_adapter):
    """account_service.get_profile raises NotFoundError for nonexistent user."""
    from pyallauth.services.account_service import get_profile

    with pytest.raises(NotFoundError):
        await get_profile(user_id=99999, adapter=db_adapter)


async def test_update_profile_missing_user_raises(db_adapter):
    """adapter.update_user raises NotFoundError for nonexistent user."""
    with pytest.raises(NotFoundError):
        await db_adapter.update_user(99999, full_name="Ghost")


async def test_change_email_missing_user_raises(db_adapter):
    """account_service.change_email raises NotFoundError for nonexistent user."""
    from pyallauth.services.account_service import change_email
    from pyallauth.config import PyallauthConfig

    cfg = PyallauthConfig(secret_key="x", email_backend="console")
    with pytest.raises(NotFoundError):
        await change_email(
            user_id=99999,
            new_email="new@example.com",
            password="Pass1!",
            adapter=db_adapter,
            config=cfg,
        )


async def test_delete_account_missing_user_raises(db_adapter):
    """account_service.delete_account raises NotFoundError for nonexistent user."""
    from pyallauth.services.account_service import delete_account

    with pytest.raises(NotFoundError):
        await delete_account(user_id=99999, password="Pass1!", adapter=db_adapter)


# ------------------------------------------------------------------ #
# Auth service edge cases                                              #
# ------------------------------------------------------------------ #


async def test_get_user_from_token_missing_sub(db_adapter, config):
    """get_user_from_token raises TokenInvalidError when sub claim is absent."""
    from pyallauth.core.security import create_access_token
    from pyallauth.services.auth_service import get_user_from_token

    # Token without a 'sub' claim
    token = create_access_token({}, config.secret_key, config.algorithm, 15)
    with pytest.raises(Exception):  # TokenInvalidError
        await get_user_from_token(token, db_adapter, config)


async def test_get_user_from_token_inactive_user(db_adapter, config):
    """get_user_from_token raises AuthenticationError for inactive user."""
    from pyallauth.core.security import create_access_token, hash_password
    from pyallauth.services.auth_service import get_user_from_token
    from pyallauth.exceptions import AuthenticationError

    user = await db_adapter.create_user(
        "inactive@example.com", hash_password("Pass1!"), is_verified=True
    )
    await db_adapter.update_user(user.id, is_active=False)

    token = create_access_token(
        {"sub": str(user.id)}, config.secret_key, config.algorithm, 15
    )
    with pytest.raises(AuthenticationError):
        await get_user_from_token(token, db_adapter, config)
