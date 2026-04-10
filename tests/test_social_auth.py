"""
tests/test_social_auth.py
~~~~~~~~~~~~~~~~~~~~~~~~~~

Tests for social OAuth2 endpoints:
  GET /auth/social/{provider}/login
  GET /auth/social/{provider}/callback
  GET /auth/social/accounts
  DELETE /auth/social/accounts/{id}

All outbound HTTP calls (to Google, GitHub, etc.) are mocked with ``respx``.
"""

from __future__ import annotations

import pytest
import respx
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, Response

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import ConsoleEmailBackend
from pyallauth.dependencies import make_get_current_user
from pyallauth.exceptions import register_exception_handlers
from pyallauth.models.sqlalchemy import SQLAlchemyAdapter
from pyallauth.providers.google import GoogleProvider
from pyallauth.router import build_router
from tests.conftest import create_verified_user, get_auth_headers


def make_social_app(db_adapter, config, providers):
    """Build a FastAPI test app with social providers configured."""
    fastapi_app = FastAPI()
    register_exception_handlers(fastapi_app)
    gcu = make_get_current_user(db_adapter, config)
    router = build_router(
        db_adapter, config, ConsoleEmailBackend(), providers, gcu,
        "http://testserver/auth"
    )
    fastapi_app.include_router(router, prefix="/auth")
    return fastapi_app


@pytest.fixture
async def social_app(db_adapter):
    cfg = PyallauthConfig(
        secret_key="test-secret",
        email_verification="none",
        email_backend="console",
    )
    google = GoogleProvider(client_id="google-id", client_secret="google-secret")
    app = make_social_app(db_adapter, cfg, {"google": google})
    return app, db_adapter, cfg


async def test_social_login_redirect(social_app):
    """GET /social/google/login returns an authorization URL and state."""
    app, _, _ = social_app
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        resp = await c.get("/auth/social/google/login")

    assert resp.status_code == 200
    data = resp.json()
    assert "authorization_url" in data
    assert "accounts.google.com" in data["authorization_url"]
    assert "state" in data
    assert len(data["state"]) > 10


async def test_social_login_unknown_provider(social_app):
    """Requesting an unconfigured provider returns 501."""
    app, _, _ = social_app
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        resp = await c.get("/auth/social/twitter/login")

    assert resp.status_code == 501


@respx.mock
async def test_social_callback_creates_new_user(social_app):
    """OAuth callback with a new email creates a user and returns JWT."""
    app, db_adapter, _ = social_app

    # Mock Google's token exchange
    respx.post("https://oauth2.googleapis.com/token").mock(
        return_value=Response(200, json={"access_token": "goog-access-token"})
    )
    # Mock Google's userinfo endpoint
    respx.get("https://www.googleapis.com/oauth2/v3/userinfo").mock(
        return_value=Response(
            200,
            json={
                "sub": "google-uid-123",
                "email": "googler@example.com",
                "name": "Google User",
            },
        )
    )

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        resp = await c.get(
            "/auth/social/google/callback",
            params={"code": "auth-code", "state": "csrf-state"},
        )

    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data

    # Verify user was created
    user = await db_adapter.get_user_by_email("googler@example.com")
    assert user is not None
    assert user.is_verified is True
    assert user.hashed_password is None  # Social-only account


@respx.mock
async def test_social_callback_links_existing_user(social_app):
    """OAuth callback with an existing email links the social account."""
    app, db_adapter, _ = social_app

    # Create existing user with same email
    await create_verified_user(db_adapter, email="googler@example.com")

    respx.post("https://oauth2.googleapis.com/token").mock(
        return_value=Response(200, json={"access_token": "goog-access-token"})
    )
    respx.get("https://www.googleapis.com/oauth2/v3/userinfo").mock(
        return_value=Response(
            200,
            json={
                "sub": "google-uid-456",
                "email": "googler@example.com",
                "name": "Google User",
            },
        )
    )

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        resp = await c.get(
            "/auth/social/google/callback",
            params={"code": "auth-code", "state": "csrf-state"},
        )

    assert resp.status_code == 200

    # Verify the social account was linked
    user = await db_adapter.get_user_by_email("googler@example.com")
    accounts = await db_adapter.get_social_accounts_for_user(user.id)
    assert len(accounts) == 1
    assert accounts[0].provider == "google"


async def test_list_social_accounts(social_app):
    """Authenticated user can list their social accounts."""
    app, db_adapter, _ = social_app

    user_info = await create_verified_user(db_adapter)
    await db_adapter.create_social_account(
        user_id=user_info["user"].id,
        provider="google",
        provider_user_id="g-123",
    )

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        from pyallauth.config import PyallauthConfig
        from pyallauth.core.security import create_access_token
        cfg = PyallauthConfig(secret_key="test-secret", email_backend="console")
        token = create_access_token(
            {"sub": str(user_info["user"].id), "email": "test@example.com"},
            cfg.secret_key, cfg.algorithm, cfg.access_token_expire
        )
        headers = {"Authorization": f"Bearer {token}"}
        resp = await c.get("/auth/social/accounts", headers=headers)

    assert resp.status_code == 200
    accounts = resp.json()
    assert len(accounts) == 1
    assert accounts[0]["provider"] == "google"


async def test_disconnect_social_account(social_app):
    """User can disconnect a social account."""
    app, db_adapter, _ = social_app

    user_info = await create_verified_user(db_adapter)
    account = await db_adapter.create_social_account(
        user_id=user_info["user"].id,
        provider="google",
        provider_user_id="g-789",
    )

    from pyallauth.config import PyallauthConfig
    from pyallauth.core.security import create_access_token
    cfg = PyallauthConfig(secret_key="test-secret", email_backend="console")
    token = create_access_token(
        {"sub": str(user_info["user"].id), "email": "test@example.com"},
        cfg.secret_key, cfg.algorithm, cfg.access_token_expire
    )
    headers = {"Authorization": f"Bearer {token}"}

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        resp = await c.delete(
            f"/auth/social/accounts/{account.id}", headers=headers
        )

    assert resp.status_code == 200

    # Verify it was removed
    remaining = await db_adapter.get_social_accounts_for_user(user_info["user"].id)
    assert len(remaining) == 0
