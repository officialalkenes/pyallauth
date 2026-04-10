"""
tests/test_email_verification.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Tests for ``GET /auth/email/verify/{token}``
and ``POST /auth/email/resend``.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tests.conftest import create_verified_user, get_auth_headers
from pyallauth.core.tokens import generate_token


async def test_verify_email_success(client, db_adapter):
    """Happy path: valid token marks user as verified."""
    from pyallauth.core.tokens import token_expiry

    # Register user (not yet verified)
    user = await db_adapter.create_user(
        email="toverify@example.com",
        hashed_password="hashed",
        is_verified=False,
    )

    token = generate_token()
    expires_at = token_expiry(24)
    await db_adapter.create_verification_token(
        user_id=user.id, token=token, expires_at=expires_at
    )

    resp = await client.get(f"/auth/email/verify/{token}")
    assert resp.status_code == 200
    assert "verified" in resp.json()["message"].lower()

    # Confirm user is now verified in the database
    updated = await db_adapter.get_user_by_id(user.id)
    assert updated.is_verified is True


async def test_verify_email_invalid_token(client):
    """Invalid/nonexistent token returns 401."""
    resp = await client.get("/auth/email/verify/totally-fake-token")
    assert resp.status_code == 401


async def test_verify_email_already_used_token(client, db_adapter):
    """A token that has already been used returns 401."""
    from pyallauth.core.tokens import token_expiry

    user = await db_adapter.create_user(
        email="used@example.com",
        hashed_password="hashed",
        is_verified=False,
    )
    token = generate_token()
    expires_at = token_expiry(24)
    vt = await db_adapter.create_verification_token(
        user_id=user.id, token=token, expires_at=expires_at
    )
    # Mark as already used
    await db_adapter.mark_verification_token_used(vt.id)

    resp = await client.get(f"/auth/email/verify/{token}")
    assert resp.status_code == 401


async def test_verify_email_expired_token(client, db_adapter):
    """An expired token returns 401."""
    user = await db_adapter.create_user(
        email="expired@example.com",
        hashed_password="hashed",
        is_verified=False,
    )
    token = generate_token()
    # Set expiry in the past
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    await db_adapter.create_verification_token(
        user_id=user.id, token=token, expires_at=past
    )

    resp = await client.get(f"/auth/email/verify/{token}")
    assert resp.status_code == 401


async def test_resend_verification_email_success(client, db_adapter):
    """Authenticated unverified user can request a new verification email."""
    from pyallauth.core.security import hash_password
    from pyallauth.config import PyallauthConfig
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from pyallauth.dependencies import make_get_current_user
    from pyallauth.exceptions import register_exception_handlers
    from pyallauth.router import build_router
    from pyallauth.core.email import ConsoleEmailBackend

    # Use email_verification="optional" so unverified users CAN log in
    cfg = PyallauthConfig(
        secret_key="test-secret",
        email_verification="optional",
        email_backend="console",
    )
    app = FastAPI()
    register_exception_handlers(app)
    gcu = make_get_current_user(db_adapter, cfg)
    router = build_router(db_adapter, cfg, ConsoleEmailBackend(), {}, gcu, "http://testserver/auth")
    app.include_router(router, prefix="/auth")

    await db_adapter.create_user(
        email="resend@example.com",
        hashed_password=hash_password("TestPass1!"),
        is_verified=False,
    )

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        # Login (optional mode allows unverified users)
        login_resp = await c.post(
            "/auth/login",
            json={"email": "resend@example.com", "password": "TestPass1!"},
        )
        assert login_resp.status_code == 200
        headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

        resend_resp = await c.post("/auth/email/resend", headers=headers)

    assert resend_resp.status_code == 200
    assert "verification email sent" in resend_resp.json()["message"].lower()


async def test_resend_verification_already_verified(client, db_adapter):
    """Verified user gets an error when trying to resend verification email."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.post("/auth/email/resend", headers=headers)
    assert resp.status_code == 401
    assert "already verified" in resp.json()["detail"].lower()
