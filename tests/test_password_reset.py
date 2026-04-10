"""
tests/test_password_reset.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Tests for ``POST /auth/password/reset``
and ``POST /auth/password/reset/confirm``.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tests.conftest import create_verified_user
from pyallauth.core.tokens import generate_token


async def test_password_reset_request_existing_email(client, db_adapter):
    """Reset request for a registered email returns 200 (no enumeration)."""
    await create_verified_user(db_adapter)

    resp = await client.post(
        "/auth/password/reset",
        json={"email": "test@example.com"},
    )
    assert resp.status_code == 200
    assert "reset link" in resp.json()["message"].lower()


async def test_password_reset_request_nonexistent_email(client):
    """Reset request for an unregistered email also returns 200 (no enumeration)."""
    resp = await client.post(
        "/auth/password/reset",
        json={"email": "nobody@example.com"},
    )
    assert resp.status_code == 200  # Same response regardless


async def test_password_reset_confirm_success(client, db_adapter):
    """Happy path: valid reset token allows setting a new password."""
    info = await create_verified_user(db_adapter)
    user = info["user"]

    token = generate_token()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    await db_adapter.create_password_reset_token(
        user_id=user.id, token=token, expires_at=expires_at
    )

    resp = await client.post(
        "/auth/password/reset/confirm",
        json={"token": token, "new_password": "NewStrongPass1!"},
    )
    assert resp.status_code == 200
    assert "reset successfully" in resp.json()["message"].lower()

    # Verify the new password works
    login_resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "NewStrongPass1!"},
    )
    assert login_resp.status_code == 200


async def test_password_reset_confirm_invalid_token(client):
    """Invalid token returns 401."""
    resp = await client.post(
        "/auth/password/reset/confirm",
        json={"token": "fake-token", "new_password": "NewStrongPass1!"},
    )
    assert resp.status_code == 401


async def test_password_reset_confirm_expired_token(client, db_adapter):
    """Expired token returns 401."""
    info = await create_verified_user(db_adapter)
    user = info["user"]

    token = generate_token()
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    await db_adapter.create_password_reset_token(
        user_id=user.id, token=token, expires_at=past
    )

    resp = await client.post(
        "/auth/password/reset/confirm",
        json={"token": token, "new_password": "NewStrongPass1!"},
    )
    assert resp.status_code == 401


async def test_password_reset_confirm_token_reuse_prevented(client, db_adapter):
    """A used reset token cannot be used again."""
    info = await create_verified_user(db_adapter)
    user = info["user"]

    token = generate_token()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    await db_adapter.create_password_reset_token(
        user_id=user.id, token=token, expires_at=expires_at
    )

    # First use — should succeed
    first = await client.post(
        "/auth/password/reset/confirm",
        json={"token": token, "new_password": "NewStrongPass1!"},
    )
    assert first.status_code == 200

    # Second use — should fail
    second = await client.post(
        "/auth/password/reset/confirm",
        json={"token": token, "new_password": "AnotherPass1!"},
    )
    assert second.status_code == 401


async def test_password_reset_confirm_weak_password(client, db_adapter):
    """Weak new password returns 422."""
    info = await create_verified_user(db_adapter)
    token = generate_token()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    await db_adapter.create_password_reset_token(
        user_id=info["user"].id, token=token, expires_at=expires_at
    )

    resp = await client.post(
        "/auth/password/reset/confirm",
        json={"token": token, "new_password": "weak"},
    )
    assert resp.status_code == 422
