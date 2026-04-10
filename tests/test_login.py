"""
tests/test_login.py
~~~~~~~~~~~~~~~~~~~

Tests for ``POST /auth/login``, ``POST /auth/logout``,
and ``POST /auth/token/refresh``.
"""

from __future__ import annotations

import pytest

from tests.conftest import create_verified_user, get_auth_headers


async def test_login_success(client, db_adapter):
    """Happy path: valid credentials return access and refresh tokens."""
    await create_verified_user(db_adapter)

    resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "TestPass1!"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 15 * 60  # 15 minutes in seconds


async def test_login_wrong_password(client, db_adapter):
    """Wrong password returns 401."""
    await create_verified_user(db_adapter)

    resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "WrongPass1!"},
    )
    assert resp.status_code == 401
    assert "invalid" in resp.json()["detail"].lower()


async def test_login_nonexistent_email(client):
    """Login with unregistered email returns 401 (no user enumeration)."""
    resp = await client.post(
        "/auth/login",
        json={"email": "ghost@example.com", "password": "GhostPass1!"},
    )
    assert resp.status_code == 401


async def test_login_unverified_user_mandatory(client, db_adapter):
    """Unverified user cannot log in when email_verification='mandatory'."""
    from pyallauth.core.security import hash_password

    # Create user without verifying
    await db_adapter.create_user(
        email="unverified@example.com",
        hashed_password=hash_password("TestPass1!"),
        is_verified=False,
    )

    resp = await client.post(
        "/auth/login",
        json={"email": "unverified@example.com", "password": "TestPass1!"},
    )
    assert resp.status_code == 401
    assert "verify" in resp.json()["detail"].lower()


async def test_login_inactive_user(client, db_adapter):
    """Inactive (soft-deleted) user cannot log in."""
    info = await create_verified_user(db_adapter)
    await db_adapter.update_user(info["user"].id, is_active=False)

    resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "TestPass1!"},
    )
    assert resp.status_code == 401


# ------------------------------------------------------------------ #
# Logout tests                                                        #
# ------------------------------------------------------------------ #


async def test_logout_success(client, db_adapter):
    """Logging out blacklists the refresh token."""
    await create_verified_user(db_adapter)

    login_resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "TestPass1!"},
    )
    refresh_token = login_resp.json()["refresh_token"]

    logout_resp = await client.post(
        "/auth/logout", json={"refresh_token": refresh_token}
    )
    assert logout_resp.status_code == 200
    assert "logged out" in logout_resp.json()["message"].lower()


async def test_logout_blacklisted_token_cannot_refresh(client, db_adapter):
    """A blacklisted token cannot be used to get new access tokens."""
    await create_verified_user(db_adapter)

    login_resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "TestPass1!"},
    )
    refresh_token = login_resp.json()["refresh_token"]

    # Logout
    await client.post("/auth/logout", json={"refresh_token": refresh_token})

    # Try to use the blacklisted token
    refresh_resp = await client.post(
        "/auth/token/refresh", json={"refresh_token": refresh_token}
    )
    assert refresh_resp.status_code == 401


# ------------------------------------------------------------------ #
# Token refresh tests                                                  #
# ------------------------------------------------------------------ #


async def test_token_refresh_success(client, db_adapter):
    """Valid refresh token returns new access + refresh tokens."""
    await create_verified_user(db_adapter)

    login_resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "TestPass1!"},
    )
    original_refresh = login_resp.json()["refresh_token"]

    refresh_resp = await client.post(
        "/auth/token/refresh", json={"refresh_token": original_refresh}
    )
    assert refresh_resp.status_code == 200
    data = refresh_resp.json()
    assert "access_token" in data
    # Token rotation: the new refresh token must differ from the original
    assert data["refresh_token"] != original_refresh


async def test_token_refresh_invalid_token(client):
    """Garbage token returns 401."""
    resp = await client.post(
        "/auth/token/refresh", json={"refresh_token": "not.a.real.token"}
    )
    assert resp.status_code == 401


async def test_protected_endpoint_requires_auth(client):
    """Accessing a protected endpoint without a token returns 401."""
    resp = await client.get("/auth/account/me")
    assert resp.status_code == 401


async def test_protected_endpoint_with_valid_token(client, db_adapter):
    """Accessing a protected endpoint with a valid token returns 200."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.get("/auth/account/me", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["email"] == "test@example.com"
