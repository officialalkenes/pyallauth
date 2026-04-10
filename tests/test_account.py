"""
tests/test_account.py
~~~~~~~~~~~~~~~~~~~~~

Tests for account management endpoints:
  GET    /auth/account/me
  PATCH  /auth/account/me
  POST   /auth/account/change-password
  POST   /auth/account/change-email
  DELETE /auth/account/me
"""

from __future__ import annotations

import pytest

from tests.conftest import create_verified_user, get_auth_headers


async def test_get_profile(client, db_adapter):
    """Authenticated user can retrieve their profile."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.get("/auth/account/me", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["email"] == "test@example.com"
    assert data["full_name"] == "Test User"


async def test_update_profile(client, db_adapter):
    """User can update their display name."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.patch(
        "/auth/account/me",
        json={"full_name": "Updated Name"},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["full_name"] == "Updated Name"


async def test_change_password_success(client, db_adapter):
    """User can change their password with the correct current password."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.post(
        "/auth/account/change-password",
        json={
            "current_password": "TestPass1!",
            "new_password": "NewStrongPass2!",
        },
        headers=headers,
    )
    assert resp.status_code == 200

    # Verify new password works
    login_resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "NewStrongPass2!"},
    )
    assert login_resp.status_code == 200


async def test_change_password_wrong_current(client, db_adapter):
    """Wrong current password returns 401."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.post(
        "/auth/account/change-password",
        json={
            "current_password": "WrongPassword1!",
            "new_password": "NewStrongPass2!",
        },
        headers=headers,
    )
    assert resp.status_code == 401


async def test_change_password_same_as_current(client, db_adapter):
    """New password identical to current returns 422."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.post(
        "/auth/account/change-password",
        json={
            "current_password": "TestPass1!",
            "new_password": "TestPass1!",
        },
        headers=headers,
    )
    assert resp.status_code == 422


async def test_change_email_success(client, db_adapter):
    """User can change their email address with correct password."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.post(
        "/auth/account/change-email",
        json={
            "new_email": "newemail@example.com",
            "password": "TestPass1!",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["email"] == "newemail@example.com"
    # Should be unverified after email change (mandatory mode)
    assert resp.json()["is_verified"] is False


async def test_change_email_wrong_password(client, db_adapter):
    """Wrong password during email change returns 401."""
    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")

    resp = await client.post(
        "/auth/account/change-email",
        json={
            "new_email": "newemail@example.com",
            "password": "WrongPassword1!",
        },
        headers=headers,
    )
    assert resp.status_code == 401


async def test_change_email_conflict(client, db_adapter):
    """Changing to an already-registered email returns 409."""
    await create_verified_user(db_adapter, email="user1@example.com")
    await create_verified_user(db_adapter, email="user2@example.com")

    headers = await get_auth_headers(client, "user1@example.com", "TestPass1!")

    resp = await client.post(
        "/auth/account/change-email",
        json={
            "new_email": "user2@example.com",
            "password": "TestPass1!",
        },
        headers=headers,
    )
    assert resp.status_code == 409


async def test_delete_account(client, db_adapter):
    """User can soft-delete their account."""
    import json as json_lib

    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")
    headers["Content-Type"] = "application/json"

    # httpx DELETE doesn't accept json=, so send the body manually
    resp = await client.request(
        "DELETE",
        "/auth/account/me",
        content=json_lib.dumps({"password": "TestPass1!"}),
        headers=headers,
    )
    assert resp.status_code == 200

    # Deleted user cannot log in
    login_resp = await client.post(
        "/auth/login",
        json={"email": "test@example.com", "password": "TestPass1!"},
    )
    assert login_resp.status_code == 401


async def test_delete_account_wrong_password(client, db_adapter):
    """Wrong password during delete returns 401."""
    import json as json_lib

    await create_verified_user(db_adapter)
    headers = await get_auth_headers(client, "test@example.com", "TestPass1!")
    headers["Content-Type"] = "application/json"

    resp = await client.request(
        "DELETE",
        "/auth/account/me",
        content=json_lib.dumps({"password": "WrongPassword1!"}),
        headers=headers,
    )
    assert resp.status_code == 401
