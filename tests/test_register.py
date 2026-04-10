"""
tests/test_register.py
~~~~~~~~~~~~~~~~~~~~~~

Tests for ``POST /auth/register``.
"""

from __future__ import annotations

import pytest

from tests.conftest import create_verified_user


async def test_register_success(client):
    """Happy path: valid registration creates a user and returns 201."""
    resp = await client.post(
        "/auth/register",
        json={
            "email": "newuser@example.com",
            "password": "StrongPass1!",
            "full_name": "New User",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["email"] == "newuser@example.com"
    assert data["full_name"] == "New User"
    assert data["is_verified"] is False  # mandatory verification
    assert "hashed_password" not in data


async def test_register_normalises_email(client):
    """Email is stored in lowercase regardless of input casing."""
    resp = await client.post(
        "/auth/register",
        json={"email": "UPPER@EXAMPLE.COM", "password": "StrongPass1!"},
    )
    assert resp.status_code == 201
    assert resp.json()["email"] == "upper@example.com"


async def test_register_duplicate_email(client):
    """Registering with an existing email returns 409 Conflict."""
    payload = {"email": "dup@example.com", "password": "StrongPass1!"}
    first = await client.post("/auth/register", json=payload)
    assert first.status_code == 201

    second = await client.post("/auth/register", json=payload)
    assert second.status_code == 409
    assert "already exists" in second.json()["detail"].lower()


async def test_register_invalid_email(client):
    """Invalid email format returns 422 Unprocessable Entity."""
    resp = await client.post(
        "/auth/register",
        json={"email": "not-an-email", "password": "StrongPass1!"},
    )
    assert resp.status_code == 422


async def test_register_weak_password_too_short(client):
    """Password shorter than 8 chars returns 422."""
    resp = await client.post(
        "/auth/register",
        json={"email": "user@example.com", "password": "Sh1!"},
    )
    assert resp.status_code == 422


async def test_register_weak_password_no_uppercase(client):
    """Password without uppercase letter returns 422."""
    resp = await client.post(
        "/auth/register",
        json={"email": "user@example.com", "password": "lowercase1!"},
    )
    assert resp.status_code == 422


async def test_register_weak_password_no_digit(client):
    """Password without a digit returns 422."""
    resp = await client.post(
        "/auth/register",
        json={"email": "user@example.com", "password": "NoDigitHere!"},
    )
    assert resp.status_code == 422


async def test_register_email_verification_none(db_adapter, email_backend):
    """When email_verification='none', user is created as is_verified=True."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from pyallauth.config import PyallauthConfig
    from pyallauth.dependencies import make_get_current_user
    from pyallauth.exceptions import register_exception_handlers
    from pyallauth.router import build_router

    cfg = PyallauthConfig(
        secret_key="test-secret",
        email_verification="none",
        email_backend="console",
    )
    fastapi_app = FastAPI()
    register_exception_handlers(fastapi_app)
    gcu = make_get_current_user(db_adapter, cfg)
    router = build_router(db_adapter, cfg, email_backend, {}, gcu, "http://testserver/auth")
    fastapi_app.include_router(router, prefix="/auth")

    async with AsyncClient(
        transport=ASGITransport(app=fastapi_app), base_url="http://testserver"
    ) as c:
        resp = await c.post(
            "/auth/register",
            json={"email": "auto@example.com", "password": "AutoVerify1!"},
        )
    assert resp.status_code == 201
    assert resp.json()["is_verified"] is True
