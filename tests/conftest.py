"""
tests/conftest.py
~~~~~~~~~~~~~~~~~

Shared pytest fixtures for the pyallauth test suite.

Architecture:
- Uses an in-memory SQLite database (``aiosqlite``) for speed and isolation.
- Each test function gets a fresh database — the ``db_adapter`` fixture is
  function-scoped.
- The FastAPI ``TestClient`` uses ``httpx.AsyncClient`` via ASGI transport
  so the full request/response cycle runs without a real server.
- Email sends are replaced with :class:`~pyallauth.core.email.ConsoleEmailBackend`
  (prints to stdout) to avoid needing an SMTP server.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pyallauth import PyAllAuth
from pyallauth.config import PyallauthConfig
from pyallauth.core.email import ConsoleEmailBackend
from pyallauth.exceptions import register_exception_handlers
from pyallauth.models.sqlalchemy import Base, SQLAlchemyAdapter, create_tables


TEST_SECRET = "test-secret-key-not-for-production"
TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture(scope="function")
async def engine():
    """Create a fresh in-memory SQLite engine for each test."""
    e = create_async_engine(TEST_DB_URL, echo=False)
    await create_tables(e)
    yield e
    await e.dispose()


@pytest.fixture(scope="function")
async def db_adapter(engine):
    """
    Return a :class:`~pyallauth.models.sqlalchemy.SQLAlchemyAdapter`
    backed by a fresh in-memory SQLite database.
    """
    factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return SQLAlchemyAdapter(factory)


@pytest.fixture(scope="function")
def config():
    """
    Return a :class:`~pyallauth.config.PyallauthConfig` suitable for testing.

    - email_verification is "mandatory" by default (most tests use this).
    - email_backend is "console" (no real emails sent).
    - Short token expiry values for faster expiry tests.
    """
    return PyallauthConfig(
        secret_key=TEST_SECRET,
        algorithm="HS256",
        access_token_expire=15,
        refresh_token_expire=7,
        email_verification="mandatory",
        email_backend="console",
        frontend_url="http://localhost:3000",
    )


@pytest.fixture(scope="function")
def email_backend():
    """Return the console email backend (no real emails)."""
    return ConsoleEmailBackend()


@pytest.fixture(scope="function")
async def app(db_adapter, config, email_backend):
    """
    Create a full FastAPI test application with pyallauth mounted.

    No social providers are enabled by default. Tests that need social auth
    should override this fixture.
    """
    from pyallauth.dependencies import make_get_current_user
    from pyallauth.router import build_router

    fastapi_app = FastAPI()
    register_exception_handlers(fastapi_app)

    get_current_user = make_get_current_user(db_adapter, config)

    router = build_router(
        adapter=db_adapter,
        config=config,
        email_backend=email_backend,
        providers={},
        get_current_user=get_current_user,
        base_url="http://testserver/auth",
    )
    fastapi_app.include_router(router, prefix="/auth")

    return fastapi_app


@pytest.fixture(scope="function")
async def client(app):
    """Return an async HTTP client for the test FastAPI application."""
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as c:
        yield c


# ------------------------------------------------------------------ #
# Helper: create a verified user directly via the adapter             #
# ------------------------------------------------------------------ #

async def create_verified_user(
    adapter,
    email: str = "test@example.com",
    password: str = "TestPass1!",
    full_name: str = "Test User",
) -> dict:
    """
    Create a verified user account via the adapter and return a dict with
    the user record and the plain-text password.
    """
    from pyallauth.core.security import hash_password

    user = await adapter.create_user(
        email=email,
        hashed_password=hash_password(password),
        full_name=full_name,
        is_verified=True,
    )
    return {"user": user, "password": password, "email": email}


async def get_auth_headers(client, email: str, password: str) -> dict:
    """
    Log in a user and return the Authorization header dict.
    """
    resp = await client.post(
        "/auth/login", json={"email": email, "password": password}
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
