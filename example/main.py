"""
example/main.py
~~~~~~~~~~~~~~~

Minimal working FastAPI application demonstrating pyallauth.

Run with:
    cd example
    cp .env.example .env  # fill in your secrets
    uvicorn main:app --reload

Then open http://localhost:8000/docs to explore the API.
"""

from __future__ import annotations

import asyncio

from fastapi import FastAPI

from pyallauth import PyAllAuth
from pyallauth.models.sqlalchemy import create_tables, make_engine

# ------------------------------------------------------------------ #
# Application setup                                                    #
# ------------------------------------------------------------------ #

app = FastAPI(
    title="pyallauth Example",
    description="A minimal FastAPI app powered by pyallauth.",
    version="0.1.0",
)

# Configure pyallauth — in production, all secrets should come from
# environment variables (prefixed with PYALLAUTH_) rather than being
# hard-coded here.
auth = PyAllAuth(
    secret_key="change-me-in-production-use-a-real-secret",
    database_url="sqlite+aiosqlite:///./example.db",
    email_verification="mandatory",
    email_backend="console",       # Prints emails to terminal
    social_providers=[],           # Add "google", "github" etc. here
    base_url="http://localhost:8000/auth",
)

# Register exception handlers so pyallauth errors return clean JSON
auth.register_exception_handlers(app)

# Mount all auth endpoints under /auth
app.include_router(auth.router, prefix="/auth")


# ------------------------------------------------------------------ #
# Create database tables on startup                                    #
# ------------------------------------------------------------------ #

@app.on_event("startup")
async def create_db_tables() -> None:
    """Create pyallauth database tables if they don't exist.

    In production, use Alembic migrations instead of this approach.
    """
    engine = make_engine("sqlite+aiosqlite:///./example.db")
    await create_tables(engine)
    await engine.dispose()


# ------------------------------------------------------------------ #
# Example custom endpoint (using pyallauth's current user dependency)  #
# ------------------------------------------------------------------ #

@app.get("/me/dashboard", tags=["Example"])
async def dashboard(
    current_user=None,  # See below
) -> dict:
    """
    An example protected endpoint in the host application.

    In a real app, you'd use auth._get_current_user as a FastAPI
    dependency here. See the README for the full pattern.
    """
    return {"message": "This endpoint would be protected in a real app."}
