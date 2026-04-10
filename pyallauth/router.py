"""
pyallauth.router
~~~~~~~~~~~~~~~~

Master router factory. Composes all sub-routers into a single
:class:`~fastapi.APIRouter` that the integrating FastAPI application
mounts with one line::

    auth = PyAllAuth(...)
    app.include_router(auth.router, prefix="/auth")

The router is assembled here rather than in ``__init__.py`` to keep the
public API object (:class:`~pyallauth.PyAllAuth`) small and focused.
"""

from __future__ import annotations

from fastapi import APIRouter

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import AbstractEmailBackend
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.providers.base import AbstractOAuth2Provider
from pyallauth.routers import auth as auth_router_module
from pyallauth.routers import email as email_router_module
from pyallauth.routers import password as password_router_module
from pyallauth.routers import account as account_router_module
from pyallauth.routers import social as social_router_module


def build_router(
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    email_backend: AbstractEmailBackend,
    providers: dict[str, AbstractOAuth2Provider],
    get_current_user,
    base_url: str = "http://localhost:8000/auth",
) -> APIRouter:
    """
    Assemble and return the complete pyallauth API router.

    Each sub-router is constructed via its ``_make_router`` factory so that
    the adapter, config, and email_backend are pre-bound and no global state
    is used.

    Args:
        adapter: The database adapter instance.
        config: The pyallauth configuration.
        email_backend: The active email backend.
        providers: Dict mapping provider name (``"google"``, etc.) to
            provider instance.
        get_current_user: FastAPI dependency that returns the current user.
        base_url: The public base URL of this router mount point.
            Used to build OAuth2 callback URIs.

    Returns:
        A fully configured :class:`~fastapi.APIRouter` ready to be mounted
        on the host application.
    """
    root = APIRouter()

    root.include_router(
        auth_router_module._make_router(adapter, config, email_backend)
    )
    root.include_router(
        email_router_module._make_router(adapter, config, email_backend, get_current_user)
    )
    root.include_router(
        password_router_module._make_router(adapter, config, email_backend)
    )
    root.include_router(
        account_router_module._make_router(adapter, config, email_backend, get_current_user)
    )
    root.include_router(
        social_router_module._make_router(adapter, config, providers, get_current_user, base_url)
    )

    return root
