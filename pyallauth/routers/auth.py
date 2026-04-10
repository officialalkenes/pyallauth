"""
pyallauth.routers.auth
~~~~~~~~~~~~~~~~~~~~~~

FastAPI router for core authentication endpoints:

  POST /register     — create a new account
  POST /login        — authenticate and receive JWT pair
  POST /logout       — blacklist the refresh token
  POST /token/refresh — exchange refresh token for new access token
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, status

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import AbstractEmailBackend
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.schemas.auth import (
    LoginRequest,
    MessageResponse,
    RefreshTokenRequest,
    RegisterRequest,
    TokenResponse,
    UserOut,
)
from pyallauth.services import auth_service, email_service

router = APIRouter(tags=["Authentication"])


def _make_router(
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    email_backend: AbstractEmailBackend,
) -> APIRouter:
    """
    Build the auth router with pre-bound adapter, config, and email backend.

    This factory pattern avoids FastAPI's global dependency injection for
    library code — instead the :class:`~pyallauth.PyAllAuth` class injects
    dependencies at mount time.

    Args:
        adapter: The database adapter instance.
        config: The pyallauth configuration.
        email_backend: The active email backend.

    Returns:
        A configured :class:`~fastapi.APIRouter`.
    """
    r = APIRouter(tags=["Authentication"])

    @r.post(
        "/register",
        response_model=UserOut,
        status_code=status.HTTP_201_CREATED,
        summary="Register a new user account",
        description=(
            "Creates a new user account. If ``email_verification`` is "
            "``'mandatory'`` or ``'optional'``, a verification email is sent."
        ),
    )
    async def register(body: RegisterRequest) -> UserOut:
        """Register endpoint."""
        user = await auth_service.register(
            email=str(body.email),
            password=body.password.get_secret_value(),
            adapter=adapter,
            config=config,
            full_name=body.full_name,
        )

        if config.email_verification != "none":
            await email_service.send_verification_email(
                user_id=user.id,
                email=user.email,
                adapter=adapter,
                config=config,
                email_backend=email_backend,
            )

        return UserOut.model_validate(user)

    @r.post(
        "/login",
        response_model=TokenResponse,
        summary="Login and receive JWT tokens",
        description="Authenticate with email and password. Returns access and refresh tokens.",
    )
    async def login(body: LoginRequest) -> TokenResponse:
        """Login endpoint."""
        return await auth_service.login(
            email=str(body.email),
            password=body.password.get_secret_value(),
            adapter=adapter,
            config=config,
        )

    @r.post(
        "/logout",
        response_model=MessageResponse,
        summary="Logout and invalidate refresh token",
        description="Blacklists the supplied refresh token. The access token remains valid until expiry.",
    )
    async def logout(body: RefreshTokenRequest) -> MessageResponse:
        """Logout endpoint."""
        await auth_service.logout(
            refresh_token=body.refresh_token,
            adapter=adapter,
            config=config,
        )
        return MessageResponse(message="Successfully logged out.")

    @r.post(
        "/token/refresh",
        response_model=TokenResponse,
        summary="Refresh access token",
        description=(
            "Exchange a valid refresh token for a new access + refresh token pair. "
            "The old refresh token is invalidated (token rotation)."
        ),
    )
    async def token_refresh(body: RefreshTokenRequest) -> TokenResponse:
        """Token refresh endpoint."""
        return await auth_service.refresh_token_exchange(
            refresh_token=body.refresh_token,
            adapter=adapter,
            config=config,
        )

    return r
