"""
pyallauth.routers.password
~~~~~~~~~~~~~~~~~~~~~~~~~~

FastAPI router for password reset endpoints:

  POST /password/reset         — initiate password reset (sends email)
  POST /password/reset/confirm — complete reset with token + new password
"""

from __future__ import annotations

from fastapi import APIRouter, status

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import AbstractEmailBackend
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.schemas.account import PasswordResetConfirmRequest, PasswordResetRequest
from pyallauth.schemas.auth import MessageResponse
from pyallauth.services import email_service


def _make_router(
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    email_backend: AbstractEmailBackend,
) -> APIRouter:
    """
    Build the password reset router.

    Args:
        adapter: The database adapter instance.
        config: The pyallauth configuration.
        email_backend: The active email backend.

    Returns:
        A configured :class:`~fastapi.APIRouter`.
    """
    r = APIRouter(tags=["Password Reset"])

    @r.post(
        "/password/reset",
        response_model=MessageResponse,
        status_code=status.HTTP_200_OK,
        summary="Request password reset email",
        description=(
            "Sends a password reset email if the address is registered. "
            "Always returns 200 regardless of whether the email matched — "
            "this prevents user enumeration."
        ),
    )
    async def request_password_reset(body: PasswordResetRequest) -> MessageResponse:
        """Password reset initiation endpoint."""
        await email_service.send_password_reset_email(
            email=str(body.email),
            adapter=adapter,
            config=config,
            email_backend=email_backend,
        )
        return MessageResponse(
            message="If an account with that email exists, a reset link has been sent."
        )

    @r.post(
        "/password/reset/confirm",
        response_model=MessageResponse,
        status_code=status.HTTP_200_OK,
        summary="Confirm password reset",
        description=(
            "Validates the reset token and sets a new password. "
            "Tokens expire after 1 hour and can only be used once."
        ),
    )
    async def confirm_password_reset(
        body: PasswordResetConfirmRequest,
    ) -> MessageResponse:
        """Password reset confirmation endpoint."""
        await email_service.reset_password_confirm(
            token=body.token,
            new_password=body.new_password.get_secret_value(),
            adapter=adapter,
        )
        return MessageResponse(message="Password has been reset successfully.")

    return r
