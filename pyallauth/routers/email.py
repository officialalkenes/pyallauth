"""
pyallauth.routers.email
~~~~~~~~~~~~~~~~~~~~~~~

FastAPI router for email verification endpoints:

  GET  /email/verify/{token} — verify email address with token
  POST /email/resend          — resend verification email
"""

from __future__ import annotations

from fastapi import APIRouter, status

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import AbstractEmailBackend
from pyallauth.exceptions import AuthenticationError
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.schemas.auth import MessageResponse, UserOut
from pyallauth.services import email_service


def _make_router(
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    email_backend: AbstractEmailBackend,
    get_current_user,
) -> APIRouter:
    """
    Build the email verification router.

    Args:
        adapter: The database adapter instance.
        config: The pyallauth configuration.
        email_backend: The active email backend.
        get_current_user: FastAPI dependency that returns the current user.

    Returns:
        A configured :class:`~fastapi.APIRouter`.
    """
    from fastapi import Depends

    r = APIRouter(tags=["Email Verification"])

    @r.get(
        "/email/verify/{token}",
        response_model=MessageResponse,
        summary="Verify email address",
        description=(
            "Validates the email verification token and marks the user as verified. "
            "Tokens expire after 24 hours and can only be used once."
        ),
    )
    async def verify_email(token: str) -> MessageResponse:
        """Email verification endpoint."""
        await email_service.verify_email_token(token=token, adapter=adapter)
        return MessageResponse(message="Email verified successfully.")

    @r.post(
        "/email/resend",
        response_model=MessageResponse,
        status_code=status.HTTP_200_OK,
        summary="Resend verification email",
        description="Sends a new verification email to the authenticated user.",
    )
    async def resend_verification(
        current_user: UserOut = Depends(get_current_user),
    ) -> MessageResponse:
        """Resend verification email endpoint."""
        if current_user.is_verified:
            raise AuthenticationError(
                detail="Your email address is already verified."
            )

        await email_service.send_verification_email(
            user_id=current_user.id,
            email=current_user.email,
            adapter=adapter,
            config=config,
            email_backend=email_backend,
        )
        return MessageResponse(message="Verification email sent.")

    return r
