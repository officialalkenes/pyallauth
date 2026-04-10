"""
pyallauth.routers.account
~~~~~~~~~~~~~~~~~~~~~~~~~

FastAPI router for account management endpoints (all require authentication):

  GET    /account/me              — get current user profile
  PATCH  /account/me              — update profile
  POST   /account/change-password — change password
  DELETE /account/me              — soft delete account
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, status

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import AbstractEmailBackend
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.schemas.account import ChangeEmailRequest, ChangePasswordRequest, DeleteAccountRequest, UpdateProfileRequest
from pyallauth.schemas.auth import MessageResponse, UserOut
from pyallauth.services import account_service, email_service


def _make_router(
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    email_backend: AbstractEmailBackend,
    get_current_user,
) -> APIRouter:
    """
    Build the account management router.

    Args:
        adapter: The database adapter instance.
        config: The pyallauth configuration.
        email_backend: The active email backend.
        get_current_user: FastAPI dependency that returns the current user.

    Returns:
        A configured :class:`~fastapi.APIRouter`.
    """
    r = APIRouter(tags=["Account Management"])

    @r.get(
        "/account/me",
        response_model=UserOut,
        summary="Get current user profile",
        description="Returns the authenticated user's profile information.",
    )
    async def get_me(
        current_user: UserOut = Depends(get_current_user),
    ) -> UserOut:
        """Get profile endpoint."""
        return current_user

    @r.patch(
        "/account/me",
        response_model=UserOut,
        summary="Update current user profile",
        description="Update mutable profile fields for the authenticated user.",
    )
    async def update_me(
        body: UpdateProfileRequest,
        current_user: UserOut = Depends(get_current_user),
    ) -> UserOut:
        """Update profile endpoint."""
        updated = await account_service.update_profile(
            user_id=current_user.id,
            adapter=adapter,
            full_name=body.full_name,
        )
        return UserOut.model_validate(updated)

    @r.post(
        "/account/change-password",
        response_model=MessageResponse,
        summary="Change password",
        description="Change the authenticated user's password. Requires the current password.",
    )
    async def change_password(
        body: ChangePasswordRequest,
        current_user: UserOut = Depends(get_current_user),
    ) -> MessageResponse:
        """Change password endpoint."""
        await account_service.change_password(
            user_id=current_user.id,
            current_password=body.current_password.get_secret_value(),
            new_password=body.new_password.get_secret_value(),
            adapter=adapter,
        )
        return MessageResponse(message="Password changed successfully.")

    @r.post(
        "/account/change-email",
        response_model=UserOut,
        summary="Change email address",
        description=(
            "Change the authenticated user's email address. "
            "Requires password confirmation. If email verification is enabled, "
            "the user will be marked as unverified until they verify the new address."
        ),
    )
    async def change_email(
        body: ChangeEmailRequest,
        current_user: UserOut = Depends(get_current_user),
    ) -> UserOut:
        """Change email endpoint."""
        updated = await account_service.change_email(
            user_id=current_user.id,
            new_email=str(body.new_email),
            password=body.password.get_secret_value(),
            adapter=adapter,
            config=config,
        )

        if config.email_verification != "none":
            await email_service.send_verification_email(
                user_id=updated.id,
                email=updated.email,
                adapter=adapter,
                config=config,
                email_backend=email_backend,
            )

        return UserOut.model_validate(updated)

    @r.delete(
        "/account/me",
        response_model=MessageResponse,
        status_code=status.HTTP_200_OK,
        summary="Delete account",
        description=(
            "Soft-deletes the authenticated user's account by setting ``is_active = False``. "
            "Requires password confirmation."
        ),
    )
    async def delete_me(
        body: DeleteAccountRequest,
        current_user: UserOut = Depends(get_current_user),
    ) -> MessageResponse:
        """Delete account endpoint."""
        await account_service.delete_account(
            user_id=current_user.id,
            password=body.password.get_secret_value(),
            adapter=adapter,
        )
        return MessageResponse(message="Account deleted successfully.")

    return r
