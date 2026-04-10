"""
pyallauth.services.account_service
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Account management operations: profile retrieval, profile update,
password change, email change, and account deletion.

All functions follow the same pattern as ``auth_service``: pure business
logic, no HTTP concerns, fully async, adapter-injected.
"""

from __future__ import annotations

from pyallauth.config import PyallauthConfig
from pyallauth.core.security import hash_password, verify_password
from pyallauth.exceptions import AuthenticationError, ConflictError, ValidationError
from pyallauth.models.base import AbstractUserAdapter, UserRecord


async def get_profile(
    user_id: int | str,
    adapter: AbstractUserAdapter,
) -> UserRecord:
    """
    Retrieve the user's own profile.

    Args:
        user_id: The authenticated user's primary key.
        adapter: The database adapter.

    Returns:
        The :class:`~pyallauth.models.base.UserRecord` for the user.

    Raises:
        :class:`~pyallauth.exceptions.NotFoundError`: If the user no longer
            exists (should not happen in normal operation).
    """
    from pyallauth.exceptions import NotFoundError

    user = await adapter.get_user_by_id(user_id)
    if user is None:
        raise NotFoundError("User not found.")
    return user


async def update_profile(
    user_id: int | str,
    adapter: AbstractUserAdapter,
    full_name: str | None = None,
) -> UserRecord:
    """
    Update mutable profile fields for the authenticated user.

    Args:
        user_id: The authenticated user's primary key.
        adapter: The database adapter.
        full_name: New display name to set (``None`` clears the field).

    Returns:
        The updated :class:`~pyallauth.models.base.UserRecord`.
    """
    return await adapter.update_user(user_id, full_name=full_name)


async def change_password(
    user_id: int | str,
    current_password: str,
    new_password: str,
    adapter: AbstractUserAdapter,
) -> None:
    """
    Change the authenticated user's password.

    Requires the current password for confirmation. The new password must
    differ from the current one.

    Args:
        user_id: The authenticated user's primary key.
        current_password: Plain-text current password for verification.
        new_password: Plain-text new password (already validated by schema).
        adapter: The database adapter.

    Raises:
        AuthenticationError: If ``current_password`` is wrong.
        ValidationError: If ``new_password`` is the same as the current one.
    """
    from pyallauth.exceptions import NotFoundError

    user = await adapter.get_user_by_id(user_id)
    if user is None:
        raise NotFoundError("User not found.")

    if not user.hashed_password or not verify_password(current_password, user.hashed_password):
        raise AuthenticationError("Current password is incorrect.")

    if verify_password(new_password, user.hashed_password):
        raise ValidationError("New password must differ from the current password.")

    new_hash = hash_password(new_password)
    await adapter.update_user(user_id, hashed_password=new_hash)


async def change_email(
    user_id: int | str,
    new_email: str,
    password: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
) -> UserRecord:
    """
    Change the authenticated user's email address.

    Requires password confirmation. If ``email_verification`` is not
    ``"none"``, the user is marked as unverified after the change so they
    must re-verify the new address.

    Args:
        user_id: The authenticated user's primary key.
        new_email: The new email address (normalised to lowercase).
        password: Plain-text current password for confirmation.
        adapter: The database adapter.
        config: pyallauth configuration.

    Returns:
        The updated :class:`~pyallauth.models.base.UserRecord`.

    Raises:
        AuthenticationError: If ``password`` is wrong.
        ConflictError: If ``new_email`` is already registered.
    """
    from pyallauth.exceptions import NotFoundError

    user = await adapter.get_user_by_id(user_id)
    if user is None:
        raise NotFoundError("User not found.")

    if not user.hashed_password or not verify_password(password, user.hashed_password):
        raise AuthenticationError("Password is incorrect.")

    existing = await adapter.get_user_by_email(new_email)
    if existing is not None and existing.id != user_id:
        raise ConflictError("This email address is already registered.")

    # When email changes, the user must re-verify unless verification is off.
    is_verified = config.email_verification == "none"

    return await adapter.update_user(
        user_id,
        email=new_email.lower(),
        is_verified=is_verified,
    )


async def delete_account(
    user_id: int | str,
    password: str,
    adapter: AbstractUserAdapter,
) -> None:
    """
    Soft-delete the authenticated user's account.

    Sets ``is_active = False``. The user row is not removed from the
    database so that foreign keys from social accounts, tokens, etc.
    remain intact.

    Args:
        user_id: The authenticated user's primary key.
        password: Plain-text password for confirmation.
        adapter: The database adapter.

    Raises:
        AuthenticationError: If ``password`` is wrong.
    """
    from pyallauth.exceptions import NotFoundError

    user = await adapter.get_user_by_id(user_id)
    if user is None:
        raise NotFoundError("User not found.")

    if not user.hashed_password or not verify_password(password, user.hashed_password):
        raise AuthenticationError("Password is incorrect.")

    await adapter.update_user(user_id, is_active=False)
