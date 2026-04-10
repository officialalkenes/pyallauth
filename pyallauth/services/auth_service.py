"""
pyallauth.services.auth_service
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Core authentication lifecycle: register, login, logout, and token refresh.

This module contains pure business logic. It has no knowledge of HTTP, FastAPI,
or SQLAlchemy — it only depends on the abstract adapter interface and the
config object. This makes every function in this module independently testable
by passing in a mock adapter.

Conventions:
- All functions are ``async`` and accept the adapter as a first parameter.
- Functions raise typed pyallauth exceptions; they never return error objects.
- Functions never return SQLAlchemy model instances — they return Pydantic
  schemas or plain Python values.
"""

from __future__ import annotations

from datetime import datetime, timezone

from pyallauth.config import PyallauthConfig
from pyallauth.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from pyallauth.exceptions import (
    AuthenticationError,
    ConflictError,
    TokenInvalidError,
)
from pyallauth.models.base import AbstractUserAdapter, UserRecord
from pyallauth.schemas.auth import TokenResponse, UserOut


async def register(
    email: str,
    password: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    full_name: str | None = None,
) -> UserRecord:
    """
    Register a new user account.

    Checks for email uniqueness, hashes the password, and persists the new
    user row. If ``config.email_verification`` is ``"none"``, the user is
    created as already-verified.

    Args:
        email: The user's email address (will be normalised to lowercase).
        password: Plain-text password (already validated by the Pydantic schema).
        adapter: The database adapter.
        config: pyallauth configuration.
        full_name: Optional display name.

    Returns:
        The newly created :class:`~pyallauth.models.base.UserRecord`.

    Raises:
        ConflictError: If an account with this email already exists.
    """
    existing = await adapter.get_user_by_email(email)
    if existing is not None:
        raise ConflictError("An account with this email already exists.")

    hashed = hash_password(password)

    # Pre-verify the user if email verification is disabled globally.
    is_verified = config.email_verification == "none"

    return await adapter.create_user(
        email=email,
        hashed_password=hashed,
        full_name=full_name,
        is_verified=is_verified,
    )


async def login(
    email: str,
    password: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
) -> TokenResponse:
    """
    Authenticate a user with email and password.

    Validates credentials, enforces email verification if configured as
    mandatory, issues a new access + refresh token pair, and stores the
    refresh token in the database.

    Args:
        email: The user's email address.
        password: Plain-text password.
        adapter: The database adapter.
        config: pyallauth configuration.

    Returns:
        A :class:`~pyallauth.schemas.auth.TokenResponse` containing the
        access token, refresh token, and metadata.

    Raises:
        AuthenticationError: If the credentials are wrong, the account is
            inactive, or email verification is mandatory and the user hasn't
            verified yet.
    """
    user = await adapter.get_user_by_email(email)

    # Use a generic error message for both "user not found" and "wrong
    # password" to prevent user enumeration attacks.
    if user is None or not user.is_active:
        raise AuthenticationError("Invalid email or password.")

    if not user.hashed_password or not verify_password(password, user.hashed_password):
        raise AuthenticationError("Invalid email or password.")

    if config.email_verification == "mandatory" and not user.is_verified:
        raise AuthenticationError(
            "Please verify your email address before logging in."
        )

    # Opportunistically clean up expired refresh tokens for this user
    # to keep the table size bounded.
    await adapter.delete_expired_refresh_tokens(user.id)

    # Issue token pair
    subject = str(user.id)
    access_token = create_access_token(
        data={"sub": subject, "email": user.email},
        secret_key=config.secret_key,
        algorithm=config.algorithm,
        expire_minutes=config.access_token_expire,
    )
    refresh_token_str = create_refresh_token(
        data={"sub": subject, "email": user.email},
        secret_key=config.secret_key,
        algorithm=config.algorithm,
        expire_days=config.refresh_token_expire,
    )

    # Decode the refresh token we just created to extract the expiry
    # for storage. We trust this decode since we just signed the token.
    rt_payload = decode_token(
        refresh_token_str,
        config.secret_key,
        config.algorithm,
        expected_type="refresh",
    )
    expires_at = datetime.fromtimestamp(rt_payload["exp"], tz=timezone.utc)

    await adapter.create_refresh_token(
        user_id=user.id,
        token=refresh_token_str,
        expires_at=expires_at,
    )

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token_str,
        token_type="bearer",
        expires_in=config.access_token_expire * 60,
    )


async def logout(
    refresh_token: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
) -> None:
    """
    Invalidate a refresh token, effectively logging the user out.

    The token is marked as blacklisted in the database. Subsequent calls to
    :func:`refresh_token_exchange` with this token will be rejected.

    Args:
        refresh_token: The JWT refresh token string from the client.
        adapter: The database adapter.
        config: pyallauth configuration.

    Raises:
        TokenInvalidError: If the token is not found in the database (it
            may have expired and been cleaned up, or may be fabricated).
    """
    # Verify the token is structurally valid before looking it up.
    # This is a cheap check that avoids a database hit for obviously bad tokens.
    decode_token(refresh_token, config.secret_key, config.algorithm, "refresh")

    record = await adapter.get_refresh_token(refresh_token)
    if record is None:
        raise TokenInvalidError("Refresh token not found.")

    await adapter.blacklist_refresh_token(record.id)


async def refresh_token_exchange(
    refresh_token: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
) -> TokenResponse:
    """
    Exchange a valid refresh token for a new access + refresh token pair.

    The old refresh token is blacklisted after a successful exchange
    (token rotation). This limits the window of opportunity if a refresh
    token is ever leaked.

    Args:
        refresh_token: The current JWT refresh token.
        adapter: The database adapter.
        config: pyallauth configuration.

    Returns:
        A new :class:`~pyallauth.schemas.auth.TokenResponse`.

    Raises:
        TokenInvalidError: If the token is blacklisted, not found, or the
            associated user no longer exists/is inactive.
        TokenExpiredError: If the token has expired.
    """
    # Decode first — this validates signature and expiry.
    payload = decode_token(refresh_token, config.secret_key, config.algorithm, "refresh")

    # Check database — was it blacklisted (i.e. the user already logged out)?
    record = await adapter.get_refresh_token(refresh_token)
    if record is None or record.is_blacklisted:
        raise TokenInvalidError("Refresh token is invalid or has been revoked.")

    user_id = payload.get("sub")
    user = await adapter.get_user_by_id(user_id)
    if user is None or not user.is_active:
        raise TokenInvalidError("Associated user account is inactive or deleted.")

    # Blacklist the old token before issuing a new one (rotation).
    await adapter.blacklist_refresh_token(record.id)

    # Issue a fresh token pair for the user.
    access_token = create_access_token(
        data={"sub": str(user.id), "email": user.email},
        secret_key=config.secret_key,
        algorithm=config.algorithm,
        expire_minutes=config.access_token_expire,
    )
    new_refresh_token_str = create_refresh_token(
        data={"sub": str(user.id), "email": user.email},
        secret_key=config.secret_key,
        algorithm=config.algorithm,
        expire_days=config.refresh_token_expire,
    )

    rt_payload = decode_token(
        new_refresh_token_str,
        config.secret_key,
        config.algorithm,
        expected_type="refresh",
    )
    expires_at = datetime.fromtimestamp(rt_payload["exp"], tz=timezone.utc)

    await adapter.create_refresh_token(
        user_id=user.id,
        token=new_refresh_token_str,
        expires_at=expires_at,
    )

    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh_token_str,
        token_type="bearer",
        expires_in=config.access_token_expire * 60,
    )


async def get_user_from_token(
    access_token: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
) -> UserRecord:
    """
    Validate an access token and return the associated user.

    Used by the ``get_current_user`` FastAPI dependency.

    Args:
        access_token: The JWT access token from the ``Authorization: Bearer``
            header.
        adapter: The database adapter.
        config: pyallauth configuration.

    Returns:
        The :class:`~pyallauth.models.base.UserRecord` for the token's subject.

    Raises:
        TokenExpiredError: If the access token has expired.
        TokenInvalidError: If the token is malformed or the user doesn't exist.
        AuthenticationError: If the user account is inactive.
    """
    payload = decode_token(access_token, config.secret_key, config.algorithm, "access")

    user_id = payload.get("sub")
    if not user_id:
        raise TokenInvalidError("Token is missing subject claim.")

    user = await adapter.get_user_by_id(user_id)
    if user is None:
        raise TokenInvalidError("User not found.")

    if not user.is_active:
        raise AuthenticationError("Account has been deactivated.")

    return user
