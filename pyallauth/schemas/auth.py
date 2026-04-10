"""
pyallauth.schemas.auth
~~~~~~~~~~~~~~~~~~~~~~

Pydantic v2 schemas for authentication request/response payloads.

Design notes:
- ``password`` fields use ``SecretStr`` to prevent passwords from appearing
  in logs or ``model_dump()`` output.
- ``email`` fields use ``EmailStr`` (requires ``email-validator`` package)
  to catch typos at the schema validation layer before they reach the service.
- ``UserOut`` has ``model_config = ConfigDict(from_attributes=True)`` so it
  can be constructed from a SQLAlchemy ORM instance or a
  :class:`~pyallauth.models.base.UserRecord` dataclass via
  ``UserOut.model_validate(obj)``.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, field_validator


class RegisterRequest(BaseModel):
    """
    Request body for ``POST /auth/register``.

    Attributes:
        email: The user's email address. Must be a valid email format.
        password: Plain-text password. Must be at least 8 characters.
        full_name: Optional display name.
    """

    email: EmailStr
    password: SecretStr = Field(min_length=8)
    full_name: str | None = Field(default=None, max_length=255)

    @field_validator("password")
    @classmethod
    def password_complexity(cls, v: SecretStr) -> SecretStr:
        """
        Enforce basic password complexity rules.

        Requires at least one uppercase letter, one lowercase letter, and
        one digit. Argon2/bcrypt handle the actual hashing — this validator
        is a UX safeguard, not a security control.

        Args:
            v: The raw SecretStr password value.

        Returns:
            The password unchanged if it passes validation.

        Raises:
            ValueError: If the password does not meet complexity requirements.
        """
        raw = v.get_secret_value()
        if not any(c.isupper() for c in raw):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not any(c.islower() for c in raw):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not any(c.isdigit() for c in raw):
            raise ValueError("Password must contain at least one digit.")
        return v


class LoginRequest(BaseModel):
    """
    Request body for ``POST /auth/login``.

    Attributes:
        email: The user's registered email address.
        password: Plain-text password for verification.
    """

    email: EmailStr
    password: SecretStr


class TokenResponse(BaseModel):
    """
    Response body for successful login and token refresh operations.

    Attributes:
        access_token: Short-lived JWT for authenticating API requests.
        refresh_token: Long-lived JWT for obtaining new access tokens.
        token_type: Always ``"bearer"``.
        expires_in: Access token lifetime in seconds (for client convenience).
    """

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds


class RefreshTokenRequest(BaseModel):
    """
    Request body for ``POST /auth/token/refresh``.

    Attributes:
        refresh_token: A valid, non-blacklisted JWT refresh token.
    """

    refresh_token: str


class UserOut(BaseModel):
    """
    Public user profile schema. Returned by authenticated endpoints.

    Never includes ``hashed_password``.

    Attributes:
        id: User's primary key.
        email: User's email address.
        full_name: Optional display name.
        is_active: Whether the account is active.
        is_verified: Whether the email has been verified.
        created_at: Account creation timestamp.
        updated_at: Last update timestamp.
    """

    model_config = ConfigDict(from_attributes=True)

    id: int | str
    email: str
    full_name: str | None
    is_active: bool
    is_verified: bool
    created_at: datetime
    updated_at: datetime


class MessageResponse(BaseModel):
    """
    Generic success message response.

    Used for operations that don't return a meaningful payload, such as
    logout, email resend, and password reset initiation.

    Attributes:
        message: Human-readable status message.
    """

    message: str
