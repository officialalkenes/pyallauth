"""
pyallauth.schemas.account
~~~~~~~~~~~~~~~~~~~~~~~~~

Pydantic v2 schemas for account management endpoints.
"""

from __future__ import annotations

from pydantic import BaseModel, EmailStr, Field, SecretStr, field_validator


class DeleteAccountRequest(BaseModel):
    """
    Request body for ``DELETE /auth/account/me``.

    Attributes:
        password: Current password, required to confirm the deletion.
    """

    password: SecretStr


class ChangePasswordRequest(BaseModel):
    """
    Request body for ``POST /auth/account/change-password``.

    Attributes:
        current_password: The user's existing plain-text password for
            verification before accepting the change.
        new_password: The desired new password. Must meet complexity rules
            and must differ from the current password.
    """

    current_password: SecretStr
    new_password: SecretStr = Field(min_length=8)

    @field_validator("new_password")
    @classmethod
    def password_complexity(cls, v: SecretStr) -> SecretStr:
        """
        Enforce basic complexity rules on the new password.

        Args:
            v: The new password.

        Returns:
            The password if it meets the requirements.

        Raises:
            ValueError: If the password is too weak.
        """
        raw = v.get_secret_value()
        if not any(c.isupper() for c in raw):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not any(c.islower() for c in raw):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not any(c.isdigit() for c in raw):
            raise ValueError("Password must contain at least one digit.")
        return v


class ChangeEmailRequest(BaseModel):
    """
    Request body for ``POST /auth/account/change-email``.

    Changing email requires password confirmation to prevent account
    takeover if a session token is compromised.

    Attributes:
        new_email: The desired new email address.
        password: Current password for confirmation.
    """

    new_email: EmailStr
    password: SecretStr


class UpdateProfileRequest(BaseModel):
    """
    Request body for ``PATCH /auth/account/me``.

    All fields are optional — only supplied fields will be updated.

    Attributes:
        full_name: New display name.
    """

    full_name: str | None = Field(default=None, max_length=255)


class PasswordResetRequest(BaseModel):
    """
    Request body for ``POST /auth/password/reset``.

    Initiates the password reset flow by sending an email to the given
    address (if an account exists). The response is always 200 regardless
    of whether the email matched an account — this prevents user enumeration.

    Attributes:
        email: The email address associated with the account to reset.
    """

    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    """
    Request body for ``POST /auth/password/reset/confirm``.

    Completes the password reset flow by setting a new password using the
    one-time token from the reset email.

    Attributes:
        token: The opaque reset token from the email link.
        new_password: The new plain-text password.
    """

    token: str
    new_password: SecretStr = Field(min_length=8)

    @field_validator("new_password")
    @classmethod
    def password_complexity(cls, v: SecretStr) -> SecretStr:
        """
        Enforce complexity on the new password.

        Args:
            v: The new password SecretStr.

        Returns:
            The password if valid.

        Raises:
            ValueError: If the password does not meet requirements.
        """
        raw = v.get_secret_value()
        if not any(c.isupper() for c in raw):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not any(c.islower() for c in raw):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not any(c.isdigit() for c in raw):
            raise ValueError("Password must contain at least one digit.")
        return v
