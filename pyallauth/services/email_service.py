"""
pyallauth.services.email_service
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Transactional email flows: email verification and password reset.

Each function generates an opaque single-use token, stores it in the
database via the adapter, and delegates the actual email send to the
configured :class:`~pyallauth.core.email.AbstractEmailBackend`.

The email templates in this module are intentionally minimal HTML so that
the library works without a template engine dependency. Integrators who
want custom branded emails should override the email backend.
"""

from __future__ import annotations

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import AbstractEmailBackend
from pyallauth.core.tokens import (
    EMAIL_VERIFICATION_EXPIRE_HOURS,
    PASSWORD_RESET_EXPIRE_HOURS,
    generate_token,
    token_expiry,
)
from pyallauth.exceptions import NotFoundError, TokenExpiredError, TokenInvalidError
from pyallauth.models.base import AbstractUserAdapter


async def send_verification_email(
    user_id: int | str,
    email: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    email_backend: AbstractEmailBackend,
) -> None:
    """
    Generate an email verification token and send the verification email.

    The verification link points to ``config.frontend_url`` so the frontend
    can handle the redirect and call the ``/auth/email/verify/{token}``
    endpoint.

    Args:
        user_id: The user to send the verification email to.
        email: The user's email address (used as the recipient).
        adapter: The database adapter (to store the token).
        config: pyallauth configuration.
        email_backend: The active email backend.
    """
    token = generate_token()
    expires_at = token_expiry(EMAIL_VERIFICATION_EXPIRE_HOURS)

    await adapter.create_verification_token(
        user_id=user_id,
        token=token,
        expires_at=expires_at,
    )

    verify_url = f"{config.frontend_url}/auth/email/verify/{token}"
    subject = "Verify your email address"
    html_body = f"""
    <html>
    <body>
        <h2>Verify your email address</h2>
        <p>Click the link below to verify your email address. This link expires in
        {EMAIL_VERIFICATION_EXPIRE_HOURS} hours.</p>
        <p><a href="{verify_url}">{verify_url}</a></p>
        <p>If you did not create an account, you can safely ignore this email.</p>
    </body>
    </html>
    """
    text_body = (
        f"Verify your email address by visiting:\n{verify_url}\n\n"
        f"This link expires in {EMAIL_VERIFICATION_EXPIRE_HOURS} hours."
    )

    await email_backend.send_email(email, subject, html_body, text_body)


async def verify_email_token(
    token: str,
    adapter: AbstractUserAdapter,
) -> None:
    """
    Validate an email verification token and mark the user as verified.

    Args:
        token: The opaque token string from the verification link.
        adapter: The database adapter.

    Raises:
        TokenInvalidError: If the token does not exist or has already been used.
        TokenExpiredError: If the token has passed its expiry time.
    """
    from pyallauth.core.tokens import is_token_expired

    record = await adapter.get_verification_token(token)
    if record is None or record.is_used:
        raise TokenInvalidError("Verification token is invalid or has already been used.")

    if is_token_expired(record.expires_at):
        raise TokenExpiredError("Verification token has expired.")

    # Mark token as used before updating the user — if the user update fails,
    # the token is at least consumed to prevent replay on retry.
    await adapter.mark_verification_token_used(record.id)
    await adapter.update_user(record.user_id, is_verified=True)


async def send_password_reset_email(
    email: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    email_backend: AbstractEmailBackend,
) -> None:
    """
    Initiate the password reset flow for the given email address.

    This function is intentionally silent if the email is not registered —
    it always returns successfully to prevent user enumeration. The caller
    can log internally, but the API response must be identical regardless of
    whether the email matched an account.

    Args:
        email: The email address to send the reset link to.
        adapter: The database adapter.
        config: pyallauth configuration.
        email_backend: The active email backend.
    """
    user = await adapter.get_user_by_email(email)
    if user is None:
        # Silently return — do not reveal whether the email is registered.
        return

    token = generate_token()
    expires_at = token_expiry(PASSWORD_RESET_EXPIRE_HOURS)

    await adapter.create_password_reset_token(
        user_id=user.id,
        token=token,
        expires_at=expires_at,
    )

    reset_url = f"{config.frontend_url}/auth/password/reset/{token}"
    subject = "Reset your password"
    html_body = f"""
    <html>
    <body>
        <h2>Reset your password</h2>
        <p>Click the link below to set a new password. This link expires in
        {PASSWORD_RESET_EXPIRE_HOURS} hour(s).</p>
        <p><a href="{reset_url}">{reset_url}</a></p>
        <p>If you did not request a password reset, you can safely ignore this email.</p>
    </body>
    </html>
    """
    text_body = (
        f"Reset your password by visiting:\n{reset_url}\n\n"
        f"This link expires in {PASSWORD_RESET_EXPIRE_HOURS} hour(s)."
    )

    await email_backend.send_email(email, subject, html_body, text_body)


async def reset_password_confirm(
    token: str,
    new_password: str,
    adapter: AbstractUserAdapter,
) -> None:
    """
    Complete the password reset flow by setting a new password.

    Args:
        token: The opaque token from the reset email link.
        new_password: The plain-text new password (already validated by schema).
        adapter: The database adapter.

    Raises:
        TokenInvalidError: If the token does not exist or has already been used.
        TokenExpiredError: If the token has passed its expiry time.
    """
    from pyallauth.core.security import hash_password
    from pyallauth.core.tokens import is_token_expired

    record = await adapter.get_password_reset_token(token)
    if record is None or record.is_used:
        raise TokenInvalidError("Reset token is invalid or has already been used.")

    if is_token_expired(record.expires_at):
        raise TokenExpiredError("Reset token has expired.")

    new_hash = hash_password(new_password)

    await adapter.mark_password_reset_token_used(record.id)
    await adapter.update_user(record.user_id, hashed_password=new_hash)
