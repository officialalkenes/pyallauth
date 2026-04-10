"""
pyallauth.core.tokens
~~~~~~~~~~~~~~~~~~~~~

Opaque single-use token generation for email verification and password reset
flows. These tokens are deliberately *not* JWTs:

- They are stored in the database so they can be explicitly invalidated.
- Their expiry is checked server-side (DB column) rather than encoded in
  the token, which means support staff can revoke a token by deleting its
  DB row.
- They are ``secrets.token_urlsafe`` strings — cryptographically random,
  URL-safe, and shorter than a UUID.

Expiry constants are defined here as defaults; callers can override them.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone


# Default token lifetimes. These are conservative defaults aligned with
# common industry practice:
#   - Email verification: 24 hours (user may check email the next morning)
#   - Password reset: 1 hour (short window to limit exposure if email is
#     compromised)
EMAIL_VERIFICATION_EXPIRE_HOURS: int = 24
PASSWORD_RESET_EXPIRE_HOURS: int = 1

# 32 bytes = 256 bits of entropy — well above OWASP minimum for session
# tokens (128 bits). URL-safe base64 encoding makes it path-safe.
_TOKEN_BYTES: int = 32


def generate_token() -> str:
    """
    Generate a cryptographically secure, URL-safe opaque token.

    The token is suitable for use in email verification links and password
    reset links. It is not a JWT — it carries no claims and must be looked
    up in the database to be meaningful.

    Returns:
        A 43-character URL-safe base64 string (32 random bytes encoded).

    Example::

        token = generate_token()
        # → "3d8f2a1c9b5e7f4a6d0c8b2e1f9a7d5c3b1e8f2a"
    """
    return secrets.token_urlsafe(_TOKEN_BYTES)


def token_expiry(hours: int) -> datetime:
    """
    Compute the absolute expiry timestamp for a token created right now.

    The timestamp is always timezone-aware (UTC) so it can be safely stored
    in and compared against database columns that also use UTC.

    Args:
        hours: Token lifetime in hours.

    Returns:
        A UTC-aware :class:`~datetime.datetime` representing when the token
        expires.
    """
    return datetime.now(timezone.utc) + timedelta(hours=hours)


def is_token_expired(expires_at: datetime) -> bool:
    """
    Check whether a stored token has passed its expiry.

    Handles both timezone-aware and naive datetimes. If ``expires_at`` is
    naive it is assumed to be UTC — the standard assumption for database
    columns that don't store timezone information.

    Args:
        expires_at: The expiry timestamp stored alongside the token in the
            database.

    Returns:
        ``True`` if the token has expired, ``False`` if it is still valid.
    """
    now = datetime.now(timezone.utc)

    # Some databases (SQLite in particular) return naive datetimes.
    # Treat them as UTC to avoid a TypeError on comparison.
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    return now > expires_at
