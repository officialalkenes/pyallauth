"""
pyallauth.core.security
~~~~~~~~~~~~~~~~~~~~~~~

Cryptographic primitives for pyallauth: JWT creation/verification and
password hashing/verification.

This module is the single place where all cryptographic operations live.
Services call these helpers; they never interact with ``bcrypt`` or
``python-jose`` directly. This makes it easy to swap implementations
(e.g. moving from bcrypt to argon2) without touching service code.

Security notes:
- Passwords are hashed directly with the ``bcrypt`` package. We use
  ``bcrypt`` directly rather than ``passlib`` because passlib is no longer
  actively maintained and is incompatible with ``bcrypt >= 4.0``.
- JWT payloads include a ``type`` claim (``"access"`` or ``"refresh"``) so
  that the verifier can reject a refresh token used where an access token
  is expected.
- All sensitive string comparisons use :func:`hmac.compare_digest` to
  prevent timing-based side-channel attacks.
"""

from __future__ import annotations

import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
from jose import JWTError, jwt

from pyallauth.exceptions import TokenExpiredError, TokenInvalidError

# --------------------------------------------------------------------------- #
# Password hashing                                                             #
# --------------------------------------------------------------------------- #

# bcrypt work factor (cost). 12 is the commonly recommended minimum for
# 2024+ hardware — balances security vs. login latency (~300ms on modern CPU).
_BCRYPT_ROUNDS: int = 12


def hash_password(plain_password: str) -> str:
    """
    Hash a plain-text password using bcrypt.

    Args:
        plain_password: The raw password string from user input.

    Returns:
        A bcrypt hash string safe to store in the database.
    """
    # bcrypt requires bytes. We encode to UTF-8 then decode the hash back
    # to a str for storage in the database VARCHAR column.
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS))
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plain-text password against a stored bcrypt hash.

    ``bcrypt.checkpw`` uses constant-time comparison internally, so
    it is safe against timing attacks.

    Args:
        plain_password: The raw password string to verify.
        hashed_password: The bcrypt hash stored in the database.

    Returns:
        ``True`` if the password matches the hash, ``False`` otherwise.
    """
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except Exception:
        # Malformed hash — treat as non-match rather than raising.
        return False


def needs_rehash(hashed_password: str) -> bool:
    """
    Check whether a stored password hash was created with outdated parameters.

    Call this after a successful :func:`verify_password` and rehash if
    ``True`` to transparently upgrade cost factors without a data migration.

    Args:
        hashed_password: The bcrypt hash currently stored in the database.

    Returns:
        ``True`` if the hash should be rehashed (e.g. lower cost factor).
    """
    try:
        return bcrypt.checkpw(b"", hashed_password.encode()) or (
            bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)[7:9] !=
            hashed_password.encode()[7:9]
        )
    except Exception:
        return True


# --------------------------------------------------------------------------- #
# JWT helpers                                                                  #
# --------------------------------------------------------------------------- #


def create_access_token(
    data: dict[str, Any],
    secret_key: str,
    algorithm: str,
    expire_minutes: int,
) -> str:
    """
    Create a signed JWT access token.

    The payload is enriched with:
    - ``exp``: expiry timestamp (UTC)
    - ``iat``: issued-at timestamp (UTC)
    - ``type``: fixed string ``"access"`` to prevent token type confusion

    Args:
        data: Arbitrary claims to embed in the token. Must include ``"sub"``
            (the user identifier — typically the email address or user ID).
        secret_key: The HMAC secret used to sign the token.
        algorithm: JWT signing algorithm (e.g. ``"HS256"``).
        expire_minutes: Token lifetime in minutes.

    Returns:
        A URL-safe JWT string.
    """
    now = datetime.now(timezone.utc)
    payload = {
        **data,
        "iat": now,
        "exp": now + timedelta(minutes=expire_minutes),
        "type": "access",
    }
    return jwt.encode(payload, secret_key, algorithm=algorithm)


def create_refresh_token(
    data: dict[str, Any],
    secret_key: str,
    algorithm: str,
    expire_days: int,
) -> str:
    """
    Create a signed JWT refresh token.

    Identical to :func:`create_access_token` but with a longer expiry and
    ``"type": "refresh"`` in the payload to prevent a refresh token from
    being accepted where an access token is required.

    Args:
        data: Arbitrary claims. Must include ``"sub"``.
        secret_key: The HMAC secret used to sign the token.
        algorithm: JWT signing algorithm.
        expire_days: Token lifetime in days.

    Returns:
        A URL-safe JWT string.
    """
    now = datetime.now(timezone.utc)
    payload = {
        **data,
        "iat": now,
        "exp": now + timedelta(days=expire_days),
        "type": "refresh",
        # jti (JWT ID) makes each refresh token unique even when issued
        # within the same second, preventing identical tokens during token
        # rotation in fast test suites.
        "jti": secrets.token_hex(16),
    }
    return jwt.encode(payload, secret_key, algorithm=algorithm)


def decode_token(
    token: str,
    secret_key: str,
    algorithm: str,
    expected_type: str,
) -> dict[str, Any]:
    """
    Decode and verify a JWT, returning its payload.

    Verifies the signature, expiry, and ``type`` claim in one call.
    All failure modes raise typed pyallauth exceptions so that callers
    never need to import ``jose`` directly.

    Args:
        token: The raw JWT string.
        secret_key: The HMAC secret to verify the signature.
        algorithm: JWT signing algorithm.
        expected_type: The required ``type`` claim value (``"access"`` or
            ``"refresh"``). Prevents a refresh token from being accepted
            as an access token and vice versa.

    Returns:
        The decoded JWT payload as a dictionary.

    Raises:
        TokenExpiredError: If the token's ``exp`` claim is in the past.
        TokenInvalidError: If the token is malformed, has an invalid
            signature, or carries an unexpected ``type`` claim.
    """
    try:
        payload: dict[str, Any] = jwt.decode(
            token, secret_key, algorithms=[algorithm]
        )
    except JWTError as exc:
        # python-jose raises a single JWTError for both expired and invalid
        # tokens. We inspect the message to distinguish them so callers
        # receive the most accurate error type.
        if "expired" in str(exc).lower():
            raise TokenExpiredError() from exc
        raise TokenInvalidError() from exc

    # Guard against token type confusion attacks (e.g. using a refresh
    # token to authenticate as a user in place of an access token).
    token_type: str | None = payload.get("type")
    if not hmac.compare_digest(token_type or "", expected_type):
        raise TokenInvalidError(
            f"Expected token type '{expected_type}', got '{token_type}'."
        )

    return payload
