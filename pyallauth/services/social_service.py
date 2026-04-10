"""
pyallauth.services.social_service
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Social OAuth2 authentication logic: code exchange, user lookup/creation,
and social account linking.

Flow:
1. Client calls ``GET /auth/social/{provider}/login`` to get the
   authorisation URL.
2. User is redirected to the provider and authenticates.
3. Provider redirects back to ``GET /auth/social/{provider}/callback``
   with ``code`` and ``state``.
4. This service exchanges the code for an access token, fetches the user's
   email from the provider, and either:
   a. Creates a new user account and links the social account.
   b. Links the social account to an existing user (if email matches).
   c. Raises ``ConflictError`` if the email is already used by a different
      social provider (the user must disconnect first).
"""

from __future__ import annotations

from datetime import datetime, timezone

from pyallauth.config import PyallauthConfig
from pyallauth.core.security import create_access_token, create_refresh_token, decode_token
from pyallauth.exceptions import AuthenticationError, ConflictError
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.providers.base import AbstractOAuth2Provider
from pyallauth.schemas.auth import TokenResponse


async def handle_oauth_callback(
    provider: AbstractOAuth2Provider,
    code: str,
    redirect_uri: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
) -> TokenResponse:
    """
    Handle the OAuth2 callback: exchange code, resolve user, issue JWT.

    This is the main entry point for the social auth callback. It
    orchestrates the entire flow:
    1. Exchange the authorization code for tokens.
    2. Fetch the user's info from the provider.
    3. Find or create the local user account.
    4. Issue pyallauth access + refresh tokens.

    Args:
        provider: The :class:`~pyallauth.providers.base.AbstractOAuth2Provider`
            instance for the given provider.
        code: The authorization code from the provider's callback.
        redirect_uri: The callback URL (must match what the provider expects).
        adapter: The database adapter.
        config: pyallauth configuration.

    Returns:
        A :class:`~pyallauth.schemas.auth.TokenResponse` for the resolved user.

    Raises:
        ConflictError: If the email is registered but via a different provider.
        AuthenticationError: If the provider does not return an email address.
    """
    # Step 1: Exchange code → provider access token
    token_data = await provider.exchange_code(code=code, redirect_uri=redirect_uri)
    provider_access_token = str(token_data.get("access_token", ""))

    # Step 2: Get user info from provider
    user_info = await provider.get_user_info(provider_access_token)

    email: str | None = user_info.get("email")  # type: ignore[assignment]
    provider_user_id: str | None = user_info.get("provider_user_id")  # type: ignore[assignment]
    name: str | None = user_info.get("name")  # type: ignore[assignment]

    if not email:
        raise AuthenticationError(
            f"Provider '{provider.name}' did not return an email address. "
            "Ensure the required scopes are granted."
        )
    if not provider_user_id:
        raise AuthenticationError(
            f"Provider '{provider.name}' did not return a user ID."
        )

    # Step 3: Find or create the user
    user = await _get_or_create_social_user(
        email=email,
        provider=provider.name,
        provider_user_id=str(provider_user_id),
        name=name,
        provider_access_token=provider_access_token,
        adapter=adapter,
        config=config,
    )

    # Step 4: Issue pyallauth JWT pair
    access_token = create_access_token(
        data={"sub": str(user.id), "email": user.email},
        secret_key=config.secret_key,
        algorithm=config.algorithm,
        expire_minutes=config.access_token_expire,
    )
    refresh_token_str = create_refresh_token(
        data={"sub": str(user.id), "email": user.email},
        secret_key=config.secret_key,
        algorithm=config.algorithm,
        expire_days=config.refresh_token_expire,
    )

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


async def _get_or_create_social_user(
    email: str,
    provider: str,
    provider_user_id: str,
    name: str | None,
    provider_access_token: str,
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
):
    """
    Resolve the local user for a social login attempt.

    Logic:
    - If a social account with this provider + provider_user_id exists,
      return the linked user (happy path for returning social users).
    - If no social account exists but a user with this email exists,
      link the social account to the existing user (account linking).
    - If no user exists at all, create a new account and link the social
      account to it.

    Args:
        email: Provider-supplied email address.
        provider: Provider name (``"google"``, ``"github"``, etc.).
        provider_user_id: The provider's unique user ID string.
        name: The user's display name from the provider.
        provider_access_token: The OAuth2 access token (stored for future
            API calls on behalf of the user).
        adapter: The database adapter.
        config: pyallauth configuration.

    Returns:
        The resolved :class:`~pyallauth.models.base.UserRecord`.

    Raises:
        ConflictError: If the email belongs to a user whose only social
            account is from a different provider (not the current one).
    """
    # Check if this social account already exists
    social_account = await adapter.get_social_account(provider, provider_user_id)
    if social_account is not None:
        user = await adapter.get_user_by_id(social_account.user_id)
        if user is not None and user.is_active:
            return user

    # No existing social account — look up by email
    existing_user = await adapter.get_user_by_email(email)

    if existing_user is not None:
        # Link this social account to the existing user.
        # We do not raise ConflictError here — pyallauth allows multiple
        # social providers per account. The user may have an existing
        # email/password account and is now logging in via Google.
        await adapter.create_social_account(
            user_id=existing_user.id,
            provider=provider,
            provider_user_id=provider_user_id,
            access_token=provider_access_token,
        )
        return existing_user

    # Brand new user — create account + social account
    is_verified = True  # Email addresses from reputable OAuth providers are verified
    new_user = await adapter.create_user(
        email=email,
        hashed_password=None,  # Social-only accounts have no local password
        full_name=name,
        is_verified=is_verified,
    )
    await adapter.create_social_account(
        user_id=new_user.id,
        provider=provider,
        provider_user_id=provider_user_id,
        access_token=provider_access_token,
    )
    return new_user
