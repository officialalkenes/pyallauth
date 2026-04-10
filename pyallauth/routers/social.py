"""
pyallauth.routers.social
~~~~~~~~~~~~~~~~~~~~~~~~

FastAPI router for social OAuth2 endpoints:

  GET    /social/{provider}/login     — get OAuth2 authorisation URL
  GET    /social/{provider}/callback  — handle callback, return JWT
  GET    /social/accounts             — list connected social accounts
  DELETE /social/accounts/{id}        — disconnect a social account
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from pyallauth.config import PyallauthConfig
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.providers.base import AbstractOAuth2Provider
from pyallauth.schemas.auth import TokenResponse, UserOut
from pyallauth.schemas.social import OAuthRedirectResponse, SocialAccountOut
from pyallauth.services import social_service
from pyallauth.core.tokens import generate_token
from pyallauth.exceptions import NotFoundError, ProviderNotConfiguredError


def _make_router(
    adapter: AbstractUserAdapter,
    config: PyallauthConfig,
    providers: dict[str, AbstractOAuth2Provider],
    get_current_user,
    base_url: str,
) -> APIRouter:
    """
    Build the social auth router.

    Args:
        adapter: The database adapter instance.
        config: The pyallauth configuration.
        providers: Dict mapping provider name to provider instance.
        get_current_user: FastAPI dependency that returns the current user.
        base_url: The API's base URL — used to build the ``redirect_uri``
            for OAuth callbacks.

    Returns:
        A configured :class:`~fastapi.APIRouter`.
    """
    from fastapi import Depends

    r = APIRouter(tags=["Social Authentication"])

    def _get_provider(provider_name: str) -> AbstractOAuth2Provider:
        """Retrieve a configured provider or raise 501."""
        p = providers.get(provider_name.lower())
        if p is None:
            raise ProviderNotConfiguredError(provider_name)
        return p

    def _redirect_uri(provider_name: str) -> str:
        """Build the callback URL for the given provider."""
        return f"{base_url}/social/{provider_name}/callback"

    @r.get(
        "/social/{provider}/login",
        response_model=OAuthRedirectResponse,
        summary="Get OAuth2 authorisation URL",
        description=(
            "Returns the provider's authorisation URL. "
            "Redirect the user's browser to ``authorization_url``. "
            "Store ``state`` client-side for CSRF verification."
        ),
    )
    async def social_login(provider: str) -> OAuthRedirectResponse:
        """Social login initiation endpoint."""
        p = _get_provider(provider)
        state = generate_token()  # Opaque CSRF token — store in session
        url = p.get_authorization_url(
            redirect_uri=_redirect_uri(provider),
            state=state,
        )
        return OAuthRedirectResponse(authorization_url=url, state=state)

    @r.get(
        "/social/{provider}/callback",
        response_model=TokenResponse,
        summary="Handle OAuth2 callback",
        description=(
            "Processes the OAuth2 callback from the provider. "
            "Exchanges the code for tokens, resolves or creates the user, "
            "and returns a pyallauth JWT pair."
        ),
    )
    async def social_callback(
        provider: str,
        code: str = Query(..., description="Authorization code from the provider"),
        state: str = Query(..., description="State parameter for CSRF verification"),
    ) -> TokenResponse:
        """Social callback endpoint."""
        p = _get_provider(provider)
        # Note: state verification should be done against a session-stored
        # value. In a stateless API, pass state from the client or use
        # a signed cookie. This endpoint receives both code and state but
        # leaves cross-request state verification to the integrator.
        return await social_service.handle_oauth_callback(
            provider=p,
            code=code,
            redirect_uri=_redirect_uri(provider),
            adapter=adapter,
            config=config,
        )

    @r.get(
        "/social/accounts",
        response_model=list[SocialAccountOut],
        summary="List connected social accounts",
        description="Returns all social accounts linked to the authenticated user.",
    )
    async def list_social_accounts(
        current_user: UserOut = Depends(get_current_user),
    ) -> list[SocialAccountOut]:
        """List social accounts endpoint."""
        accounts = await adapter.get_social_accounts_for_user(current_user.id)
        return [SocialAccountOut.model_validate(a) for a in accounts]

    @r.delete(
        "/social/accounts/{account_id}",
        response_model=dict,
        status_code=status.HTTP_200_OK,
        summary="Disconnect a social account",
        description=(
            "Removes the link between the authenticated user and the specified "
            "social account. The user must have either another social account "
            "or a local password to retain login access."
        ),
    )
    async def disconnect_social_account(
        account_id: int,
        current_user: UserOut = Depends(get_current_user),
    ) -> dict:
        """Disconnect social account endpoint."""
        # Fetch the account to verify it belongs to the current user
        accounts = await adapter.get_social_accounts_for_user(current_user.id)
        if not any(a.id == account_id for a in accounts):
            raise NotFoundError("Social account not found or does not belong to you.")

        await adapter.delete_social_account(account_id)
        return {"message": "Social account disconnected."}

    return r
