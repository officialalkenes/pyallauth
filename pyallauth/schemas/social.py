"""
pyallauth.schemas.social
~~~~~~~~~~~~~~~~~~~~~~~~

Pydantic v2 schemas for social OAuth2 authentication endpoints.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class OAuthRedirectResponse(BaseModel):
    """
    Response body for ``GET /auth/social/{provider}/login``.

    The client should redirect the user's browser to ``authorization_url``.

    Attributes:
        authorization_url: The full OAuth2 authorization URL, including the
            ``state`` and ``redirect_uri`` query parameters.
        state: The CSRF-prevention state value. The client must store this
            (e.g. in a session or cookie) and verify it matches the value
            returned in the callback.
    """

    authorization_url: str
    state: str


class OAuthCallbackRequest(BaseModel):
    """
    Query parameters for ``GET /auth/social/{provider}/callback``.

    These are populated by the OAuth2 provider's redirect.

    Attributes:
        code: The authorization code returned by the provider.
        state: The state value to verify against CSRF.
    """

    code: str
    state: str


class SocialAccountOut(BaseModel):
    """
    Public representation of a linked social account.

    Returned by ``GET /auth/social/accounts``.

    Attributes:
        id: The social account's primary key.
        provider: Provider name (``"google"``, ``"github"``, etc.).
        created_at: When this social account was linked.
    """

    model_config = ConfigDict(from_attributes=True)

    id: int | str
    provider: str
    created_at: datetime
