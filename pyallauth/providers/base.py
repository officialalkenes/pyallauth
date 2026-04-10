"""
pyallauth.providers.base
~~~~~~~~~~~~~~~~~~~~~~~~

Abstract OAuth2 provider interface. Every social provider (Google, GitHub,
Facebook, Twitter/X) implements this contract so the social service can
call them interchangeably.

Adding a new provider
---------------------
1. Create ``pyallauth/providers/yourprovider.py``.
2. Subclass :class:`AbstractOAuth2Provider`.
3. Fill in the class attributes and implement the three abstract methods.
4. Register the provider in the :class:`~pyallauth.PyAllAuth` initialiser.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from urllib.parse import urlencode


class AbstractOAuth2Provider(ABC):
    """
    Abstract base class for OAuth2 social authentication providers.

    Subclasses must define the class attributes (``name``,
    ``authorization_url``, ``token_url``, ``userinfo_url``, ``scopes``)
    and implement the three abstract async methods.

    Class attributes:
        name: Machine-readable provider name (e.g. ``"google"``).
            Must match the value used in ``config.social_providers``.
        authorization_url: The provider's OAuth2 authorisation endpoint.
        token_url: The provider's token exchange endpoint.
        userinfo_url: The endpoint that returns the authenticated user's
            profile information.
        scopes: List of OAuth2 scopes to request. Must include at minimum
            whatever scope returns the user's email address.
    """

    name: str
    authorization_url: str
    token_url: str
    userinfo_url: str
    scopes: list[str]

    def __init__(self, client_id: str, client_secret: str) -> None:
        """
        Args:
            client_id: The OAuth2 client/app ID from the provider dashboard.
            client_secret: The OAuth2 client secret from the provider dashboard.
        """
        self.client_id = client_id
        self.client_secret = client_secret

    def get_authorization_url(self, redirect_uri: str, state: str) -> str:
        """
        Build the full OAuth2 authorisation URL to redirect the user to.

        The ``state`` parameter is a CSRF prevention token that the client
        stores locally and verifies when the provider calls back.

        Args:
            redirect_uri: The callback URL registered with the provider.
                Must match exactly what was configured in the provider's
                dashboard.
            state: An opaque, unguessable string generated per-request.

        Returns:
            The full authorisation URL including all required query parameters.
        """
        params = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(self.scopes),
            "response_type": "code",
            "state": state,
        }
        return f"{self.authorization_url}?{urlencode(params)}"

    @abstractmethod
    async def exchange_code(
        self,
        code: str,
        redirect_uri: str,
    ) -> dict[str, object]:
        """
        Exchange an authorisation code for an access token.

        Called during the OAuth2 callback after the provider redirects back
        to our application with a ``code`` query parameter.

        Args:
            code: The authorisation code from the provider.
            redirect_uri: Must match the same URI used in
                :meth:`get_authorization_url`.

        Returns:
            The provider's token response as a dictionary. Typically contains
            ``access_token``, ``token_type``, and optionally ``refresh_token``
            and ``expires_in``.

        Raises:
            httpx.HTTPStatusError: If the provider returns a non-2xx status.
        """

    @abstractmethod
    async def get_user_info(self, access_token: str) -> dict[str, object]:
        """
        Fetch the authenticated user's profile from the provider.

        Args:
            access_token: The OAuth2 access token obtained from
                :meth:`exchange_code`.

        Returns:
            A normalised dictionary with at least these keys:

            - ``"email"`` (str): The user's email address.
            - ``"provider_user_id"`` (str): The provider's unique user ID.
            - ``"name"`` (str | None): The user's display name, if available.

        Raises:
            httpx.HTTPStatusError: If the provider returns a non-2xx status.
        """
