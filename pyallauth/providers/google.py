"""
pyallauth.providers.google
~~~~~~~~~~~~~~~~~~~~~~~~~~

Google OAuth2 provider implementation.

Setup:
  1. Go to https://console.cloud.google.com/
  2. Create a project and enable the "Google+ API" or "People API".
  3. Under "Credentials", create an OAuth 2.0 Client ID.
  4. Add your callback URL to "Authorised redirect URIs".
  5. Set ``PYALLAUTH_GOOGLE_CLIENT_ID`` and ``PYALLAUTH_GOOGLE_CLIENT_SECRET``.
"""

from __future__ import annotations

import httpx

from pyallauth.providers.base import AbstractOAuth2Provider


class GoogleProvider(AbstractOAuth2Provider):
    """
    Google OAuth2 provider.

    Scopes requested:
    - ``openid`` — required for OpenID Connect.
    - ``email`` — access to the user's email address.
    - ``profile`` — access to the user's name and profile picture.
    """

    name = "google"
    authorization_url = "https://accounts.google.com/o/oauth2/v2/auth"
    token_url = "https://oauth2.googleapis.com/token"
    userinfo_url = "https://www.googleapis.com/oauth2/v3/userinfo"
    scopes = ["openid", "email", "profile"]

    def get_authorization_url(self, redirect_uri: str, state: str) -> str:
        """
        Build the Google authorisation URL with the ``access_type=offline``
        parameter to request a refresh token alongside the access token.

        Args:
            redirect_uri: The registered callback URL.
            state: CSRF-prevention state token.

        Returns:
            The full Google OAuth2 authorisation URL.
        """
        from urllib.parse import urlencode

        params = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(self.scopes),
            "response_type": "code",
            "state": state,
            # Request a refresh token so we can refresh the access token
            # if we need to make Google API calls on behalf of the user.
            "access_type": "offline",
            "prompt": "select_account",
        }
        return f"{self.authorization_url}?{urlencode(params)}"

    async def exchange_code(
        self, code: str, redirect_uri: str
    ) -> dict[str, object]:
        """
        Exchange the authorisation code for Google access + refresh tokens.

        Args:
            code: The authorisation code from Google's callback.
            redirect_uri: The same redirect URI used in the authorisation request.

        Returns:
            Google's token response dictionary.

        Raises:
            httpx.HTTPStatusError: If Google returns a non-2xx response.
        """
        async with httpx.AsyncClient() as client:
            response = await client.post(
                self.token_url,
                data={
                    "code": code,
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "redirect_uri": redirect_uri,
                    "grant_type": "authorization_code",
                },
            )
            response.raise_for_status()
            return response.json()

    async def get_user_info(self, access_token: str) -> dict[str, object]:
        """
        Fetch the user's profile from Google's userinfo endpoint.

        Args:
            access_token: A valid Google OAuth2 access token.

        Returns:
            Normalised dict with ``email``, ``provider_user_id``, ``name``.

        Raises:
            httpx.HTTPStatusError: If the request fails.
        """
        async with httpx.AsyncClient() as client:
            response = await client.get(
                self.userinfo_url,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            response.raise_for_status()
            data = response.json()

        return {
            "email": data.get("email"),
            # Google's unique user ID is in the ``sub`` claim.
            "provider_user_id": data.get("sub"),
            "name": data.get("name"),
        }
