"""
pyallauth.providers.facebook
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Facebook OAuth2 provider implementation.

Setup:
  1. Go to https://developers.facebook.com/
  2. Create a new app ("Consumer" type).
  3. Add "Facebook Login" product.
  4. Under "Valid OAuth Redirect URIs", add your callback URL.
  5. Set ``PYALLAUTH_FACEBOOK_CLIENT_ID`` (App ID) and
     ``PYALLAUTH_FACEBOOK_CLIENT_SECRET`` (App Secret).

Note: Facebook requires the ``email`` permission to be explicitly granted
by the user and approved by Facebook's App Review for production apps.
"""

from __future__ import annotations

import httpx

from pyallauth.providers.base import AbstractOAuth2Provider


class FacebookProvider(AbstractOAuth2Provider):
    """
    Facebook OAuth2 provider.

    Scopes requested:
    - ``email`` — access to the user's email address.
    - ``public_profile`` — access to name, profile picture, etc.
    """

    name = "facebook"
    authorization_url = "https://www.facebook.com/v19.0/dialog/oauth"
    token_url = "https://graph.facebook.com/v19.0/oauth/access_token"
    # We request specific fields to avoid fetching unnecessary data.
    userinfo_url = "https://graph.facebook.com/me"
    scopes = ["email", "public_profile"]

    async def exchange_code(
        self, code: str, redirect_uri: str
    ) -> dict[str, object]:
        """
        Exchange the authorisation code for a Facebook access token.

        Args:
            code: The authorisation code from Facebook's callback.
            redirect_uri: The registered callback URL.

        Returns:
            Facebook's token response as a JSON dictionary.

        Raises:
            httpx.HTTPStatusError: If Facebook returns a non-2xx response.
        """
        async with httpx.AsyncClient() as client:
            response = await client.get(
                self.token_url,
                params={
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "redirect_uri": redirect_uri,
                    "code": code,
                },
            )
            response.raise_for_status()
            return response.json()

    async def get_user_info(self, access_token: str) -> dict[str, object]:
        """
        Fetch the user's profile from the Facebook Graph API.

        Args:
            access_token: A valid Facebook OAuth2 access token.

        Returns:
            Normalised dict with ``email``, ``provider_user_id``, ``name``.

        Raises:
            httpx.HTTPStatusError: If the request fails.
        """
        async with httpx.AsyncClient() as client:
            response = await client.get(
                self.userinfo_url,
                params={
                    "fields": "id,name,email",
                    "access_token": access_token,
                },
            )
            response.raise_for_status()
            data = response.json()

        return {
            "email": data.get("email"),
            "provider_user_id": data.get("id"),
            "name": data.get("name"),
        }
