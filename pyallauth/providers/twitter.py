"""
pyallauth.providers.twitter
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Twitter/X OAuth2 (v2) provider implementation.

Setup:
  1. Go to https://developer.twitter.com/en/portal/
  2. Create a Project and App.
  3. Enable OAuth 2.0 under "User authentication settings".
  4. Set Type of App to "Web App".
  5. Add your callback URL to "Callback URI / Redirect URL".
  6. Enable "Request email from users" under permissions.
  7. Set ``PYALLAUTH_TWITTER_CLIENT_ID`` and ``PYALLAUTH_TWITTER_CLIENT_SECRET``.

Note: Twitter OAuth2 requires PKCE (Proof Key for Code Exchange) for
confidential clients. This implementation uses the ``code_challenge_method``
parameter. The ``code_verifier`` must be generated per-request and stored
in the session alongside the ``state`` parameter.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import urlencode

import httpx

from pyallauth.providers.base import AbstractOAuth2Provider


class TwitterProvider(AbstractOAuth2Provider):
    """
    Twitter/X OAuth2 v2 provider with PKCE support.

    Scopes requested:
    - ``tweet.read`` — read tweet data (required baseline scope).
    - ``users.read`` — read user profile data.
    - ``offline.access`` — request refresh tokens.

    Note: The ``email`` scope must be enabled in the Twitter Developer Portal
    under "User authentication settings" → "Request email from users".
    """

    name = "twitter"
    authorization_url = "https://twitter.com/i/oauth2/authorize"
    token_url = "https://api.twitter.com/2/oauth2/token"
    userinfo_url = "https://api.twitter.com/2/users/me"
    scopes = ["tweet.read", "users.read", "offline.access"]

    @staticmethod
    def generate_pkce_pair() -> tuple[str, str]:
        """
        Generate a PKCE ``code_verifier`` and ``code_challenge`` pair.

        Twitter's OAuth2 implementation requires PKCE for all public clients.
        The ``code_verifier`` must be stored server-side (e.g. in the
        session) and passed to :meth:`exchange_code`.

        Returns:
            A tuple of ``(code_verifier, code_challenge)``.
        """
        # 32 random bytes → URL-safe base64 string
        code_verifier = secrets.token_urlsafe(32)
        # SHA-256 hash of the verifier, base64url-encoded (no padding)
        digest = hashlib.sha256(code_verifier.encode()).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        return code_verifier, code_challenge

    def get_authorization_url(
        self,
        redirect_uri: str,
        state: str,
        code_challenge: str | None = None,
    ) -> str:  # type: ignore[override]
        """
        Build the Twitter OAuth2 authorisation URL with PKCE parameters.

        Args:
            redirect_uri: The registered callback URL.
            state: CSRF-prevention state token.
            code_challenge: The PKCE code challenge. Generate via
                :meth:`generate_pkce_pair`. If omitted, PKCE is skipped
                (not recommended for production).

        Returns:
            The full Twitter OAuth2 authorisation URL.
        """
        params = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(self.scopes),
            "response_type": "code",
            "state": state,
        }
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"

        return f"{self.authorization_url}?{urlencode(params)}"

    async def exchange_code(
        self,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
    ) -> dict[str, object]:  # type: ignore[override]
        """
        Exchange the authorisation code for Twitter access + refresh tokens.

        Args:
            code: The authorisation code from Twitter's callback.
            redirect_uri: The registered callback URL.
            code_verifier: The PKCE verifier matching the challenge used in
                :meth:`get_authorization_url`. Required if PKCE was used.

        Returns:
            Twitter's token response as a JSON dictionary.

        Raises:
            httpx.HTTPStatusError: If Twitter returns a non-2xx response.
        """
        # Twitter uses HTTP Basic Auth for client authentication
        credentials = base64.b64encode(
            f"{self.client_id}:{self.client_secret}".encode()
        ).decode()

        data: dict[str, str] = {
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
        }
        if code_verifier:
            data["code_verifier"] = code_verifier

        async with httpx.AsyncClient() as client:
            response = await client.post(
                self.token_url,
                data=data,
                headers={
                    "Authorization": f"Basic {credentials}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            response.raise_for_status()
            return response.json()

    async def get_user_info(self, access_token: str) -> dict[str, object]:
        """
        Fetch the user's profile from the Twitter v2 API.

        Args:
            access_token: A valid Twitter OAuth2 access token.

        Returns:
            Normalised dict with ``email``, ``provider_user_id``, ``name``.

        Raises:
            httpx.HTTPStatusError: If the request fails.
        """
        async with httpx.AsyncClient() as client:
            response = await client.get(
                self.userinfo_url,
                params={"user.fields": "id,name,username,email"},
                headers={"Authorization": f"Bearer {access_token}"},
            )
            response.raise_for_status()
            data = response.json().get("data", {})

        return {
            # Twitter may not provide email even with permission granted.
            # The field is only present if the user has verified their email
            # AND the developer app has the permission approved.
            "email": data.get("email"),
            "provider_user_id": data.get("id"),
            "name": data.get("name"),
        }
