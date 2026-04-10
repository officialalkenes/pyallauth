"""
pyallauth.providers.github
~~~~~~~~~~~~~~~~~~~~~~~~~~

GitHub OAuth2 provider implementation.

Setup:
  1. Go to https://github.com/settings/developers
  2. Click "New OAuth App".
  3. Set the "Authorization callback URL" to your callback endpoint.
  4. Set ``PYALLAUTH_GITHUB_CLIENT_ID`` and ``PYALLAUTH_GITHUB_CLIENT_SECRET``.

Note: GitHub does not guarantee that a user's primary email is public.
This provider requests the ``user:email`` scope and calls the separate
``/user/emails`` endpoint to reliably retrieve the primary verified email.
"""

from __future__ import annotations

import httpx

from pyallauth.providers.base import AbstractOAuth2Provider


class GitHubProvider(AbstractOAuth2Provider):
    """
    GitHub OAuth2 provider.

    Scopes requested:
    - ``read:user`` — access to the user's public profile.
    - ``user:email`` — access to the user's email addresses (including
      private ones). Required because GitHub users can hide their email.
    """

    name = "github"
    authorization_url = "https://github.com/login/oauth/authorize"
    token_url = "https://github.com/login/oauth/access_token"
    userinfo_url = "https://api.github.com/user"
    scopes = ["read:user", "user:email"]

    async def exchange_code(
        self, code: str, redirect_uri: str
    ) -> dict[str, object]:
        """
        Exchange the authorisation code for a GitHub access token.

        GitHub's token endpoint returns ``application/x-www-form-urlencoded``
        by default. We request ``Accept: application/json`` to get JSON back.

        Args:
            code: The authorisation code from GitHub's callback.
            redirect_uri: The registered callback URL.

        Returns:
            GitHub's token response as a JSON dictionary.

        Raises:
            httpx.HTTPStatusError: If GitHub returns a non-2xx response.
        """
        async with httpx.AsyncClient() as client:
            response = await client.post(
                self.token_url,
                params={
                    "code": code,
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "redirect_uri": redirect_uri,
                },
                headers={"Accept": "application/json"},
            )
            response.raise_for_status()
            return response.json()

    async def get_user_info(self, access_token: str) -> dict[str, object]:
        """
        Fetch the GitHub user's profile, resolving their primary email.

        GitHub users may have their public email set to ``None``. In that
        case we call ``/user/emails`` to get their verified primary email.

        Args:
            access_token: A valid GitHub OAuth2 access token.

        Returns:
            Normalised dict with ``email``, ``provider_user_id``, ``name``.

        Raises:
            httpx.HTTPStatusError: If either API call fails.
            ValueError: If no verified primary email can be found.
        """
        headers = {"Authorization": f"Bearer {access_token}"}

        async with httpx.AsyncClient() as client:
            # Get the user's public profile
            user_resp = await client.get(self.userinfo_url, headers=headers)
            user_resp.raise_for_status()
            user_data = user_resp.json()

            email: str | None = user_data.get("email")

            # If email is private (None), fetch from the emails endpoint
            if not email:
                emails_resp = await client.get(
                    "https://api.github.com/user/emails",
                    headers=headers,
                )
                emails_resp.raise_for_status()
                emails = emails_resp.json()

                # Prefer the primary verified email
                for entry in emails:
                    if entry.get("primary") and entry.get("verified"):
                        email = entry["email"]
                        break

        if not email:
            raise ValueError(
                "Could not retrieve a verified email from GitHub. "
                "The user may not have a verified email on their account."
            )

        return {
            "email": email,
            "provider_user_id": str(user_data["id"]),
            "name": user_data.get("name"),
        }
