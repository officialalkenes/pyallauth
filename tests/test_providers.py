"""
tests/test_providers.py
~~~~~~~~~~~~~~~~~~~~~~~

Tests for all OAuth2 provider implementations (GitHub, Facebook, Twitter)
with all outbound HTTP calls mocked via ``respx``.
"""

from __future__ import annotations

import pytest
import respx
from httpx import Response

from pyallauth.providers.github import GitHubProvider
from pyallauth.providers.facebook import FacebookProvider
from pyallauth.providers.twitter import TwitterProvider
from pyallauth.providers.google import GoogleProvider


# ------------------------------------------------------------------ #
# Google provider                                                      #
# ------------------------------------------------------------------ #


def test_google_authorization_url():
    """GoogleProvider builds the correct authorization URL."""
    p = GoogleProvider(client_id="gid", client_secret="gsecret")
    url = p.get_authorization_url(redirect_uri="http://localhost/callback", state="abc")
    assert "accounts.google.com" in url
    assert "gid" in url
    assert "abc" in url
    assert "access_type=offline" in url


@respx.mock
async def test_google_exchange_code():
    """GoogleProvider.exchange_code posts to the token endpoint."""
    respx.post("https://oauth2.googleapis.com/token").mock(
        return_value=Response(200, json={"access_token": "g-token"})
    )
    p = GoogleProvider(client_id="gid", client_secret="gsecret")
    result = await p.exchange_code("auth-code", "http://localhost/callback")
    assert result["access_token"] == "g-token"


@respx.mock
async def test_google_get_user_info():
    """GoogleProvider.get_user_info returns normalised user data."""
    respx.get("https://www.googleapis.com/oauth2/v3/userinfo").mock(
        return_value=Response(
            200,
            json={"sub": "g-uid", "email": "user@gmail.com", "name": "Google User"},
        )
    )
    p = GoogleProvider(client_id="gid", client_secret="gsecret")
    info = await p.get_user_info("g-access-token")
    assert info["email"] == "user@gmail.com"
    assert info["provider_user_id"] == "g-uid"
    assert info["name"] == "Google User"


# ------------------------------------------------------------------ #
# GitHub provider                                                      #
# ------------------------------------------------------------------ #


def test_github_authorization_url():
    """GitHubProvider builds a correct authorization URL."""
    p = GitHubProvider(client_id="ghid", client_secret="ghsecret")
    url = p.get_authorization_url(redirect_uri="http://localhost/callback", state="xyz")
    assert "github.com" in url
    assert "ghid" in url
    assert "xyz" in url


@respx.mock
async def test_github_exchange_code():
    """GitHubProvider.exchange_code posts to GitHub's token endpoint."""
    respx.post("https://github.com/login/oauth/access_token").mock(
        return_value=Response(200, json={"access_token": "gh-token"})
    )
    p = GitHubProvider(client_id="ghid", client_secret="ghsecret")
    result = await p.exchange_code("auth-code", "http://localhost/callback")
    assert result["access_token"] == "gh-token"


@respx.mock
async def test_github_get_user_info_with_public_email():
    """GitHubProvider returns user info when email is in the public profile."""
    respx.get("https://api.github.com/user").mock(
        return_value=Response(
            200,
            json={"id": 12345, "email": "dev@github.com", "name": "Dev User"},
        )
    )
    p = GitHubProvider(client_id="ghid", client_secret="ghsecret")
    info = await p.get_user_info("gh-token")
    assert info["email"] == "dev@github.com"
    assert info["provider_user_id"] == "12345"
    assert info["name"] == "Dev User"


@respx.mock
async def test_github_get_user_info_private_email_fallback():
    """GitHubProvider falls back to /user/emails when public email is None."""
    respx.get("https://api.github.com/user").mock(
        return_value=Response(
            200, json={"id": 99999, "email": None, "name": "Private User"}
        )
    )
    respx.get("https://api.github.com/user/emails").mock(
        return_value=Response(
            200,
            json=[
                {"email": "private@users.noreply.github.com", "primary": True, "verified": True},
            ],
        )
    )
    p = GitHubProvider(client_id="ghid", client_secret="ghsecret")
    info = await p.get_user_info("gh-token")
    assert info["email"] == "private@users.noreply.github.com"
    assert info["provider_user_id"] == "99999"


@respx.mock
async def test_github_get_user_info_no_verified_email_raises():
    """GitHubProvider raises ValueError when no verified primary email found."""
    respx.get("https://api.github.com/user").mock(
        return_value=Response(200, json={"id": 11111, "email": None, "name": "NoEmail"})
    )
    respx.get("https://api.github.com/user/emails").mock(
        return_value=Response(200, json=[])  # No emails at all
    )
    p = GitHubProvider(client_id="ghid", client_secret="ghsecret")
    with pytest.raises(ValueError, match="verified email"):
        await p.get_user_info("gh-token")


# ------------------------------------------------------------------ #
# Facebook provider                                                    #
# ------------------------------------------------------------------ #


def test_facebook_authorization_url():
    """FacebookProvider builds the correct authorization URL."""
    p = FacebookProvider(client_id="fbid", client_secret="fbsecret")
    url = p.get_authorization_url(redirect_uri="http://localhost/callback", state="fbstate")
    assert "facebook.com" in url
    assert "fbid" in url


@respx.mock
async def test_facebook_exchange_code():
    """FacebookProvider.exchange_code calls the token endpoint."""
    respx.get("https://graph.facebook.com/v19.0/oauth/access_token").mock(
        return_value=Response(200, json={"access_token": "fb-token"})
    )
    p = FacebookProvider(client_id="fbid", client_secret="fbsecret")
    result = await p.exchange_code("auth-code", "http://localhost/callback")
    assert result["access_token"] == "fb-token"


@respx.mock
async def test_facebook_get_user_info():
    """FacebookProvider.get_user_info returns normalised data."""
    respx.get("https://graph.facebook.com/me").mock(
        return_value=Response(
            200,
            json={"id": "fb-uid-123", "name": "Facebook User", "email": "fb@example.com"},
        )
    )
    p = FacebookProvider(client_id="fbid", client_secret="fbsecret")
    info = await p.get_user_info("fb-access-token")
    assert info["email"] == "fb@example.com"
    assert info["provider_user_id"] == "fb-uid-123"
    assert info["name"] == "Facebook User"


# ------------------------------------------------------------------ #
# Twitter/X provider                                                   #
# ------------------------------------------------------------------ #


def test_twitter_pkce_pair_generation():
    """TwitterProvider.generate_pkce_pair returns distinct verifier and challenge."""
    verifier, challenge = TwitterProvider.generate_pkce_pair()
    assert len(verifier) > 20
    assert len(challenge) > 20
    assert verifier != challenge  # They should differ


def test_twitter_authorization_url_with_pkce():
    """TwitterProvider builds URL with PKCE parameters."""
    p = TwitterProvider(client_id="twid", client_secret="twsecret")
    _, challenge = TwitterProvider.generate_pkce_pair()
    url = p.get_authorization_url(
        redirect_uri="http://localhost/callback",
        state="twstate",
        code_challenge=challenge,
    )
    assert "twitter.com" in url
    assert "code_challenge=" in url
    assert "S256" in url


def test_twitter_authorization_url_without_pkce():
    """TwitterProvider builds URL without PKCE if challenge is omitted."""
    p = TwitterProvider(client_id="twid", client_secret="twsecret")
    url = p.get_authorization_url(redirect_uri="http://localhost/callback", state="s")
    assert "code_challenge" not in url


@respx.mock
async def test_twitter_exchange_code():
    """TwitterProvider.exchange_code calls Twitter's token endpoint."""
    respx.post("https://api.twitter.com/2/oauth2/token").mock(
        return_value=Response(200, json={"access_token": "tw-token"})
    )
    p = TwitterProvider(client_id="twid", client_secret="twsecret")
    result = await p.exchange_code("auth-code", "http://localhost/callback", code_verifier="verifier")
    assert result["access_token"] == "tw-token"


@respx.mock
async def test_twitter_get_user_info():
    """TwitterProvider.get_user_info returns normalised data."""
    respx.get("https://api.twitter.com/2/users/me").mock(
        return_value=Response(
            200,
            json={"data": {"id": "tw-uid", "name": "Twitter User", "email": "tw@example.com"}},
        )
    )
    p = TwitterProvider(client_id="twid", client_secret="twsecret")
    info = await p.get_user_info("tw-access-token")
    assert info["provider_user_id"] == "tw-uid"
    assert info["name"] == "Twitter User"
    assert info["email"] == "tw@example.com"
