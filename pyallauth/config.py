"""
pyallauth.config
~~~~~~~~~~~~~~~~

Central configuration for pyallauth. All settings can be supplied either
as constructor arguments or as environment variables with the ``PYALLAUTH_``
prefix (e.g. ``PYALLAUTH_SECRET_KEY``).

Usage::

    from pyallauth.config import PyallauthConfig

    cfg = PyallauthConfig(secret_key="my-secret")
    # or rely entirely on environment variables / .env file
    cfg = PyallauthConfig()
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class PyallauthConfig(BaseSettings):
    """
    Master configuration object for pyallauth.

    All fields can be set via environment variables using the ``PYALLAUTH_``
    prefix. Values supplied as constructor arguments take precedence over
    environment variables.

    Attributes:
        secret_key: Secret used to sign JWT tokens. Must be kept private.
        algorithm: JWT signing algorithm. Defaults to ``"HS256"``.
        access_token_expire: Access token lifetime in minutes. Default 15.
        refresh_token_expire: Refresh token lifetime in days. Default 7.
        email_verification: Controls email verification enforcement.
        email_backend: Email sending backend (``"smtp"`` or ``"console"``).
        smtp_host: SMTP server hostname.
        smtp_port: SMTP server port. Default 587.
        smtp_user: SMTP authentication username.
        smtp_password: SMTP authentication password.
        smtp_from_email: The ``From:`` address used in outgoing emails.
        smtp_tls: Whether to use STARTTLS. Default ``True``.
        frontend_url: Base URL of the frontend application.
        social_providers: List of enabled OAuth2 provider names.
        google_client_id: Google OAuth2 client ID.
        google_client_secret: Google OAuth2 client secret.
        github_client_id: GitHub OAuth2 client ID.
        github_client_secret: GitHub OAuth2 client secret.
        facebook_client_id: Facebook OAuth2 app ID.
        facebook_client_secret: Facebook OAuth2 app secret.
        twitter_client_id: Twitter/X OAuth2 client ID.
        twitter_client_secret: Twitter/X OAuth2 client secret.
    """

    model_config = SettingsConfigDict(
        env_prefix="PYALLAUTH_",
        env_file=".env",
        # Ignore extra fields in the environment so that a shared .env file
        # containing DATABASE_URL or other app-level vars doesn't cause
        # validation errors.
        extra="ignore",
        frozen=False,
    )

    # ------------------------------------------------------------------ #
    # JWT / Token settings                                                 #
    # ------------------------------------------------------------------ #

    secret_key: str = Field(
        ...,
        description="Secret key used to sign JWT tokens. Keep this private.",
    )
    algorithm: str = Field(
        default="HS256",
        description="JWT signing algorithm (e.g. 'HS256', 'RS256').",
    )
    access_token_expire: int = Field(
        default=15,
        ge=1,
        description="Access token lifetime in minutes.",
    )
    refresh_token_expire: int = Field(
        default=7,
        ge=1,
        description="Refresh token lifetime in days.",
    )

    # ------------------------------------------------------------------ #
    # Email verification                                                   #
    # ------------------------------------------------------------------ #

    email_verification: Literal["mandatory", "optional", "none"] = Field(
        default="mandatory",
        description=(
            "Email verification mode. "
            "'mandatory': block login until verified. "
            "'optional': allow login but mark user as unverified. "
            "'none': skip verification entirely."
        ),
    )

    # ------------------------------------------------------------------ #
    # Email backend                                                        #
    # ------------------------------------------------------------------ #

    email_backend: Literal["smtp", "console"] = Field(
        default="console",
        description="Email sending backend. Use 'smtp' for production.",
    )
    smtp_host: str = Field(default="localhost", description="SMTP server hostname.")
    smtp_port: int = Field(default=587, description="SMTP server port.")
    smtp_user: str = Field(default="", description="SMTP authentication username.")
    smtp_password: str = Field(default="", description="SMTP authentication password.")
    smtp_from_email: str = Field(
        default="noreply@example.com",
        description="The From address used in outgoing emails.",
    )
    smtp_tls: bool = Field(
        default=True,
        description="Whether to use STARTTLS when connecting to the SMTP server.",
    )

    # ------------------------------------------------------------------ #
    # Frontend / link building                                             #
    # ------------------------------------------------------------------ #

    frontend_url: str = Field(
        default="http://localhost:3000",
        description=(
            "Base URL of the frontend application. Used to construct "
            "verification and password-reset links inside emails."
        ),
    )

    # ------------------------------------------------------------------ #
    # Social OAuth2 providers                                              #
    # ------------------------------------------------------------------ #

    social_providers: list[str] = Field(
        default_factory=list,
        description=(
            "Enabled OAuth2 provider names. "
            "Accepted: 'google', 'github', 'facebook', 'twitter'."
        ),
    )

    google_client_id: str | None = Field(default=None)
    google_client_secret: str | None = Field(default=None)

    github_client_id: str | None = Field(default=None)
    github_client_secret: str | None = Field(default=None)

    facebook_client_id: str | None = Field(default=None)
    facebook_client_secret: str | None = Field(default=None)

    twitter_client_id: str | None = Field(default=None)
    twitter_client_secret: str | None = Field(default=None)

    # ------------------------------------------------------------------ #
    # Validators                                                           #
    # ------------------------------------------------------------------ #

    @field_validator("social_providers", mode="before")
    @classmethod
    def validate_social_providers(cls, v: object) -> list[str]:
        """
        Accept either a list or a comma-separated string.

        Environment variables can only be strings, so we support::

            PYALLAUTH_SOCIAL_PROVIDERS=google,github

        Args:
            v: The raw value from env or constructor.

        Returns:
            A list of lower-cased provider names.

        Raises:
            ValueError: If an unsupported provider name is supplied.
        """
        allowed = {"google", "github", "facebook", "twitter"}

        if isinstance(v, str):
            v = [p.strip() for p in v.split(",") if p.strip()]

        if not isinstance(v, list):
            raise ValueError("social_providers must be a list or comma-separated string")

        normalised = [p.lower() for p in v]
        unknown = set(normalised) - allowed
        if unknown:
            raise ValueError(
                f"Unknown social providers: {unknown}. Allowed: {allowed}"
            )
        return normalised
