"""
pyallauth
~~~~~~~~~

Plug-and-play authentication library for FastAPI.

Provides local email/password authentication, social OAuth2 (Google, GitHub,
Facebook, Twitter/X), email verification, password reset, JWT sessions, and
account management — all mountable with a single router.

Quickstart::

    from fastapi import FastAPI
    from pyallauth import PyAllAuth

    app = FastAPI()

    auth = PyAllAuth(
        secret_key="your-secret-key",
        database_url="postgresql+asyncpg://user:pass@localhost/mydb",
        social_providers=["google", "github"],
        email_verification="mandatory",
    )

    app.include_router(auth.router, prefix="/auth")

Public API:
    - :class:`PyAllAuth` — the main entry point
    - :class:`~pyallauth.config.PyallauthConfig` — configuration object
    - :class:`~pyallauth.models.sqlalchemy.SQLAlchemyAdapter` — default ORM adapter
    - :class:`~pyallauth.models.base.AbstractUserAdapter` — adapter interface

Version:
    0.1.0
"""

from __future__ import annotations

from fastapi import APIRouter, FastAPI

from pyallauth.config import PyallauthConfig
from pyallauth.core.email import get_email_backend
from pyallauth.dependencies import make_get_current_user
from pyallauth.exceptions import ProviderNotConfiguredError, register_exception_handlers
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.models.sqlalchemy import SQLAlchemyAdapter, make_engine, make_session_factory
from pyallauth.providers.base import AbstractOAuth2Provider
from pyallauth.router import build_router

__version__ = "0.1.0"
__all__ = [
    "PyAllAuth",
    "PyallauthConfig",
    "SQLAlchemyAdapter",
    "AbstractUserAdapter",
    "__version__",
]


class PyAllAuth:
    """
    Main entry point for pyallauth.

    Initialise once at application startup and mount the router on your
    FastAPI application.

    Args:
        secret_key: Secret used to sign JWT tokens. Required.
        database_url: SQLAlchemy async database URL. If provided, pyallauth
            creates its own engine and adapter. Omit if you supply a custom
            ``adapter``.
        adapter: A custom adapter implementing
            :class:`~pyallauth.models.base.AbstractUserAdapter`. If supplied,
            ``database_url`` is ignored.
        social_providers: List of enabled OAuth2 provider names
            (e.g. ``["google", "github"]``).
        email_verification: ``"mandatory"``, ``"optional"``, or ``"none"``.
        base_url: The public base URL where the auth router is mounted.
            Used to build OAuth2 redirect URIs
            (e.g. ``"https://api.example.com/auth"``).
        **config_kwargs: Any additional :class:`~pyallauth.config.PyallauthConfig`
            field values passed as keyword arguments.

    Attributes:
        router: The assembled :class:`~fastapi.APIRouter`. Mount this on
            your FastAPI app with ``app.include_router(auth.router, prefix="/auth")``.
        config: The resolved :class:`~pyallauth.config.PyallauthConfig`.
        adapter: The active :class:`~pyallauth.models.base.AbstractUserAdapter`.

    Example::

        auth = PyAllAuth(
            secret_key="my-secret",
            database_url="sqlite+aiosqlite:///./app.db",
            social_providers=["google"],
            google_client_id="...",
            google_client_secret="...",
            email_verification="mandatory",
            email_backend="console",
            base_url="http://localhost:8000/auth",
        )

        app.include_router(auth.router, prefix="/auth")
    """

    def __init__(
        self,
        secret_key: str,
        database_url: str | None = None,
        adapter: AbstractUserAdapter | None = None,
        social_providers: list[str] | None = None,
        email_verification: str = "mandatory",
        base_url: str = "http://localhost:8000/auth",
        **config_kwargs,
    ) -> None:
        # Build config — constructor args take precedence over env vars
        self.config = PyallauthConfig(
            secret_key=secret_key,
            social_providers=social_providers or [],
            email_verification=email_verification,  # type: ignore[arg-type]
            **config_kwargs,
        )

        # Set up the database adapter
        if adapter is not None:
            self.adapter = adapter
        elif database_url is not None:
            engine = make_engine(database_url)
            session_factory = make_session_factory(engine)
            self.adapter = SQLAlchemyAdapter(session_factory)
        else:
            raise ValueError(
                "Either 'database_url' or 'adapter' must be provided to PyAllAuth."
            )

        # Build the email backend
        self._email_backend = get_email_backend(self.config)

        # Build the get_current_user dependency
        self._get_current_user = make_get_current_user(self.adapter, self.config)

        # Build social providers dict
        self._providers = self._build_providers()

        # Assemble the master router
        self.router = build_router(
            adapter=self.adapter,
            config=self.config,
            email_backend=self._email_backend,
            providers=self._providers,
            get_current_user=self._get_current_user,
            base_url=base_url,
        )

    def _build_providers(self) -> dict[str, AbstractOAuth2Provider]:
        """
        Instantiate the configured social providers.

        Returns:
            A dict mapping provider name to provider instance.

        Raises:
            ProviderNotConfiguredError: If a provider is in
                ``social_providers`` but its credentials are not set.
        """
        from pyallauth.providers.facebook import FacebookProvider
        from pyallauth.providers.github import GitHubProvider
        from pyallauth.providers.google import GoogleProvider
        from pyallauth.providers.twitter import TwitterProvider

        provider_map: dict[str, type[AbstractOAuth2Provider]] = {
            "google": GoogleProvider,
            "github": GitHubProvider,
            "facebook": FacebookProvider,
            "twitter": TwitterProvider,
        }
        credential_map: dict[str, tuple[str | None, str | None]] = {
            "google": (self.config.google_client_id, self.config.google_client_secret),
            "github": (self.config.github_client_id, self.config.github_client_secret),
            "facebook": (self.config.facebook_client_id, self.config.facebook_client_secret),
            "twitter": (self.config.twitter_client_id, self.config.twitter_client_secret),
        }

        providers: dict[str, AbstractOAuth2Provider] = {}
        for name in self.config.social_providers:
            client_id, client_secret = credential_map[name]
            if not client_id or not client_secret:
                raise ProviderNotConfiguredError(name)
            providers[name] = provider_map[name](client_id, client_secret)

        return providers

    def register_exception_handlers(self, app: FastAPI) -> None:
        """
        Register pyallauth exception handlers on the given FastAPI app.

        Call this if you want pyallauth exceptions to be converted to JSON
        responses automatically. If you don't call this, exceptions will
        propagate as unhandled 500 errors.

        Args:
            app: The FastAPI application instance.

        Example::

            auth = PyAllAuth(...)
            app = FastAPI()
            auth.register_exception_handlers(app)
            app.include_router(auth.router, prefix="/auth")
        """
        register_exception_handlers(app)
