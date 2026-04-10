"""
pyallauth.dependencies
~~~~~~~~~~~~~~~~~~~~~~

FastAPI dependency functions for pyallauth. These are the glue between
FastAPI's request lifecycle and pyallauth's service layer.

The ``get_current_user`` dependency is the most important — it extracts
the JWT access token from the ``Authorization: Bearer`` header, validates
it, and returns the authenticated user. It is used in all protected
endpoints.
"""

from __future__ import annotations

from fastapi import Request

from pyallauth.config import PyallauthConfig
from pyallauth.exceptions import AuthenticationError
from pyallauth.models.base import AbstractUserAdapter
from pyallauth.schemas.auth import UserOut
from pyallauth.services.auth_service import get_user_from_token


def make_get_current_user(adapter: AbstractUserAdapter, config: PyallauthConfig):
    """
    Factory that creates a ``get_current_user`` FastAPI dependency
    pre-bound to the given adapter and config.

    Using a factory rather than a module-level dependency avoids global
    state and makes it trivial to inject different adapters or configs
    in tests.

    Args:
        adapter: The database adapter instance.
        config: pyallauth configuration.

    Returns:
        An async callable suitable for use with ``Depends()``.

    Example::

        get_current_user = make_get_current_user(adapter, config)

        @router.get("/protected")
        async def protected(user = Depends(get_current_user)):
            ...
    """

    async def get_current_user(request: Request) -> UserOut:
        """
        Extract and validate the JWT access token, returning the current user.

        Reads the ``Authorization: Bearer <token>`` header. Returns a
        :class:`~pyallauth.schemas.auth.UserOut` if the token is valid and
        the user exists and is active.

        Args:
            request: The incoming HTTP request (injected by FastAPI).

        Returns:
            The authenticated user as a :class:`~pyallauth.schemas.auth.UserOut`.

        Raises:
            :class:`~pyallauth.exceptions.AuthenticationError`: If no token
                is provided or the token is invalid/expired.
        """
        # Manually extract the bearer token from the Authorization header.
        # We don't use Depends(HTTPBearer()) here because that raises a
        # 403 (not 401) when the header is missing — which is incorrect
        # per RFC 7235.
        auth_header: str | None = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise AuthenticationError("Authentication credentials were not provided.")

        token = auth_header.split(" ", 1)[1]
        if not token:
            raise AuthenticationError("Authentication credentials were not provided.")

        user_record = await get_user_from_token(
            access_token=token,
            adapter=adapter,
            config=config,
        )
        return UserOut.model_validate(user_record)

    return get_current_user
