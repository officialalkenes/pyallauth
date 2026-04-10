"""
pyallauth.exceptions
~~~~~~~~~~~~~~~~~~~~

Custom exception hierarchy for pyallauth and FastAPI exception handlers that
translate them to appropriate HTTP responses.

All library exceptions inherit from :class:`PyallauthException`. This lets
integrators write a single ``except PyallauthException`` clause to handle any
error raised by the library.

Usage::

    from pyallauth.exceptions import AuthenticationError, register_exception_handlers

    # In your FastAPI app setup:
    register_exception_handlers(app)

    # In a service:
    raise AuthenticationError("Invalid credentials")
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


# --------------------------------------------------------------------------- #
# Base exception                                                               #
# --------------------------------------------------------------------------- #


class PyallauthException(Exception):
    """
    Base class for all pyallauth exceptions.

    All exceptions carry a human-readable ``detail`` string and an HTTP
    ``status_code`` so that the FastAPI exception handler can produce a
    uniform JSON error response without conditional logic.

    Args:
        detail: Human-readable error message suitable for API consumers.
        status_code: HTTP status code that this exception maps to.
    """

    def __init__(self, detail: str, status_code: int = 400) -> None:
        self.detail = detail
        self.status_code = status_code
        super().__init__(detail)


# --------------------------------------------------------------------------- #
# Concrete exception types                                                     #
# --------------------------------------------------------------------------- #


class AuthenticationError(PyallauthException):
    """
    Raised when authentication fails — wrong password, bad token, account
    disabled, or email not verified when verification is mandatory.

    Maps to HTTP 401 Unauthorized.
    """

    def __init__(self, detail: str = "Authentication failed.") -> None:
        super().__init__(detail=detail, status_code=401)


class NotFoundError(PyallauthException):
    """
    Raised when a requested resource (user, social account, token) does not
    exist or is inaccessible to the caller.

    Maps to HTTP 404 Not Found.
    """

    def __init__(self, detail: str = "Resource not found.") -> None:
        super().__init__(detail=detail, status_code=404)


class ConflictError(PyallauthException):
    """
    Raised when an operation would violate a uniqueness constraint — most
    commonly, registering with an email that already exists.

    Maps to HTTP 409 Conflict.
    """

    def __init__(self, detail: str = "Resource already exists.") -> None:
        super().__init__(detail=detail, status_code=409)


class ValidationError(PyallauthException):
    """
    Raised for domain-level validation failures that go beyond what Pydantic
    can catch — for example, a new password that is the same as the old one.

    Maps to HTTP 422 Unprocessable Entity.
    """

    def __init__(self, detail: str = "Validation error.") -> None:
        super().__init__(detail=detail, status_code=422)


class TokenExpiredError(PyallauthException):
    """
    Raised when a time-limited token (email verification, password reset,
    JWT) has passed its expiry.

    Maps to HTTP 401 Unauthorized.
    """

    def __init__(self, detail: str = "Token has expired.") -> None:
        super().__init__(detail=detail, status_code=401)


class TokenInvalidError(PyallauthException):
    """
    Raised when a token cannot be decoded, has been tampered with, or does
    not match any record in the database.

    Maps to HTTP 401 Unauthorized.
    """

    def __init__(self, detail: str = "Token is invalid.") -> None:
        super().__init__(detail=detail, status_code=401)


class PermissionDeniedError(PyallauthException):
    """
    Raised when an authenticated user attempts an action they are not
    authorised to perform.

    Maps to HTTP 403 Forbidden.
    """

    def __init__(self, detail: str = "Permission denied.") -> None:
        super().__init__(detail=detail, status_code=403)


class ProviderNotConfiguredError(PyallauthException):
    """
    Raised when a social OAuth2 provider is requested but its client
    credentials have not been supplied in the configuration.

    Maps to HTTP 501 Not Implemented (the feature exists, just not set up).
    """

    def __init__(self, provider: str) -> None:
        super().__init__(
            detail=(
                f"Provider '{provider}' is not configured. "
                "Set the client ID and secret in PyallauthConfig."
            ),
            status_code=501,
        )


# --------------------------------------------------------------------------- #
# FastAPI exception handlers                                                   #
# --------------------------------------------------------------------------- #


async def _pyallauth_exception_handler(
    request: Request, exc: PyallauthException
) -> JSONResponse:
    """
    Convert any :class:`PyallauthException` into a JSON response.

    The response body always has the shape::

        {"detail": "<error message>"}

    This is consistent with FastAPI's own HTTP exception format so that
    clients only need to handle one error schema.

    Args:
        request: The incoming FastAPI request (unused but required by the
            handler signature).
        exc: The exception instance raised by a service or router.

    Returns:
        A :class:`JSONResponse` with the appropriate status code.
    """
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
    )


def register_exception_handlers(app: FastAPI) -> None:
    """
    Wire pyallauth exception handlers into a FastAPI application.

    Call this once during application startup — typically inside the
    :class:`~pyallauth.PyAllAuth` initialiser.

    Args:
        app: The FastAPI application instance to register handlers on.

    Example::

        from fastapi import FastAPI
        from pyallauth.exceptions import register_exception_handlers

        app = FastAPI()
        register_exception_handlers(app)
    """
    # Registering on the base class catches every subclass automatically.
    app.add_exception_handler(PyallauthException, _pyallauth_exception_handler)
