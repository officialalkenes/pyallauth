"""
pyallauth.models.base
~~~~~~~~~~~~~~~~~~~~~

Abstract data model interface for pyallauth. The adapter pattern defined
here is the single point of extension for ORM support.

Why the adapter pattern?
------------------------
pyallauth must work with SQLAlchemy async out of the box, but it should
be possible for a contributor to add Tortoise-ORM support without touching
any service or router code. The contract is defined here; the concrete
implementation lives in ``pyallauth.models.sqlalchemy``.

All services receive an :class:`AbstractUserAdapter` instance and call its
methods. They never import SQLAlchemy directly.

Data contracts
--------------
The adapter works with plain Python dataclasses (:class:`UserRecord`,
:class:`SocialAccountRecord`, etc.) as its return types. This prevents ORM
model objects from leaking into service and router layers, which keeps each
layer testable in isolation.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime


# --------------------------------------------------------------------------- #
# Data records (ORM-agnostic plain Python objects)                            #
# --------------------------------------------------------------------------- #


@dataclass
class UserRecord:
    """
    ORM-agnostic representation of a user row.

    Services and routers work with :class:`UserRecord` instances — never
    with SQLAlchemy model instances. This decouples business logic from
    the ORM.

    Attributes:
        id: Primary key. Type depends on the adapter implementation
            (UUID or int for SQLAlchemy, str for Tortoise, etc.).
        email: Unique email address. Used as the login identifier.
        hashed_password: bcrypt hash of the user's password, or ``None``
            for users who signed up exclusively via social OAuth.
        is_active: ``False`` means the account has been soft-deleted.
        is_verified: ``True`` once the user has clicked the verification
            link in their email.
        full_name: Optional display name.
        created_at: Account creation timestamp (UTC).
        updated_at: Last update timestamp (UTC).
    """

    id: int | str
    email: str
    hashed_password: str | None
    is_active: bool
    is_verified: bool
    full_name: str | None
    created_at: datetime
    updated_at: datetime


@dataclass
class SocialAccountRecord:
    """
    ORM-agnostic representation of a linked social account.

    A user can have multiple social accounts (one per provider). A social
    account always belongs to exactly one :class:`UserRecord`.

    Attributes:
        id: Primary key.
        user_id: Foreign key to the owning user.
        provider: Provider name (``"google"``, ``"github"``, etc.).
        provider_user_id: The unique user ID returned by the provider.
        access_token: The OAuth2 access token (stored for API calls on
            behalf of the user, if needed).
        refresh_token: The OAuth2 refresh token, if the provider issued one.
        expires_at: When the access token expires, if known.
        created_at: When this social account was linked.
    """

    id: int | str
    user_id: int | str
    provider: str
    provider_user_id: str
    access_token: str | None
    refresh_token: str | None
    expires_at: datetime | None
    created_at: datetime


@dataclass
class VerificationTokenRecord:
    """
    ORM-agnostic representation of an email verification token row.

    Attributes:
        id: Primary key.
        user_id: Foreign key to the user being verified.
        token: The opaque token string (from :func:`~pyallauth.core.tokens.generate_token`).
        expires_at: Absolute expiry timestamp (UTC).
        is_used: ``True`` once the token has been consumed. Prevents replay.
        created_at: When the token was issued.
    """

    id: int | str
    user_id: int | str
    token: str
    expires_at: datetime
    is_used: bool
    created_at: datetime


@dataclass
class PasswordResetTokenRecord:
    """
    ORM-agnostic representation of a password reset token row.

    Attributes:
        id: Primary key.
        user_id: Foreign key to the user requesting the reset.
        token: The opaque token string.
        expires_at: Absolute expiry timestamp (UTC).
        is_used: ``True`` once the token has been consumed.
        created_at: When the token was issued.
    """

    id: int | str
    user_id: int | str
    token: str
    expires_at: datetime
    is_used: bool
    created_at: datetime


@dataclass
class RefreshTokenRecord:
    """
    ORM-agnostic representation of a stored refresh token.

    Refresh tokens are stored in the database so they can be blacklisted
    on logout. The token string itself is the JWT; we store it here so
    the blacklist check does not require decoding.

    Attributes:
        id: Primary key.
        user_id: Foreign key to the owning user.
        token: The JWT refresh token string.
        is_blacklisted: ``True`` once the user has logged out.
        expires_at: Expiry extracted from the JWT payload for efficient
            database-level cleanup of stale rows.
        created_at: When the token was issued.
    """

    id: int | str
    user_id: int | str
    token: str
    is_blacklisted: bool
    expires_at: datetime
    created_at: datetime


# --------------------------------------------------------------------------- #
# Abstract adapter                                                             #
# --------------------------------------------------------------------------- #


class AbstractUserAdapter(ABC):
    """
    Abstract interface for all database operations in pyallauth.

    Concrete implementations (e.g. :class:`~pyallauth.models.sqlalchemy.SQLAlchemyAdapter`)
    fulfil this contract. Services receive an adapter instance via dependency
    injection and call these methods — they never import SQLAlchemy directly.

    All methods are ``async`` because pyallauth is async-first. Synchronous
    ORM adapters would need to run operations in a thread pool executor.
    """

    # ------------------------------------------------------------------ #
    # User operations                                                      #
    # ------------------------------------------------------------------ #

    @abstractmethod
    async def get_user_by_email(self, email: str) -> UserRecord | None:
        """
        Retrieve a user by their email address.

        Args:
            email: The email address to search for (case-insensitive lookup
                is recommended but left to the adapter implementation).

        Returns:
            A :class:`UserRecord` if found, ``None`` otherwise.
        """

    @abstractmethod
    async def get_user_by_id(self, user_id: int | str) -> UserRecord | None:
        """
        Retrieve a user by their primary key.

        Args:
            user_id: The user's primary key value.

        Returns:
            A :class:`UserRecord` if found, ``None`` otherwise.
        """

    @abstractmethod
    async def create_user(
        self,
        email: str,
        hashed_password: str | None,
        full_name: str | None = None,
        is_verified: bool = False,
    ) -> UserRecord:
        """
        Create a new user row.

        Args:
            email: Unique email address.
            hashed_password: Pre-hashed password, or ``None`` for social-only
                accounts.
            full_name: Optional display name.
            is_verified: Whether to mark the user as pre-verified (e.g. when
                email verification is disabled).

        Returns:
            The created :class:`UserRecord` with populated ``id`` and
            ``created_at`` fields.

        Raises:
            Exception: If the email already exists (unique constraint
                violation). Services should catch this and raise
                :class:`~pyallauth.exceptions.ConflictError`.
        """

    @abstractmethod
    async def update_user(
        self,
        user_id: int | str,
        **fields: object,
    ) -> UserRecord:
        """
        Update one or more fields on a user row.

        Args:
            user_id: The user's primary key.
            **fields: Keyword arguments mapping column names to new values.
                Accepted keys: ``email``, ``hashed_password``, ``full_name``,
                ``is_active``, ``is_verified``.

        Returns:
            The updated :class:`UserRecord`.

        Raises:
            :class:`~pyallauth.exceptions.NotFoundError`: If no user with
                ``user_id`` exists.
        """

    # ------------------------------------------------------------------ #
    # Social account operations                                            #
    # ------------------------------------------------------------------ #

    @abstractmethod
    async def get_social_account(
        self,
        provider: str,
        provider_user_id: str,
    ) -> SocialAccountRecord | None:
        """
        Retrieve a social account by provider + provider-side user ID.

        Args:
            provider: Provider name (``"google"``, ``"github"``, etc.).
            provider_user_id: The unique ID assigned by the OAuth provider.

        Returns:
            A :class:`SocialAccountRecord` if found, ``None`` otherwise.
        """

    @abstractmethod
    async def get_social_accounts_for_user(
        self, user_id: int | str
    ) -> list[SocialAccountRecord]:
        """
        Retrieve all social accounts linked to a user.

        Args:
            user_id: The user's primary key.

        Returns:
            A list of :class:`SocialAccountRecord` instances (may be empty).
        """

    @abstractmethod
    async def create_social_account(
        self,
        user_id: int | str,
        provider: str,
        provider_user_id: str,
        access_token: str | None = None,
        refresh_token: str | None = None,
        expires_at: datetime | None = None,
    ) -> SocialAccountRecord:
        """
        Create a new social account linked to an existing user.

        Args:
            user_id: The owning user's primary key.
            provider: Provider name.
            provider_user_id: The provider-assigned user ID.
            access_token: OAuth2 access token.
            refresh_token: OAuth2 refresh token, if issued.
            expires_at: Access token expiry, if known.

        Returns:
            The created :class:`SocialAccountRecord`.
        """

    @abstractmethod
    async def delete_social_account(self, account_id: int | str) -> None:
        """
        Delete a social account row (hard delete — unlinking is intentional).

        Args:
            account_id: The social account's primary key.

        Raises:
            :class:`~pyallauth.exceptions.NotFoundError`: If no account with
                ``account_id`` exists.
        """

    # ------------------------------------------------------------------ #
    # Verification token operations                                        #
    # ------------------------------------------------------------------ #

    @abstractmethod
    async def create_verification_token(
        self,
        user_id: int | str,
        token: str,
        expires_at: datetime,
    ) -> VerificationTokenRecord:
        """
        Store a new email verification token.

        Args:
            user_id: The user being verified.
            token: The opaque token string.
            expires_at: When the token expires.

        Returns:
            The created :class:`VerificationTokenRecord`.
        """

    @abstractmethod
    async def get_verification_token(
        self, token: str
    ) -> VerificationTokenRecord | None:
        """
        Look up a verification token by its string value.

        Args:
            token: The opaque token string from the email link.

        Returns:
            A :class:`VerificationTokenRecord` if found, ``None`` otherwise.
        """

    @abstractmethod
    async def mark_verification_token_used(self, token_id: int | str) -> None:
        """
        Mark a verification token as consumed so it cannot be reused.

        Args:
            token_id: The token's primary key.
        """

    # ------------------------------------------------------------------ #
    # Password reset token operations                                      #
    # ------------------------------------------------------------------ #

    @abstractmethod
    async def create_password_reset_token(
        self,
        user_id: int | str,
        token: str,
        expires_at: datetime,
    ) -> PasswordResetTokenRecord:
        """
        Store a new password reset token.

        Args:
            user_id: The user requesting the reset.
            token: The opaque token string.
            expires_at: When the token expires.

        Returns:
            The created :class:`PasswordResetTokenRecord`.
        """

    @abstractmethod
    async def get_password_reset_token(
        self, token: str
    ) -> PasswordResetTokenRecord | None:
        """
        Look up a password reset token by its string value.

        Args:
            token: The opaque token string from the reset email link.

        Returns:
            A :class:`PasswordResetTokenRecord` if found, ``None`` otherwise.
        """

    @abstractmethod
    async def mark_password_reset_token_used(self, token_id: int | str) -> None:
        """
        Mark a password reset token as consumed so it cannot be reused.

        Args:
            token_id: The token's primary key.
        """

    # ------------------------------------------------------------------ #
    # Refresh token operations                                             #
    # ------------------------------------------------------------------ #

    @abstractmethod
    async def create_refresh_token(
        self,
        user_id: int | str,
        token: str,
        expires_at: datetime,
    ) -> RefreshTokenRecord:
        """
        Store a new refresh token in the database.

        Args:
            user_id: The owning user's primary key.
            token: The JWT refresh token string.
            expires_at: When the token expires (from the JWT payload).

        Returns:
            The created :class:`RefreshTokenRecord`.
        """

    @abstractmethod
    async def get_refresh_token(self, token: str) -> RefreshTokenRecord | None:
        """
        Look up a refresh token by its JWT string.

        Args:
            token: The JWT refresh token string.

        Returns:
            A :class:`RefreshTokenRecord` if found, ``None`` otherwise.
        """

    @abstractmethod
    async def blacklist_refresh_token(self, token_id: int | str) -> None:
        """
        Mark a refresh token as blacklisted (i.e. the user has logged out).

        Args:
            token_id: The token's primary key.
        """

    @abstractmethod
    async def delete_expired_refresh_tokens(self, user_id: int | str) -> None:
        """
        Remove all expired refresh tokens for a user.

        This is a housekeeping method — call it opportunistically on login
        to prevent unbounded growth of the refresh token table.

        Args:
            user_id: The user whose stale tokens should be purged.
        """
