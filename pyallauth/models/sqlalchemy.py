"""
pyallauth.models.sqlalchemy
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Concrete SQLAlchemy 2.x async implementation of the
:class:`~pyallauth.models.base.AbstractUserAdapter` interface.

This module defines:

1. SQLAlchemy ORM models (``UserModel``, ``SocialAccountModel``, etc.) using
   the modern ``DeclarativeBase`` + ``Mapped[T]`` annotation style.
2. :class:`SQLAlchemyAdapter` — the adapter that services call to perform
   database operations.
3. :func:`create_tables` — a helper that creates all tables (used in tests
   and the example app; in production you should use Alembic migrations).

The ORM models are intentionally kept internal to this module. External code
works with the ORM-agnostic record dataclasses from
:mod:`pyallauth.models.base`.

Engine creation
---------------
The caller is responsible for creating the async engine and passing a session
factory to :class:`SQLAlchemyAdapter`. This keeps the library agnostic about
how connection pooling, echo mode, and engine options are configured::

    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_async_engine("postgresql+asyncpg://...", echo=False)
    SessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    adapter = SQLAlchemyAdapter(SessionLocal)
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import AsyncGenerator

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, select
from sqlalchemy.ext.asyncio import AsyncSession, AsyncEngine, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from pyallauth.models.base import (
    AbstractUserAdapter,
    PasswordResetTokenRecord,
    RefreshTokenRecord,
    SocialAccountRecord,
    UserRecord,
    VerificationTokenRecord,
)


# --------------------------------------------------------------------------- #
# SQLAlchemy declarative base                                                  #
# --------------------------------------------------------------------------- #


class Base(DeclarativeBase):
    """Shared declarative base for all pyallauth ORM models."""


# --------------------------------------------------------------------------- #
# ORM model definitions                                                        #
# --------------------------------------------------------------------------- #


class UserModel(Base):
    """
    SQLAlchemy ORM model for the user table.

    This model defines the minimum required columns for pyallauth to function.
    Integrators who want to add custom fields (e.g. ``phone_number``,
    ``avatar_url``) should subclass this model in their application code::

        from pyallauth.models.sqlalchemy import UserModel, Base

        class User(UserModel):
            __tablename__ = "users"
            phone_number: Mapped[str | None] = mapped_column(String(20))

    The ``__tablename__`` attribute must be re-declared in the subclass.
    """

    __tablename__ = "pyallauth_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False, index=True)
    hashed_password: Mapped[str | None] = mapped_column(String(255), nullable=True)
    full_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_record(self) -> UserRecord:
        """Convert this ORM instance to an ORM-agnostic :class:`~pyallauth.models.base.UserRecord`."""
        return UserRecord(
            id=self.id,
            email=self.email,
            hashed_password=self.hashed_password,
            is_active=self.is_active,
            is_verified=self.is_verified,
            full_name=self.full_name,
            created_at=self.created_at,
            updated_at=self.updated_at,
        )


class SocialAccountModel(Base):
    """SQLAlchemy ORM model for linked social (OAuth2) accounts."""

    __tablename__ = "pyallauth_social_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("pyallauth_users.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(50), nullable=False)
    provider_user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    access_token: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    refresh_token: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_record(self) -> SocialAccountRecord:
        """Convert this ORM instance to an ORM-agnostic :class:`~pyallauth.models.base.SocialAccountRecord`."""
        return SocialAccountRecord(
            id=self.id,
            user_id=self.user_id,
            provider=self.provider,
            provider_user_id=self.provider_user_id,
            access_token=self.access_token,
            refresh_token=self.refresh_token,
            expires_at=self.expires_at,
            created_at=self.created_at,
        )


class VerificationTokenModel(Base):
    """SQLAlchemy ORM model for email verification tokens."""

    __tablename__ = "pyallauth_verification_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("pyallauth_users.id", ondelete="CASCADE"), nullable=False
    )
    token: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_record(self) -> VerificationTokenRecord:
        """Convert to ORM-agnostic record."""
        return VerificationTokenRecord(
            id=self.id,
            user_id=self.user_id,
            token=self.token,
            expires_at=self.expires_at,
            is_used=self.is_used,
            created_at=self.created_at,
        )


class PasswordResetTokenModel(Base):
    """SQLAlchemy ORM model for password reset tokens."""

    __tablename__ = "pyallauth_password_reset_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("pyallauth_users.id", ondelete="CASCADE"), nullable=False
    )
    token: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_record(self) -> PasswordResetTokenRecord:
        """Convert to ORM-agnostic record."""
        return PasswordResetTokenRecord(
            id=self.id,
            user_id=self.user_id,
            token=self.token,
            expires_at=self.expires_at,
            is_used=self.is_used,
            created_at=self.created_at,
        )


class RefreshTokenModel(Base):
    """SQLAlchemy ORM model for stored JWT refresh tokens."""

    __tablename__ = "pyallauth_refresh_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("pyallauth_users.id", ondelete="CASCADE"), nullable=False
    )
    # Store the full JWT string. We use it as the lookup key rather than
    # a secondary hash because the JWT is already a random opaque value
    # and the table is only ever queried by exact token string.
    token: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    is_blacklisted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_record(self) -> RefreshTokenRecord:
        """Convert to ORM-agnostic record."""
        return RefreshTokenRecord(
            id=self.id,
            user_id=self.user_id,
            token=self.token,
            is_blacklisted=self.is_blacklisted,
            expires_at=self.expires_at,
            created_at=self.created_at,
        )


# --------------------------------------------------------------------------- #
# Engine / session factory helpers                                             #
# --------------------------------------------------------------------------- #


def make_engine(database_url: str, **kwargs: object) -> AsyncEngine:
    """
    Create an async SQLAlchemy engine.

    Args:
        database_url: An async-compatible database URL, e.g.
            ``"postgresql+asyncpg://user:pass@host/db"`` or
            ``"sqlite+aiosqlite:///./test.db"``.
        **kwargs: Extra keyword arguments forwarded to
            :func:`sqlalchemy.ext.asyncio.create_async_engine`.

    Returns:
        A configured :class:`~sqlalchemy.ext.asyncio.AsyncEngine`.
    """
    return create_async_engine(database_url, **kwargs)


def make_session_factory(engine: AsyncEngine) -> sessionmaker:
    """
    Create a session factory bound to the given async engine.

    Args:
        engine: The async SQLAlchemy engine.

    Returns:
        A ``sessionmaker`` configured to produce
        :class:`~sqlalchemy.ext.asyncio.AsyncSession` instances with
        ``expire_on_commit=False`` (important for async — ORM objects must
        not be lazily loaded after the session commits).
    """
    return sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def create_tables(engine: AsyncEngine) -> None:
    """
    Create all pyallauth database tables.

    This is a convenience helper for the example app and test suite. In a
    production application, use Alembic migrations instead.

    Args:
        engine: The async SQLAlchemy engine to create tables on.
    """
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


# --------------------------------------------------------------------------- #
# Concrete SQLAlchemy adapter                                                  #
# --------------------------------------------------------------------------- #


class SQLAlchemyAdapter(AbstractUserAdapter):
    """
    SQLAlchemy 2.x async implementation of :class:`~pyallauth.models.base.AbstractUserAdapter`.

    This adapter owns a session factory and creates a new session for each
    operation. Each method opens a session, performs its query, commits (for
    writes), and closes the session via ``async with``.

    Args:
        session_factory: A ``sessionmaker`` bound to an :class:`AsyncEngine`.

    Example::

        engine = make_engine("sqlite+aiosqlite:///:memory:")
        factory = make_session_factory(engine)
        adapter = SQLAlchemyAdapter(factory)
    """

    def __init__(self, session_factory: sessionmaker) -> None:
        self._session_factory = session_factory

    # Internal context manager helper — reduces boilerplate in every method.
    def _session(self) -> AsyncGenerator[AsyncSession, None]:
        return self._session_factory()

    # ------------------------------------------------------------------ #
    # User operations                                                      #
    # ------------------------------------------------------------------ #

    async def get_user_by_email(self, email: str) -> UserRecord | None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(UserModel).where(UserModel.email == email.lower())
            )
            user = result.scalar_one_or_none()
            return user.to_record() if user else None

    async def get_user_by_id(self, user_id: int | str) -> UserRecord | None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(UserModel).where(UserModel.id == user_id)
            )
            user = result.scalar_one_or_none()
            return user.to_record() if user else None

    async def create_user(
        self,
        email: str,
        hashed_password: str | None,
        full_name: str | None = None,
        is_verified: bool = False,
    ) -> UserRecord:
        async with self._session_factory() as session:
            user = UserModel(
                email=email.lower(),
                hashed_password=hashed_password,
                full_name=full_name,
                is_verified=is_verified,
                is_active=True,
            )
            session.add(user)
            await session.commit()
            await session.refresh(user)
            return user.to_record()

    async def update_user(self, user_id: int | str, **fields: object) -> UserRecord:
        async with self._session_factory() as session:
            result = await session.execute(
                select(UserModel).where(UserModel.id == user_id)
            )
            user = result.scalar_one_or_none()
            if user is None:
                from pyallauth.exceptions import NotFoundError
                raise NotFoundError(f"User {user_id} not found.")

            for key, value in fields.items():
                setattr(user, key, value)

            # Manually update the timestamp since SQLAlchemy's onupdate
            # only fires on column-level UPDATE statements, not attribute sets.
            user.updated_at = datetime.now(timezone.utc)

            await session.commit()
            await session.refresh(user)
            return user.to_record()

    # ------------------------------------------------------------------ #
    # Social account operations                                            #
    # ------------------------------------------------------------------ #

    async def get_social_account(
        self, provider: str, provider_user_id: str
    ) -> SocialAccountRecord | None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(SocialAccountModel).where(
                    SocialAccountModel.provider == provider,
                    SocialAccountModel.provider_user_id == provider_user_id,
                )
            )
            account = result.scalar_one_or_none()
            return account.to_record() if account else None

    async def get_social_accounts_for_user(
        self, user_id: int | str
    ) -> list[SocialAccountRecord]:
        async with self._session_factory() as session:
            result = await session.execute(
                select(SocialAccountModel).where(
                    SocialAccountModel.user_id == user_id
                )
            )
            return [row.to_record() for row in result.scalars().all()]

    async def create_social_account(
        self,
        user_id: int | str,
        provider: str,
        provider_user_id: str,
        access_token: str | None = None,
        refresh_token: str | None = None,
        expires_at: datetime | None = None,
    ) -> SocialAccountRecord:
        async with self._session_factory() as session:
            account = SocialAccountModel(
                user_id=user_id,
                provider=provider,
                provider_user_id=provider_user_id,
                access_token=access_token,
                refresh_token=refresh_token,
                expires_at=expires_at,
            )
            session.add(account)
            await session.commit()
            await session.refresh(account)
            return account.to_record()

    async def delete_social_account(self, account_id: int | str) -> None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(SocialAccountModel).where(SocialAccountModel.id == account_id)
            )
            account = result.scalar_one_or_none()
            if account is None:
                from pyallauth.exceptions import NotFoundError
                raise NotFoundError(f"Social account {account_id} not found.")
            await session.delete(account)
            await session.commit()

    # ------------------------------------------------------------------ #
    # Verification token operations                                        #
    # ------------------------------------------------------------------ #

    async def create_verification_token(
        self, user_id: int | str, token: str, expires_at: datetime
    ) -> VerificationTokenRecord:
        async with self._session_factory() as session:
            vt = VerificationTokenModel(
                user_id=user_id,
                token=token,
                expires_at=expires_at,
            )
            session.add(vt)
            await session.commit()
            await session.refresh(vt)
            return vt.to_record()

    async def get_verification_token(
        self, token: str
    ) -> VerificationTokenRecord | None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(VerificationTokenModel).where(
                    VerificationTokenModel.token == token
                )
            )
            vt = result.scalar_one_or_none()
            return vt.to_record() if vt else None

    async def mark_verification_token_used(self, token_id: int | str) -> None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(VerificationTokenModel).where(
                    VerificationTokenModel.id == token_id
                )
            )
            vt = result.scalar_one_or_none()
            if vt:
                vt.is_used = True
                await session.commit()

    # ------------------------------------------------------------------ #
    # Password reset token operations                                      #
    # ------------------------------------------------------------------ #

    async def create_password_reset_token(
        self, user_id: int | str, token: str, expires_at: datetime
    ) -> PasswordResetTokenRecord:
        async with self._session_factory() as session:
            prt = PasswordResetTokenModel(
                user_id=user_id,
                token=token,
                expires_at=expires_at,
            )
            session.add(prt)
            await session.commit()
            await session.refresh(prt)
            return prt.to_record()

    async def get_password_reset_token(
        self, token: str
    ) -> PasswordResetTokenRecord | None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(PasswordResetTokenModel).where(
                    PasswordResetTokenModel.token == token
                )
            )
            prt = result.scalar_one_or_none()
            return prt.to_record() if prt else None

    async def mark_password_reset_token_used(self, token_id: int | str) -> None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(PasswordResetTokenModel).where(
                    PasswordResetTokenModel.id == token_id
                )
            )
            prt = result.scalar_one_or_none()
            if prt:
                prt.is_used = True
                await session.commit()

    # ------------------------------------------------------------------ #
    # Refresh token operations                                             #
    # ------------------------------------------------------------------ #

    async def create_refresh_token(
        self, user_id: int | str, token: str, expires_at: datetime
    ) -> RefreshTokenRecord:
        async with self._session_factory() as session:
            rt = RefreshTokenModel(
                user_id=user_id,
                token=token,
                expires_at=expires_at,
            )
            session.add(rt)
            await session.commit()
            await session.refresh(rt)
            return rt.to_record()

    async def get_refresh_token(self, token: str) -> RefreshTokenRecord | None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(RefreshTokenModel).where(RefreshTokenModel.token == token)
            )
            rt = result.scalar_one_or_none()
            return rt.to_record() if rt else None

    async def blacklist_refresh_token(self, token_id: int | str) -> None:
        async with self._session_factory() as session:
            result = await session.execute(
                select(RefreshTokenModel).where(RefreshTokenModel.id == token_id)
            )
            rt = result.scalar_one_or_none()
            if rt:
                rt.is_blacklisted = True
                await session.commit()

    async def delete_expired_refresh_tokens(self, user_id: int | str) -> None:
        async with self._session_factory() as session:
            now = datetime.now(timezone.utc)
            result = await session.execute(
                select(RefreshTokenModel).where(
                    RefreshTokenModel.user_id == user_id,
                    RefreshTokenModel.expires_at < now,
                )
            )
            for rt in result.scalars().all():
                await session.delete(rt)
            await session.commit()
