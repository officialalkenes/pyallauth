"""
example/models.py
~~~~~~~~~~~~~~~~~

Example of extending the pyallauth user model with custom fields.

In a real application, you would:
1. Subclass :class:`~pyallauth.models.sqlalchemy.UserModel`.
2. Add your custom columns.
3. Pass a custom :class:`~pyallauth.models.sqlalchemy.SQLAlchemyAdapter`
   subclass (or just let pyallauth manage the ``pyallauth_users`` table and
   add a separate ``profiles`` table linked via foreign key).

For simplicity, pyallauth's built-in ``pyallauth_users`` table covers most
use cases without extension.
"""

from __future__ import annotations

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from pyallauth.models.sqlalchemy import Base, UserModel


class ExtendedUser(UserModel):
    """
    Example of a custom user model that extends the pyallauth base.

    Adds a ``phone_number`` field. To use this model, you would need to
    create a custom adapter that queries ``ExtendedUser`` instead of
    ``UserModel``, and run Alembic migrations to create the table.

    Note: The ``__tablename__`` is redeclared to override the parent's
    table name — both models share the same underlying table structure
    with the child adding extra columns.
    """

    __tablename__ = "users"  # Override the pyallauth default table name

    phone_number: Mapped[str | None] = mapped_column(String(20), nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
