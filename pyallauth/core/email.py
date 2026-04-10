"""
pyallauth.core.email
~~~~~~~~~~~~~~~~~~~~

Email sending abstraction. All transactional email flows in pyallauth go
through the :class:`AbstractEmailBackend` interface. Two concrete backends
ship out of the box:

- :class:`ConsoleEmailBackend` — prints emails to stdout. Use during
  development: no SMTP server needed, links appear directly in the terminal.
- :class:`SMTPEmailBackend` — sends real emails via STARTTLS SMTP. Use in
  production.

Adding a new backend (SendGrid, AWS SES, Postmark) is as simple as
subclassing :class:`AbstractEmailBackend` and implementing
:meth:`~AbstractEmailBackend.send_email`.

The active backend is selected by :attr:`~pyallauth.config.PyallauthConfig.email_backend`
and instantiated by :func:`get_email_backend`.
"""

from __future__ import annotations

import asyncio
import smtplib
from abc import ABC, abstractmethod
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from pyallauth.config import PyallauthConfig


class AbstractEmailBackend(ABC):
    """
    Abstract base class for email backends.

    All pyallauth email senders inherit from this class and implement
    :meth:`send_email`. This makes it trivial for contributors to add
    third-party email service integrations without touching any existing
    code — the open/closed principle in action.
    """

    @abstractmethod
    async def send_email(
        self,
        to_email: str,
        subject: str,
        html_body: str,
        text_body: str | None = None,
    ) -> None:
        """
        Send a single transactional email.

        Args:
            to_email: Recipient email address.
            subject: Email subject line.
            html_body: HTML content of the email body.
            text_body: Optional plain-text fallback. If ``None``, the HTML
                is used for both parts.

        Raises:
            Exception: Any backend-specific sending error. Callers should
                catch broadly and handle (e.g. log and swallow in non-critical
                paths, or surface to the user in critical paths like
                registration).
        """


class ConsoleEmailBackend(AbstractEmailBackend):
    """
    Development email backend that prints emails to stdout.

    This backend never sends a real email. It formats the message and
    prints it to the terminal so developers can copy-paste verification
    links without configuring an SMTP server.

    Use this backend during local development and in the test suite.
    """

    async def send_email(
        self,
        to_email: str,
        subject: str,
        html_body: str,
        text_body: str | None = None,
    ) -> None:
        """
        Print the email to stdout.

        Args:
            to_email: Recipient email address.
            subject: Email subject line.
            html_body: HTML content (printed as-is for legibility).
            text_body: Optional plain-text version (also printed if provided).
        """
        separator = "-" * 60
        print(separator)
        print(f"[pyallauth ConsoleEmailBackend]")
        print(f"To:      {to_email}")
        print(f"Subject: {subject}")
        print(separator)
        if text_body:
            print(text_body)
        else:
            print(html_body)
        print(separator)


class SMTPEmailBackend(AbstractEmailBackend):
    """
    Production email backend that sends emails via STARTTLS SMTP.

    Reads all connection details from the pyallauth configuration. The
    connection is opened and closed per email — for high-volume sending,
    consider using a dedicated transactional email service (SendGrid, SES)
    with a custom backend.

    Args:
        config: The pyallauth configuration object.
    """

    def __init__(self, config: PyallauthConfig) -> None:
        self._config = config

    async def send_email(
        self,
        to_email: str,
        subject: str,
        html_body: str,
        text_body: str | None = None,
    ) -> None:
        """
        Send the email via SMTP in a thread pool executor.

        SMTP is inherently synchronous. We run it in
        :func:`asyncio.get_event_loop().run_in_executor` so the async
        event loop is not blocked.

        Args:
            to_email: Recipient email address.
            subject: Email subject line.
            html_body: HTML content of the email body.
            text_body: Optional plain-text fallback.

        Raises:
            smtplib.SMTPException: If the SMTP server rejects the message.
        """
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None,
            self._send_sync,
            to_email,
            subject,
            html_body,
            text_body,
        )

    def _send_sync(
        self,
        to_email: str,
        subject: str,
        html_body: str,
        text_body: str | None,
    ) -> None:
        """
        Synchronous SMTP send — called from the executor.

        Args:
            to_email: Recipient email address.
            subject: Email subject line.
            html_body: HTML content.
            text_body: Plain-text fallback.
        """
        cfg = self._config

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = cfg.smtp_from_email
        msg["To"] = to_email

        plain = text_body or html_body
        msg.attach(MIMEText(plain, "plain"))
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port) as server:
            if cfg.smtp_tls:
                server.starttls()
            if cfg.smtp_user:
                server.login(cfg.smtp_user, cfg.smtp_password)
            server.sendmail(cfg.smtp_from_email, to_email, msg.as_string())


def get_email_backend(config: PyallauthConfig) -> AbstractEmailBackend:
    """
    Factory: return the correct email backend based on the configuration.

    Args:
        config: The pyallauth configuration object.

    Returns:
        An instance of the configured email backend.

    Raises:
        ValueError: If ``config.email_backend`` is not a known value
            (this should never happen if the config validator runs, but
            this guard makes the factory self-documenting).
    """
    if config.email_backend == "console":
        return ConsoleEmailBackend()
    if config.email_backend == "smtp":
        return SMTPEmailBackend(config)
    # This branch is unreachable if PyallauthConfig validation is working,
    # but we guard it explicitly so contributors know where to add new backends.
    raise ValueError(
        f"Unknown email backend: '{config.email_backend}'. "
        "Add it to core/email.py and update PyallauthConfig."
    )
