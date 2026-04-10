# Changelog

All notable changes to pyallauth are documented here.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

*Nothing yet.*

---

## [0.1.0] — 2026-04-10

### Added

**Core Authentication**
- `POST /auth/register` — Register a new user account with email + password.
  Sends a verification email if `email_verification` is `"mandatory"` or `"optional"`.
- `POST /auth/login` — Authenticate with email and password. Returns a signed
  JWT access token (15 min default) and a refresh token (7 days default).
- `POST /auth/logout` — Blacklist the refresh token, revoking the session.
- `POST /auth/token/refresh` — Exchange a valid refresh token for a new
  access + refresh token pair (token rotation).

**Email Verification**
- `GET /auth/email/verify/{token}` — Validate a single-use verification token
  and mark the user as verified. Tokens expire in 24 hours.
- `POST /auth/email/resend` — Resend the verification email to the
  authenticated user.

**Password Reset**
- `POST /auth/password/reset` — Initiate password reset flow. Sends a reset
  email if the address is registered (always returns 200 to prevent enumeration).
- `POST /auth/password/reset/confirm` — Complete the reset with a one-time
  token and new password. Tokens expire in 1 hour.

**Account Management**
- `GET /auth/account/me` — Retrieve the authenticated user's profile.
- `PATCH /auth/account/me` — Update display name.
- `POST /auth/account/change-password` — Change password (requires current password).
- `POST /auth/account/change-email` — Change email address (requires password confirmation).
- `DELETE /auth/account/me` — Soft-delete account (sets `is_active = False`).

**Social OAuth2**
- `GET /auth/social/{provider}/login` — Get the OAuth2 authorisation URL.
- `GET /auth/social/{provider}/callback` — Handle provider callback, resolve
  or create user, return JWT pair.
- `GET /auth/social/accounts` — List linked social accounts.
- `DELETE /auth/social/accounts/{id}` — Disconnect a social account.

**Providers**
- Google OAuth2 (`openid`, `email`, `profile` scopes; offline access)
- GitHub OAuth2 (`read:user`, `user:email` scopes; private email fallback)
- Facebook OAuth2 (`email`, `public_profile` scopes)
- Twitter/X OAuth2 v2 with PKCE support

**Infrastructure**
- `PyallauthConfig` — Pydantic Settings v2 configuration with `PYALLAUTH_` env prefix.
- `AbstractUserAdapter` / `SQLAlchemyAdapter` — adapter pattern for ORM-agnostic
  database operations.
- `AbstractEmailBackend` — pluggable email sending with `ConsoleEmailBackend`
  (dev) and `SMTPEmailBackend` (production).
- JWT security with `python-jose[cryptography]` + direct `bcrypt` (>=4.0).
- Single-use opaque tokens for email verification and password reset.
- Refresh token blacklisting on logout; token rotation on refresh.
- Full async/await support via SQLAlchemy 2.x async engine + `aiosqlite`.

**Testing**
- Full test suite with `pytest-asyncio` (`asyncio_mode = "auto"`).
- In-memory SQLite database for test isolation.
- All outbound OAuth2 HTTP calls mocked with `respx`.
- Coverage ≥ 85%.

**Documentation**
- `README.md` — elevator pitch, quickstart, full endpoint reference,
  configuration table, custom model guide, social setup guide.
- `DEVLOG.md` — step-by-step implementation journal (23 entries).
- `CONTRIBUTING.md` — local setup, testing, code style, PR checklist.

[Unreleased]: https://github.com/officialalkenes/pyallauth/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/officialalkenes/pyallauth/releases/tag/v0.1.0
