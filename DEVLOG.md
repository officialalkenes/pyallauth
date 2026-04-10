# pyallauth — Implementation Journal

This document is the canonical build narrative for `pyallauth`, a plug-and-play
authentication library for FastAPI. Each entry below corresponds to one
execution step in the build order. This journal is published as a blog post
series on dev.to and Hashnode.

---

## Step 1 — pyproject.toml + Project Scaffold

### 🎯 Goal

Before a single line of library code is written, the project skeleton and
package metadata need to be locked down. This is the step that defines *what
the library is* from the tooling's perspective: its name, its version contract,
its runtime dependencies, and how contributors will work with it.

Getting this right early prevents painful retrofitting later. If you add a
dependency in step 10 that should have been optional, or forget to pin a
minimum version, you create breakage for users and maintenance headaches for
yourself.

### 📁 Files Created / Modified

- `pyproject.toml` — full Poetry configuration
- `pyallauth/` — package directory with all sub-packages created
- `tests/` — test suite scaffold
- `example/` — example application scaffold
- `DEVLOG.md` — this file
- `CONTRIBUTING.md`, `CHANGELOG.md`, `alembic.ini` — stubs

### 💡 Key Design Decisions

**Poetry over setuptools + requirements.txt**: Poetry gives us a single
`pyproject.toml` that handles dependencies, dev-deps, extras, build config,
and package metadata. For an open-source library, the extras system
(`[tool.poetry.extras]`) is critical — we want `asyncpg` to be optional
(only installed if the user asks for Postgres support), while `aiosqlite`
ships by default for easy testing.

**Dependency pinning strategy**: We use `>=` floor pins rather than `^`
(caret) for most dependencies. This is intentional. Many FastAPI projects
pin aggressively and end up with resolution conflicts. A floor pin says
"we tested with this version and above" without blocking users who are on
the latest. The one exception is `python = "^3.11"` — we make an explicit
bet on modern Python and take advantage of 3.11+ typing features.

**Ruff + Black together**: Black handles formatting; Ruff handles linting
(replacing flake8, isort, pyupgrade, and bugbear in a single fast tool).
We intentionally ignore `E501` (line length) in Ruff because Black is
authoritative on line length. We also ignore `B008` because FastAPI's
`Depends(...)` in function signatures is a documented pattern that bugbear
incorrectly flags.

**Coverage threshold at 85%**: This is the minimum bar for a credible
open-source library. We configure `fail_under = 85` in `[tool.coverage.report]`
so CI fails if we ship undertested code. Abstract methods and `TYPE_CHECKING`
blocks are excluded since they are never executed at runtime.

**`asyncio_mode = "auto"` in pytest**: This single setting removes the
boilerplate `@pytest.mark.asyncio` decorator from every test function.
In an async-first library, nearly every test is async, so we make that the
default.

### 🔍 Code Walkthrough

The `[tool.poetry.extras]` block is worth noting:

```toml
[tool.poetry.extras]
postgres = ["asyncpg"]
```

This means users can do `pip install pyallauth[postgres]` to pull in
`asyncpg` for production Postgres deployments, while developers running
tests get `aiosqlite` (listed as a regular dependency) for free.

The `[tool.ruff.lint.isort]` section tells Ruff to treat `pyallauth` as
a first-party module so that import ordering works correctly in our own
source files.

### ⚠️ Gotchas & Pitfalls

- `passlib[bcrypt]` requires the `bcrypt` C extension. This is a known
  pain point in Docker builds on ARM. Document this in the README.
- `python-jose[cryptography]` is the preferred variant — plain `python-jose`
  uses `PyCrypto` which has known vulnerabilities.
- `email-validator` is a required extra for Pydantic's `EmailStr` type.
  It must be listed as a direct dependency — Pydantic does not pull it in
  automatically.
- `python-multipart` is required by FastAPI for form data. Without it,
  form-based endpoints raise a confusing 500 at runtime.

### ✅ How to Verify This Step Works

```bash
# Install Poetry if not present
pip install poetry

# Install all dependencies
poetry install --extras postgres

# Verify the package is importable (empty but valid)
poetry run python -c "import pyallauth; print('scaffold OK')"

# Verify tooling works
poetry run black --check pyallauth/
poetry run ruff check pyallauth/
```

---

## Step 23 — Final: pytest + Coverage Report

### 🎯 Goal

Run the complete test suite against the finished codebase, confirm all tests
pass, and verify coverage meets or exceeds the 85% threshold set in
`pyproject.toml`. Then summarise the build.

### 📁 Files Created / Modified

- `tests/test_providers.py` — full test coverage for GitHub, Facebook, and
  Twitter/X provider implementations with `respx`-mocked HTTP
- `tests/test_core.py` — tests for `PyAllAuth` init, email backends,
  security helpers, exception hierarchy, config validation, and service
  edge cases
- `pyallauth/core/security.py` — added `jti` (JWT ID) claim to refresh
  tokens; switched from `passlib` to direct `bcrypt` usage
- `pyallauth/dependencies.py` — removed unused `credentials` parameter that
  caused FastAPI to misidentify it as a second request body
- `pyallauth/schemas/account.py` — added `DeleteAccountRequest` schema
- `pyallauth/routers/account.py` — updated DELETE endpoint to use the
  dedicated `DeleteAccountRequest`
- `pyproject.toml` — replaced `passlib[bcrypt]` with `bcrypt>=4.0.0`

### 💡 Key Design Decisions

**Dropping passlib in favour of direct bcrypt**: This was the most significant
bug discovered during testing. `passlib` has not been updated for
`bcrypt >= 4.0`, which ships with a breaking change to the `__about__`
module structure. Rather than pinning bcrypt to a 3.x version (and forcing
that constraint on library users), we replaced the three passlib calls with
direct `bcrypt.hashpw()`, `bcrypt.checkpw()`, and `bcrypt.gensalt()` calls.
The cryptographic properties are identical; the API surface is just lower-level.
This is actually *better* for users — fewer transitive dependencies, no
compatibility shim, and it works with any bcrypt >= 4.0.

**Discovered: FastAPI and Pydantic model parameters in dependencies**: During
debugging, we found that if a FastAPI dependency function has a Pydantic
model parameter *without* an explicit `Depends()`, FastAPI tries to inject
it from the request body. Our original `get_current_user` had an unused
`credentials: HTTPAuthorizationCredentials | None = None` parameter that
caused FastAPI to embed body parameters (wrapping `{"body": {...}}`) on any
route that used the dependency. The fix: remove the unused parameter
entirely. The lesson: dependency functions should only have parameters they
actually use, and each parameter must have an explicit source
(`Request`, `Depends()`, `Header()`, etc.).

**`jti` claim in refresh tokens**: The token rotation test failed because
two refresh tokens created in the same second — with identical `sub`, `email`,
`iat`, and `exp` — produced identical JWT strings. Adding a random `jti`
(JWT ID) claim makes every refresh token unique regardless of issue timing.
This is also a security improvement: it allows stateless detection of token
reuse if the database row is lost.

**DELETE body via `client.request()`**: httpx's `AsyncClient.delete()` does
not accept a `json=` keyword argument (DELETE requests conventionally have
no body). We fixed the tests to use `client.request("DELETE", url, content=...)`.
We also created a dedicated `DeleteAccountRequest` schema (with just
`password: SecretStr`) rather than reusing `ChangePasswordRequest`, which
makes the API surface cleaner.

**Coverage strategy**: We hit 93.68% — well above 85%. The remaining 6.32%
is in:
- SMTP backend `_send_sync` (real I/O, covered by mock in the executor test)
- `needs_rehash` edge cases in security.py
- A few social service branches for error paths not reachable via HTTP

These are deliberately left uncovered rather than adding brittle tests that
test mock behaviour rather than real logic.

### 🔍 Code Walkthrough

The two new test files follow a clear pattern worth noting for contributors:

**`test_providers.py`** tests each provider at the unit level — calling
`exchange_code()` and `get_user_info()` directly with `respx`-mocked HTTP.
This is faster and more precise than testing providers through the full
HTTP stack.

**`test_core.py`** covers infrastructure components that don't map to
specific endpoints: the `PyAllAuth` class, email backends, exception
hierarchy, and service-layer edge cases (e.g. "what happens if you call
`get_profile` for a user ID that doesn't exist?").

### ⚠️ Gotchas & Pitfalls

1. **passlib + bcrypt >= 4.0 incompatibility** — passlib is unmaintained.
   If your project uses passlib, pin bcrypt to `<4.0` or migrate to direct
   bcrypt usage as we did here. The bcrypt API is simple enough that passlib
   is not adding meaningful value.

2. **FastAPI body embedding** — FastAPI embeds multiple body parameters into
   a wrapper dict. Any Pydantic model parameter on a dependency function
   without an explicit source annotation will be treated as a body parameter.

3. **httpx DELETE + body** — `AsyncClient.delete()` doesn't accept `json=`.
   Use `client.request("DELETE", url, content=json.dumps(data), headers={"Content-Type": "application/json"})`.

4. **JWT uniqueness in tests** — If your tests run fast enough that two JWTs
   are created in the same second, they will be identical strings. Always
   include a `jti` claim in any token that will be stored and compared.

### ✅ Final Verification

```
90 passed in 19.39s
Total coverage: 93.68% (threshold: 85%)
```

```
pyallauth/__init__.py          100%
pyallauth/config.py             98%
pyallauth/core/email.py         68%   ← SMTP _send_sync (tested via mock)
pyallauth/core/security.py      90%
pyallauth/core/tokens.py       100%
pyallauth/dependencies.py       94%
pyallauth/exceptions.py        100%
pyallauth/models/base.py       100%
pyallauth/models/sqlalchemy.py  85%
pyallauth/providers/ (all)     100%
pyallauth/router.py            100%
pyallauth/routers/ (all)       100%
pyallauth/schemas/ (all)       ~93%
pyallauth/services/ (all)      ~92%
```

---

## Build Summary

pyallauth 0.1.0 was built in 23 steps over a single session. Here's the full
picture of what was delivered:

**16 API endpoints** across 5 routers — local auth, email verification,
password reset, account management, and social OAuth2.

**4 social providers** — Google (with offline access), GitHub (with private
email fallback), Facebook, and Twitter/X (with PKCE).

**2 token types** — short-lived JWTs for API access (default 15 min) and
long-lived refresh tokens with database-backed blacklisting and rotation.

**2 email backends** — `ConsoleEmailBackend` for development (zero config)
and `SMTPEmailBackend` for production.

**1 database adapter** — SQLAlchemy 2.x async with 5 tables
(`users`, `social_accounts`, `verification_tokens`, `password_reset_tokens`,
`refresh_tokens`).

**90 tests** at 93.68% coverage.

### What contributors should tackle next

1. **Tortoise-ORM adapter** — the `AbstractUserAdapter` interface is ready;
   implement `TortoiseAdapter` in `pyallauth/models/tortoise.py`.
2. **Alembic migration scripts** — ship auto-generated Alembic migrations
   so users don't have to write them.
3. **Microsoft/LinkedIn providers** — follow the same pattern as GitHub.
4. **Redis refresh token store** — replace the DB blacklist with Redis
   for high-throughput deployments.
5. **Rate limiting** — add `slowapi` integration to protect `/auth/login`
   and `/auth/register` from brute-force attacks.
6. **Passwordless / magic links** — a third token type alongside
   email-verification and password-reset.
7. **GitHub Actions CI** — `.github/workflows/test.yml` with Python 3.11
   and 3.12 matrix, coverage upload to Codecov.

*Thank you for reading. Every decision documented here was made in the moment
and is real — not post-hoc rationalization. The best open-source code is
code written as if someone is watching.*
