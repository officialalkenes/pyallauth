# Contributing to pyallauth

Thank you for considering a contribution to pyallauth! This document covers
everything you need to go from zero to a merged pull request.

---

## Table of Contents

1. [Local Development Setup](#local-development-setup)
2. [Running Tests](#running-tests)
3. [Code Style](#code-style)
4. [Branch Naming Convention](#branch-naming-convention)
5. [Pull Request Checklist](#pull-request-checklist)
6. [Adding a New OAuth2 Provider](#adding-a-new-oauth2-provider)
7. [Adding a New ORM Adapter](#adding-a-new-orm-adapter)
8. [Reporting Bugs](#reporting-bugs)

---

## Local Development Setup

**Prerequisites**: Python 3.11+, Poetry 1.7+.

```bash
# 1. Fork and clone the repository
git clone https://github.com/officialalkenes/pyallauth.git
cd pyallauth

# 2. Install all dependencies (including dev extras)
poetry install --extras postgres

# 3. Install pre-commit hooks
poetry run pre-commit install

# 4. Verify the setup
poetry run pytest
```

That's it. No Docker, no external services required — tests use an
in-memory SQLite database.

---

## Running Tests

```bash
# Run the full test suite
poetry run pytest

# Run with coverage report
poetry run pytest --cov=pyallauth --cov-report=term-missing

# Run a specific test file
poetry run pytest tests/test_register.py -v

# Run a specific test
poetry run pytest tests/test_login.py::test_login_success -v
```

**Coverage requirement**: PRs must not lower coverage below 85%. The CI
pipeline enforces this with `--cov-fail-under=85`.

---

## Code Style

We use **Black** for formatting and **Ruff** for linting. Both run as
pre-commit hooks and in CI.

```bash
# Format code
poetry run black pyallauth/ tests/

# Lint
poetry run ruff check pyallauth/ tests/

# Fix auto-fixable issues
poetry run ruff check --fix pyallauth/ tests/
```

### Documentation requirements

Every public function and class must have a Google-style docstring with:

- A one-line summary.
- An `Args:` section for every parameter.
- A `Returns:` section.
- A `Raises:` section for any exceptions that can be raised.

```python
def my_function(foo: str, bar: int = 0) -> bool:
    """
    One-line summary.

    Args:
        foo: Description of foo.
        bar: Description of bar. Defaults to 0.

    Returns:
        True if the operation succeeded.

    Raises:
        ValueError: If foo is empty.
    """
```

### Type hints

Complete type hints are required on every function signature. Use `from __future__ import annotations`
at the top of every file to enable postponed evaluation.

---

## Branch Naming Convention

| Type | Pattern | Example |
|------|---------|---------|
| New feature | `feat/<short-description>` | `feat/tortoise-orm-adapter` |
| Bug fix | `fix/<short-description>` | `fix/token-expiry-timezone` |
| Documentation | `docs/<short-description>` | `docs/social-provider-guide` |
| Refactor | `refactor/<short-description>` | `refactor/email-service` |
| Chore / dependency | `chore/<short-description>` | `chore/bump-pydantic` |

All branches should be cut from `main`.

---

## Pull Request Checklist

Before opening a PR, confirm all of the following:

- [ ] All existing tests pass (`poetry run pytest`)
- [ ] New tests cover the new/changed behaviour
- [ ] Coverage is ≥ 85% (`poetry run pytest --cov=pyallauth --cov-fail-under=85`)
- [ ] Code is formatted (`poetry run black --check pyallauth/ tests/`)
- [ ] Linter passes (`poetry run ruff check pyallauth/ tests/`)
- [ ] New public functions/classes have full docstrings
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]`
- [ ] PR description explains *what* and *why* (not just *what*)

---

## Adding a New OAuth2 Provider

1. Create `pyallauth/providers/yourprovider.py`.
2. Subclass `AbstractOAuth2Provider` and implement:
   - `name` (class attribute)
   - `authorization_url`, `token_url`, `userinfo_url`, `scopes`
   - `async def exchange_code(self, code, redirect_uri) -> dict`
   - `async def get_user_info(self, access_token) -> dict`
     - Must return `{"email": ..., "provider_user_id": ..., "name": ...}`
3. Add credentials to `PyallauthConfig` (`yourprovider_client_id`,
   `yourprovider_client_secret`).
4. Register the provider in `PyAllAuth._build_providers()`.
5. Write tests in `tests/test_social_auth.py` with `respx` mocking all
   outbound HTTP calls.
6. Add a setup guide to the README under "Social Provider Setup".

---

## Adding a New ORM Adapter

1. Create `pyallauth/models/yourorm.py`.
2. Subclass `AbstractUserAdapter` and implement every abstract method.
3. Write tests that cover the adapter independently (not via the HTTP
   layer) using your ORM's testing utilities.
4. Document the adapter in the README under "Custom Adapter Guide".

---

## Reporting Bugs

Please open an issue on GitHub with:

- Python version
- pyallauth version (`python -c "import pyallauth; print(pyallauth.__version__)"`)
- Minimal reproduction case
- Expected vs. actual behaviour
- Relevant stack trace

---

Thank you for helping make pyallauth better! 🙏
