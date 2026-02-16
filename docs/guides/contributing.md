# Contributing to Winxploit

Thank you for your interest in contributing to Winxploit. This document
describes the code standards, development workflow, and submission process
for contributions.

---

## Table of Contents

1. [Code Standards](#code-standards)
2. [Development Setup](#development-setup)
3. [Naming Conventions](#naming-conventions)
4. [Pull Request Process](#pull-request-process)
5. [Testing Requirements](#testing-requirements)
6. [Module Contribution Workflow](#module-contribution-workflow)
7. [Issue Reporting](#issue-reporting)
8. [Code of Conduct](#code-of-conduct)

---

## Code Standards

### Language and Runtime

- **Python 3.11+** is required. Use modern syntax (match/case, StrEnum,
  `X | Y` union types, etc.)
- **Type hints** are mandatory on all public functions and methods.
  Use `from __future__ import annotations` at the top of every file.
- **Async** is the default for all I/O-bound operations. Use `async def`
  and `await` throughout the transport, session, database, and module layers.

### Style

- **Line length:** 120 characters maximum (configured in ruff)
- **Formatter:** ruff format (enforced by pre-commit)
- **Linter:** ruff check with select rules: E, F, W, I, N, UP, B, A, SIM, TCH
- **Type checker:** mypy with strict mode (`disallow_untyped_defs: true`)
- **Docstrings:** Required for all public classes, methods, and functions.
  Use Google or NumPy style.

### Imports

- Sort imports with `isort` (integrated into ruff via the `I` rule)
- Use absolute imports: `from winxploit.core.module_base import BaseModule`
- Use `TYPE_CHECKING` guards for import-cycle-prone types

### Error Handling

- Raise framework-specific exceptions from `winxploit.core.exceptions`
- Never use bare `except:` -- always catch specific exception types
- Log exceptions with `logger.exception()` in catch blocks

### Logging

- Use `logging.getLogger(__name__)` in every module
- Log at appropriate levels: DEBUG for internals, INFO for operations,
  WARNING for recoverable issues, ERROR for failures

---

## Development Setup

```bash
# Clone the repository
git clone https://github.com/hackchive-labs/winxploit.git
cd winxploit

# Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate

# Install in development mode with all dependencies
pip install -e ".[dev,full]"

# Install pre-commit hooks
pre-commit install

# Verify setup
pytest tests/ -x
mypy src/winxploit/
ruff check src/
```

---

## Naming Conventions

### Files and Directories

- `snake_case` for all Python files: `god_potato.py`, `sam_dump.py`
- `snake_case` for directories: `attack_path/`, `credential/`

### Classes

- `PascalCase` for all classes: `GodPotato`, `SamDump`, `SmbTransport`
- Transport classes: `SmbTransport`, `WinrmTransport`, `WmiTransport`,
  `SshTransport` (not `SMBTransport`)
- Database model classes: `EventLog` (not `Event`), `ArtifactRecord`
  (not `Artifact`)

### Functions and Methods

- `snake_case` for all functions and methods
- Async methods: prefix with the operation (e.g., `async def execute()`,
  `async def check()`)
- Private methods: single underscore prefix (`_parse_output()`)
- Test functions: `test_<description>()` (pytest convention)

### Constants

- `UPPER_SNAKE_CASE` for module-level constants
- Enum members: `UPPER_SNAKE_CASE`

### Module Names (Metadata)

- Use path format: `category/subcategory/name`
- Examples: `escalation/potato/godpotato`, `credential/lsass/secretsdump`

### Options

- `UPPER_SNAKE_CASE` for option names: `RHOST`, `RPORT`, `COMMAND`

---

## Pull Request Process

### Before Submitting

1. **Create a feature branch** from `main`:
   ```bash
   git checkout -b feature/my-new-module
   ```

2. **Make your changes** following the code standards above.

3. **Write tests** for all new functionality (see Testing Requirements).

4. **Run the full validation suite:**
   ```bash
   # Linting
   ruff check src/

   # Type checking
   mypy src/winxploit/

   # Tests
   pytest tests/ -x --cov=src/winxploit

   # Syntax check
   python -m py_compile src/winxploit/path/to/your/file.py
   ```

5. **Ensure coverage** does not drop below 60% (configured in pyproject.toml).

### Submission

1. Push your branch:
   ```bash
   git push origin feature/my-new-module
   ```

2. Open a pull request against `main`.

3. Fill out the PR template:
   - Summary of changes
   - Type of change (bug fix, feature, module, refactor)
   - Testing performed
   - Checklist: tests pass, types check, lint clean, docs updated

### Review

- All PRs require at least one approving review
- CI must pass (linting, type checking, tests)
- New modules require a security review for OPSEC compliance

---

## Testing Requirements

### Minimum Requirements

- All new modules must have unit tests
- All new core functionality must have unit tests
- Integration tests are required for transport and database changes
- Test coverage must not decrease

### Test Structure

```
tests/
  core/           # Core engine tests
  console/        # Console command tests
  transport/      # Transport tests
  session/        # Session management tests
  credentials/    # Credential store tests
  database/       # Database model and repository tests
  modules/        # Module-specific tests
  opsec/          # OPSEC engine tests
  attack_path/    # Attack path engine tests
  api/            # API endpoint tests
  integration/    # End-to-end integration tests
```

### Test Patterns

```python
import pytest
from unittest.mock import AsyncMock

@pytest.fixture
def mock_session():
    session = AsyncMock()
    session.session_id = 1
    session.host = "10.10.10.50"
    session.transport = "smb"
    session.user_context = "ACME\\user"
    session.integrity_level = "Medium"
    return session

@pytest.mark.asyncio
async def test_module_check(mock_session):
    # Test the module's check method
    ...

@pytest.mark.unit
def test_option_validation():
    # Test option validation logic
    ...
```

### Running Tests

```bash
# All tests
pytest tests/ -x

# Specific category
pytest tests/modules/ -v

# With coverage
pytest tests/ --cov=src/winxploit --cov-report=html

# Only unit tests
pytest tests/ -m unit

# Only fast tests (skip slow)
pytest tests/ -m "not slow"
```

---

## Module Contribution Workflow

### 1. Plan

- Identify the technique and its MITRE ATT&CK mapping
- Determine the appropriate category and subcategory
- Assess the OPSEC rating
- Check if similar modules already exist

### 2. Implement

- Create the module file in the correct directory
- Inherit from `BaseModule`
- Set all metadata attributes
- Implement `_register_options()`, `check()`, and `run()`
- Implement `cleanup()` if the module creates artifacts
- Track all artifacts via `Artifact` objects in the result

### 3. Test

- Write unit tests with mocked sessions
- Test both the happy path and error cases
- Test option validation
- Test the check method for vulnerable and not-vulnerable cases

### 4. Document

- Include a docstring at the module level explaining the technique
- Include references to the original tool/research
- Include MITRE ATT&CK technique IDs

### 5. Submit

- Open a PR following the process above
- Include example output in the PR description
- Note any special requirements (specific OS versions, privileges, etc.)

---

## Issue Reporting

### Bug Reports

Use the bug report template in `.github/ISSUE_TEMPLATE/bug_report.md`.
Include:

- Winxploit version
- Python version
- Operating system
- Steps to reproduce
- Expected vs. actual behavior
- Relevant log output

### Feature Requests

Use the feature request template in `.github/ISSUE_TEMPLATE/feature_request.md`.
Include:

- Description of the feature
- Use case / motivation
- Proposed implementation (if any)

### Security Issues

For security vulnerabilities in the framework itself, see `SECURITY.md`.
Do **not** open public issues for security vulnerabilities.

---

## Code of Conduct

- Be respectful and constructive in all interactions
- This is an authorized security testing tool -- contributions must be
  consistent with legal and ethical use
- Do not include offensive content in code, comments, or documentation
- Help maintain a professional and inclusive community

---

## Questions?

Open a discussion on GitHub or reach out to the maintainers at
security@hackchivelabs.io.
