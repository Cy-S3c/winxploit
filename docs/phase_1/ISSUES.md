# Phase 1 -- Foundation: Issues Tracker

> **Last Updated:** 2026-02-16
> **Open Issues:** 0 | **Closed Issues:** 5

---

## Issue Severity Levels

| Level | Label | Description |
|-------|-------|-------------|
| P0 | **CRITICAL** | Blocks all progress; must fix immediately |
| P1 | **HIGH** | Blocks a milestone; fix within 2 days |
| P2 | **MEDIUM** | Degrades functionality; fix within 1 week |
| P3 | **LOW** | Minor inconvenience; fix when convenient |
| P4 | **ENHANCEMENT** | Nice to have; backlog |

---

## Open Issues

| ID | Severity | Milestone | Title | Description | Assigned | Created | Updated |
|----|----------|-----------|-------|-------------|----------|---------|---------|
| | *No open issues* | | | | | | |

---

## Closed Issues

| ID | Severity | Milestone | Title | Resolution | Closed Date |
|----|----------|-----------|-------|------------|-------------|
| P1-001 | P1 (HIGH) | M1.1 | Python version mismatch | Changed `requires-python` from `>=3.12` to `>=3.11` in pyproject.toml | 2026-02-16 |
| P1-002 | P2 (MEDIUM) | M1.6 | Database model name mismatch | Use correct names `EventLog` (not Event), `ArtifactRecord` (not Artifact) | 2026-02-16 |
| P1-003 | P2 (MEDIUM) | M1.3 | Transport class naming convention | Use PascalCase: `SmbTransport`, `WinrmTransport`, `WmiTransport`, `SshTransport` | 2026-02-16 |
| P1-004 | P2 (MEDIUM) | M1.6 | DatabaseEngine constructor API | Use factory methods: `from_sqlite()`, `from_postgresql()`, `from_config()` | 2026-02-16 |
| P1-005 | P2 (MEDIUM) | M1.1 | EventBus.publish() signature | Use `publish('event.name', data={...})` or `publish_event(event)` for pre-built Events | 2026-02-16 |

---

### P1-001: Python version mismatch

**Severity:** P1 (HIGH)
**Milestone:** M1.1
**Status:** Closed
**Created:** 2026-02-16
**Closed:** 2026-02-16

#### Description
System has Python 3.11.2 but pyproject.toml specified `requires-python = ">=3.12"`, preventing installation and development on the target environment.

#### Root Cause
Original pyproject.toml was written targeting Python 3.12+ but the development environment runs Python 3.11.2.

#### Resolution
Changed `requires-python` from `">=3.12"` to `">=3.11"` in pyproject.toml. All Phase 1 code is compatible with Python 3.11+.

---

### P1-002: Database model name mismatch

**Severity:** P2 (MEDIUM)
**Milestone:** M1.6
**Status:** Closed
**Created:** 2026-02-16
**Closed:** 2026-02-16

#### Description
Validation code tried to import `Event` from `database.models` but the actual class is named `EventLog`. Similarly, `Artifact` is actually `ArtifactRecord`.

#### Root Cause
Initial design documents used shorter names (`Event`, `Artifact`) but the implementation used more descriptive names (`EventLog`, `ArtifactRecord`) to avoid ambiguity with the core `Event` class and generic artifact concepts.

#### Resolution
Use correct model names throughout: `EventLog` (not `Event`) and `ArtifactRecord` (not `Artifact`).

---

### P1-003: Transport class naming convention

**Severity:** P2 (MEDIUM)
**Milestone:** M1.3
**Status:** Closed
**Created:** 2026-02-16
**Closed:** 2026-02-16

#### Description
Validation code tried to use `SMBTransport` (all-caps acronym style) but the actual implementation uses PascalCase for all transport classes.

#### Root Cause
Inconsistency between design docs (which used all-caps acronyms like `SMB`, `WMI`) and the implementation which followed strict PascalCase convention.

#### Resolution
Use correct PascalCase naming throughout: `SmbTransport`, `WinrmTransport`, `WmiTransport`, `SshTransport`.

---

### P1-004: DatabaseEngine constructor API

**Severity:** P2 (MEDIUM)
**Milestone:** M1.6
**Status:** Closed
**Created:** 2026-02-16
**Closed:** 2026-02-16

#### Description
Validation code passed a raw URL string to the `DatabaseEngine()` constructor, but it expects an `AsyncEngine` object, not a connection string.

#### Root Cause
The constructor was designed to accept a pre-configured SQLAlchemy `AsyncEngine` for flexibility, while factory methods provide the convenient string-based initialization.

#### Resolution
Use factory methods instead of direct construction: `DatabaseEngine.from_sqlite(path)`, `DatabaseEngine.from_postgresql(url)`, or `DatabaseEngine.from_config(config)`.

---

### P1-005: EventBus.publish() signature

**Severity:** P2 (MEDIUM)
**Milestone:** M1.1
**Status:** Closed
**Created:** 2026-02-16
**Closed:** 2026-02-16

#### Description
Validation code called `publish(Event(...))` but `publish()` takes `name: str` as its first argument, not an `Event` object.

#### Root Cause
Two distinct APIs exist: `publish(name, data={...})` for simple event emission, and `publish_event(event)` for pre-constructed `Event` objects. Validation code conflated the two.

#### Resolution
Use `publish('event.name', data={...})` for simple events or `publish_event(event)` for pre-built Event objects.

---

## Issue Template

When adding a new issue, use this template:

```markdown
### ISS-XXX: [Title]

**Severity:** P0/P1/P2/P3/P4
**Milestone:** M1.X
**Status:** Open / In Progress / Resolved / Closed
**Assigned:** [name]
**Created:** YYYY-MM-DD
**Updated:** YYYY-MM-DD

#### Description
[Detailed description of the issue]

#### Steps to Reproduce
1. [Step 1]
2. [Step 2]
3. [Step 3]

#### Expected Behavior
[What should happen]

#### Actual Behavior
[What actually happens]

#### Root Cause
[Analysis of why this happens - fill in during investigation]

#### Resolution
[How it was fixed - fill in when resolved]

#### Related
- Blocked by: ISS-XXX
- Blocks: ISS-XXX
- Related: ISS-XXX
```

---

## Known Technical Debt

| # | Area | Description | Priority | Planned Resolution |
|---|------|-------------|----------|--------------------|
| | *None yet* | | | |

---

## Design Decisions Log

Record significant design decisions and their rationale here as they arise during Phase 1 development.

| # | Date | Decision | Rationale | Alternatives Considered |
|---|------|----------|-----------|------------------------|
| DD-001 | 2026-02-16 | Use SQLAlchemy 2.0 async API | Native async support, mature ORM, PostgreSQL + SQLite | Tortoise ORM (less mature), raw asyncpg (no ORM), Peewee (no async) |
| DD-002 | 2026-02-16 | Use prompt_toolkit for console | Rich completion API, async support, Metasploit-like UX | cmd2 (simpler but limited), Click REPL (no completion), IPython (too heavy) |
| DD-003 | 2026-02-16 | Use Fernet for credential encryption | Simple symmetric encryption, part of cryptography package | AES-GCM (more complex key management), GPG (external dependency) |
| DD-004 | 2026-02-16 | Use structlog for logging | Structured JSON logs, easy filtering, good async support (note: actual implementation uses Rich logging) | stdlib logging (less structured), loguru (extra dependency) |
| DD-005 | 2026-02-16 | Async-first transport layer | Multiple concurrent sessions, non-blocking I/O | Threading (GIL issues), multiprocessing (complexity) |
| DD-006 | 2026-02-16 | Module lifecycle: check/run/cleanup | Consistent execution pattern across all modules; check validates preconditions, run executes payload, cleanup handles teardown | Single run() method (no validation), separate validator classes (too fragmented) |
| DD-007 | 2026-02-16 | Consolidated file structure | Merged parser/history/banner/themes into fewer files to reduce complexity and import overhead | One-file-per-concern (too many small files), monolithic single file (too large) |
| DD-008 | 2026-02-16 | Combined module_registry into module_loader | Search capabilities integrated into loader eliminates need for separate registry; single source of truth for module discovery and lookup | Separate registry + loader (extra indirection), global dict (no encapsulation) |
| DD-009 | 2026-02-16 | Job/JobManager instead of separate interactive.py/upgrade.py | Unified background task management handles both interactive sessions and upgrade operations through a single job abstraction | Separate managers per task type (code duplication), raw asyncio tasks (no tracking) |
