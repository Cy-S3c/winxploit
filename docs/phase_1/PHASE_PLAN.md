# Phase 1 -- Foundation (Months 1-3)

> **Status:** In Progress
> **Start Date:** 2026-02-16
> **Target Completion:** 2026-05-16
> **Phase Lead:** v0rt3x

---

## Overview

Phase 1 establishes the foundational architecture for Winxploit, a Windows Privilege Escalation Framework. This phase delivers the core engine, interactive console, multi-protocol transport layer, session management, credential storage, and database backend. Every subsequent phase depends on the stability and extensibility of these components.

The framework is built in **Python 3.12+**, runs on **Linux**, and targets **Windows** systems remotely via SMB, WinRM, WMI, and SSH transport protocols.

---

## Architecture Principles

- **Modularity:** Every component is a plugin or swappable adapter.
- **Async-First:** Transport and session layers use `asyncio` for concurrency.
- **Type Safety:** Full type hints; enforced by `mypy --strict`.
- **Test Coverage:** Minimum 80% unit test coverage for all Phase 1 code.
- **Security:** No credentials stored in plaintext; secrets encrypted at rest.
- **Separation of Concerns:** Core engine knows nothing about specific exploit techniques.

---

## Milestones

### M1.1 -- Core Engine

**Target:** Week 1-3
**Owner:** v0rt3x

#### Description
Build the central engine that loads modules, dispatches events, and manages workspaces. This is the backbone of the entire framework.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Module Loader | Dynamic module discovery and import from `modules/` tree using `importlib`. Validates module metadata, checks dependencies, handles version conflicts. |
| 2 | Module Base Class | Abstract base class `WinxploitModule` that all modules inherit. Defines `run()`, `check()`, `cleanup()` lifecycle. Provides option registration, validation, and output helpers. |
| 3 | Module Registry | Central registry mapping module paths (e.g., `recon/profiler`) to loaded module classes. Supports search, filter by type/platform/privilege level. |
| 4 | Event Bus | Publish-subscribe event system using asyncio. Events: `module.loaded`, `module.run.start`, `module.run.complete`, `session.opened`, `credential.found`, `host.discovered`, etc. |
| 5 | Workspace Manager | Multi-workspace support. Each workspace isolates hosts, sessions, credentials, loot. Default workspace is `default`. CRUD operations, import/export. |
| 6 | Configuration Manager | Layered config: defaults -> config file (`~/.winxploit/config.yml`) -> environment variables -> CLI flags. Uses `pydantic` for validation. |
| 7 | Plugin Architecture | Hook system allowing plugins to intercept events, add commands, register new module types. |
| 8 | Logging System | Structured logging with `structlog`. Log levels: DEBUG, INFO, WARNING, ERROR, CRITICAL. File + console output. Per-workspace log files. |

#### Acceptance Criteria
- [x] Module loader discovers and loads all modules from `modules/` directory tree
- [x] Module loader gracefully handles malformed modules (logs warning, skips)
- [x] Module base class enforces required metadata (name, description, author, module_type)
- [x] Event bus delivers events to all registered subscribers within 10ms
- [x] Workspace switching correctly isolates all data
- [x] Configuration changes persist across restarts
- [x] 80%+ unit test coverage for core engine
- [x] All public methods have docstrings and type annotations

#### Key Classes and Files
```
winxploit/
  core/
    __init__.py
    engine.py          # WinxploitEngine - main orchestrator
    module_loader.py   # ModuleLoader - discovers and loads modules
    module_base.py     # WinxploitModule - abstract base class
    module_registry.py # ModuleRegistry - module path -> class mapping
    event_bus.py       # EventBus - async pub/sub
    workspace.py       # WorkspaceManager - workspace CRUD
    config.py          # ConfigManager - layered configuration
    plugin.py          # PluginManager - hook system
    logging.py         # setup_logging(), structured log config
    exceptions.py      # WinxploitError, ModuleError, TransportError, etc.
    constants.py       # Framework-wide constants
```

---

### M1.2 -- Console

**Target:** Week 3-5
**Owner:** v0rt3x

#### Description
Build an interactive console using `prompt_toolkit` that provides a Metasploit-like experience with rich command parsing, tab completion, syntax highlighting, and module context management.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Console Shell | Main REPL loop using `prompt_toolkit`. Dynamic prompt showing context (workspace, active module, active session). |
| 2 | Command Parser | Command tokenizer and dispatcher. Supports positional args, keyword args, quoted strings, shell escapes (`!command`). |
| 3 | Command Registry | Decorator-based command registration. Commands define name, aliases, help text, argument spec. |
| 4 | Tab Completion | Context-aware completers: module paths, option names, option values (enum/file/host), command names, session IDs. |
| 5 | Core Commands | `use`, `set`, `unset`, `setg`, `run`/`exploit`, `back`, `info`, `search`, `show options`, `show modules`, `sessions`, `workspace`, `help`, `exit`, `history`, `banner`. |
| 6 | Output Formatting | Rich table output using `rich` library. Colorized status messages. Progress bars for long operations. |
| 7 | History | Persistent command history saved to `~/.winxploit/history`. Searchable with Ctrl+R. |
| 8 | Banner | ASCII art banner with version, module count, session count. |

#### Acceptance Criteria
- [x] Console starts within 2 seconds
- [x] Tab completion works for all registered commands, module paths, and option names
- [x] `use module/path` sets module context; `back` clears it
- [x] `set OPTION value` sets module options; `show options` displays them
- [x] `run` executes the active module with configured options
- [x] `search keyword` finds modules by name, description, or tags
- [x] `sessions -l` lists all active sessions
- [x] `workspace` command switches between workspaces
- [x] Shell escape (`!ls`) executes system commands
- [x] Console handles Ctrl+C gracefully (cancels current operation, doesn't exit)
- [x] Console handles Ctrl+D gracefully (exits with confirmation)
- [x] 80%+ unit test coverage for command parser and dispatcher

#### Key Classes and Files
```
winxploit/
  console/
    __init__.py
    shell.py           # WinxploitConsole - main REPL
    parser.py          # CommandParser - tokenizer + dispatcher
    commands/
      __init__.py
      base.py          # BaseCommand - command ABC
      core.py          # use, back, exit, help, banner
      module.py        # set, unset, setg, run, info, show
      session.py       # sessions, interact
      workspace.py     # workspace command
      search.py        # search command
      db.py            # hosts, services, creds, loot
      shell_escape.py  # ! shell command passthrough
    completer.py       # WinxploitCompleter - context-aware completion
    formatter.py       # OutputFormatter - tables, colors, progress
    history.py         # HistoryManager - persistent history
    banner.py          # Banner ASCII art and stats
    themes.py          # Color themes and prompt styles
```

---

### M1.3 -- Transport Layer

**Target:** Week 4-7
**Owner:** v0rt3x

#### Description
Implement a protocol-agnostic transport layer with adapters for SMB, WinRM, WMI, and SSH. Each adapter provides a uniform interface for command execution, file transfer, and interactive shell access on remote Windows targets.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Transport ABC | Abstract `Transport` class defining: `connect()`, `disconnect()`, `execute()`, `upload()`, `download()`, `shell()`, `check_alive()`. |
| 2 | SMB Adapter | Uses `impacket` for SMB/MSRPC. Supports NTLM and Kerberos auth. PsExec-style command execution. File read/write via SMB shares. |
| 3 | WinRM Adapter | Uses `pywinrm`. Supports Basic, NTLM, Kerberos, CredSSP auth. PowerShell and CMD execution. File transfer via Base64 encoding. |
| 4 | WMI Adapter | Uses `impacket` DCOM interface. WMI process creation for command execution. Semi-interactive output retrieval. |
| 5 | SSH Adapter | Uses `paramiko`. For Windows OpenSSH targets. Full interactive shell, SFTP file transfer. |
| 6 | Transport Factory | Factory that selects the best transport based on target scan results and user preference. Auto-negotiation of supported protocols. |
| 7 | Connection Pool | Async connection pool with configurable limits per host. Automatic reconnection on failure. Idle connection cleanup. |
| 8 | Credential Passing | Uniform credential interface: password, NTLM hash, Kerberos TGT/TGS, SSH key. Transports accept generic `Credential` objects. |

#### Acceptance Criteria
- [x] All four transports implement the full `Transport` ABC
- [x] SMB adapter successfully executes commands on Windows target via PsExec
- [x] WinRM adapter executes PowerShell commands and retrieves output
- [x] WMI adapter creates processes and retrieves command output
- [x] SSH adapter provides interactive shell and file transfer
- [x] Transport factory correctly selects transport based on available ports
- [x] Connection pool limits concurrent connections per host
- [x] All transports support pass-the-hash (where protocol allows)
- [x] All transports handle network timeouts and connection drops gracefully
- [x] File upload/download works for binary files up to 100MB
- [x] 80%+ unit test coverage (with mocked network calls)

#### Key Classes and Files
```
winxploit/
  transport/
    __init__.py
    base.py            # Transport ABC, TransportResult dataclass
    smb.py             # SMBTransport - Impacket-based
    winrm.py           # WinRMTransport - pywinrm-based
    wmi.py             # WMITransport - Impacket DCOM
    ssh.py             # SSHTransport - paramiko-based
    factory.py         # TransportFactory - auto-selection
    pool.py            # ConnectionPool - async connection management
    credential.py      # Credential, PasswordCred, HashCred, KerberosCred, SSHKeyCred
    exceptions.py      # TransportError, AuthenticationError, TimeoutError
```

---

### M1.4 -- Session Manager

**Target:** Week 6-8
**Owner:** v0rt3x

#### Description
Manage active sessions across all transport protocols. Sessions represent authenticated connections to targets and provide command execution, file operations, and interactive shell access.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Session Class | `Session` object encapsulating transport, target info, privilege level, creation time, last activity. Provides `execute()`, `upload()`, `download()`, `shell()` proxying to underlying transport. |
| 2 | Session Manager | Singleton managing all active sessions. Create, list, kill, interact. Assigns sequential session IDs. |
| 3 | Session Routing | Route module execution through a specific session. `set SESSION 1` directs module commands through session #1. |
| 4 | Interactive Shell | Drop into an interactive shell on a session target. Line-by-line command execution with output streaming. |
| 5 | Session Upgrade | Upgrade session privilege level (e.g., after successful privesc). Tracks original vs. elevated context. |
| 6 | Session Persistence | Sessions survive module context switches. Background sessions accessible from any module. |
| 7 | Session Events | Emit events: `session.opened`, `session.closed`, `session.upgraded`, `session.command`. |

#### Acceptance Criteria
- [x] Sessions can be created from any transport type
- [x] `sessions -l` lists all sessions with ID, type, target, user, privilege level
- [x] `sessions -i 1` drops into interactive shell on session 1
- [x] `sessions -k 1` kills session 1 and cleans up transport
- [x] Modules can execute commands through a session
- [x] Session upgrade updates the privilege level metadata
- [x] Stale sessions (transport disconnected) are detected and marked dead
- [x] Session events are emitted and can be subscribed to
- [x] 80%+ unit test coverage

#### Key Classes and Files
```
winxploit/
  session/
    __init__.py
    session.py         # Session - wraps transport + metadata
    manager.py         # SessionManager - CRUD, routing
    interactive.py     # InteractiveShell - line-by-line shell
    upgrade.py         # SessionUpgrade - privilege tracking
```

---

### M1.5 -- Credential Store

**Target:** Week 8-10
**Owner:** v0rt3x

#### Description
A centralized credential store that automatically ingests credentials discovered during operations, detects credential formats, tracks provenance, and provides credentials to transport layers and modules.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Credential Model | SQLAlchemy model: `id`, `workspace_id`, `host`, `domain`, `username`, `secret` (encrypted), `secret_type` (password/ntlm/kerberos/ssh_key/token), `source_module`, `source_session`, `valid` (bool), `admin` (bool), `created_at`, `updated_at`. |
| 2 | Credential Store API | CRUD operations: `add()`, `get()`, `search()`, `update()`, `delete()`, `mark_valid()`, `mark_admin()`. |
| 3 | Auto-Ingest | Event listener that captures credentials from module output. Subscribes to `credential.found` events. Deduplicates by (host, domain, username, secret_type). |
| 4 | Format Detection | Detect credential format from raw strings: `user:password`, `user:LM:NT`, `domain\user:password`, `user@domain:password`, Kerberos ccache, SSH key blocks. |
| 5 | Provenance Tracking | Track where each credential came from: which module, which session, which host, timestamp. Full chain from initial access to credential. |
| 6 | Secret Encryption | Encrypt credential secrets at rest using `cryptography` Fernet. Master key derived from workspace passphrase or auto-generated. |
| 7 | Export/Import | Export credentials to CSV/JSON. Import from CSV, hashcat potfile, secretsdump output, mimikatz output. |

#### Acceptance Criteria
- [x] Credentials are stored encrypted at rest
- [x] Auto-ingest correctly captures credentials from module output events
- [x] Format detection identifies all supported credential formats
- [x] Duplicate credentials are detected and merged (provenance appended)
- [x] `creds` console command lists all credentials with optional filters
- [x] `creds -a` adds a credential manually
- [x] `creds -d 5` deletes credential with ID 5
- [x] Export produces valid CSV/JSON
- [x] Import correctly parses secretsdump and mimikatz output formats
- [x] 80%+ unit test coverage

#### Key Classes and Files
```
winxploit/
  credentials/
    __init__.py
    models.py          # Credential SQLAlchemy model
    store.py           # CredentialStore - CRUD + search
    ingest.py          # AutoIngest - event listener, dedup
    formats.py         # FormatDetector - regex-based format detection
    provenance.py      # ProvenanceTracker - credential chain tracking
    encryption.py      # SecretEncryption - Fernet encrypt/decrypt
    export.py          # Exporter - CSV, JSON
    import_.py         # Importer - CSV, hashcat, secretsdump, mimikatz
```

---

### M1.6 -- Database

**Target:** Week 9-12
**Owner:** v0rt3x

#### Description
Design and implement the database backend supporting both PostgreSQL (production) and SQLite (development/portable). Define the core schema, migration system, and data access layer.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Database Engine | SQLAlchemy 2.0 async engine. Connection string from config. Auto-create tables on first run. |
| 2 | Schema: Workspaces | `workspaces` table: `id`, `name`, `description`, `created_at`, `updated_at`. |
| 3 | Schema: Hosts | `hosts` table: `id`, `workspace_id`, `ip`, `hostname`, `domain`, `os_name`, `os_version`, `os_build`, `arch`, `state`, `created_at`, `updated_at`. |
| 4 | Schema: Services | `services` table: `id`, `host_id`, `port`, `protocol`, `name`, `version`, `state`, `info`, `created_at`. |
| 5 | Schema: Sessions | `sessions` table: `id`, `workspace_id`, `host_id`, `transport_type`, `username`, `privilege_level`, `opened_at`, `closed_at`, `state`. |
| 6 | Schema: Credentials | `credentials` table (see M1.5 for columns). Foreign keys to `workspace_id`, `host_id`. |
| 7 | Schema: Events | `events` table: `id`, `workspace_id`, `event_type`, `source`, `data` (JSON), `created_at`. Audit trail. |
| 8 | Schema: Loot | `loot` table: `id`, `workspace_id`, `host_id`, `loot_type`, `name`, `path` (local file), `content_type`, `info`, `created_at`. |
| 9 | Migration System | Alembic-based migrations. Initial migration creates all tables. `winxploit db migrate` command. |
| 10 | Data Access Layer | Repository pattern: `HostRepository`, `ServiceRepository`, etc. Async CRUD operations. Query builders for complex filters. |

#### Acceptance Criteria
- [x] Database creates all tables on first run (both SQLite and PostgreSQL)
- [x] All foreign key relationships are correctly enforced
- [x] All repositories provide async CRUD operations
- [x] Workspace isolation: queries always filter by workspace_id
- [x] Alembic migrations run forward and backward without errors
- [x] Events table captures all framework activity for audit
- [x] `hosts`, `services`, `creds`, `loot` console commands query the database
- [x] Database operations complete within 100ms for typical queries
- [x] 80%+ unit test coverage using SQLite in-memory database

#### Key Classes and Files
```
winxploit/
  db/
    __init__.py
    engine.py          # DatabaseEngine - SQLAlchemy async setup
    models/
      __init__.py
      base.py          # Base model, mixins (TimestampMixin, WorkspaceMixin)
      workspace.py     # Workspace model
      host.py          # Host model
      service.py       # Service model
      session.py       # Session model (DB record, not live session)
      credential.py    # Credential model
      event.py         # Event model
      loot.py          # Loot model
    repositories/
      __init__.py
      base.py          # BaseRepository - generic CRUD
      host.py          # HostRepository
      service.py       # ServiceRepository
      session.py       # SessionRepository
      credential.py    # CredentialRepository
      event.py         # EventRepository
      loot.py          # LootRepository
      workspace.py     # WorkspaceRepository
    migrations/
      alembic.ini
      env.py
      versions/
        001_initial_schema.py
    seed.py            # Seed data for development
```

---

## Dependencies

### Python Packages (Phase 1)

| Package | Version | Purpose |
|---------|---------|---------|
| `prompt_toolkit` | >=3.0 | Interactive console |
| `rich` | >=13.0 | Terminal formatting, tables, progress |
| `impacket` | >=0.12 | SMB, WMI, MSRPC protocols |
| `pywinrm` | >=0.4 | WinRM protocol |
| `paramiko` | >=3.0 | SSH protocol |
| `sqlalchemy` | >=2.0 | ORM, database engine |
| `alembic` | >=1.13 | Database migrations |
| `pydantic` | >=2.0 | Configuration validation |
| `structlog` | >=24.0 | Structured logging |
| `cryptography` | >=42.0 | Credential encryption |
| `asyncio` | stdlib | Async I/O |
| `aiosqlite` | >=0.20 | Async SQLite driver |
| `asyncpg` | >=0.29 | Async PostgreSQL driver |
| `pyyaml` | >=6.0 | YAML config parsing |
| `click` | >=8.0 | CLI entry point |

### Development Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `pytest` | >=8.0 | Test framework |
| `pytest-asyncio` | >=0.23 | Async test support |
| `pytest-cov` | >=5.0 | Coverage reporting |
| `mypy` | >=1.8 | Static type checking |
| `ruff` | >=0.3 | Linting and formatting |
| `pre-commit` | >=3.6 | Git hooks |
| `factory-boy` | >=3.3 | Test factories |
| `faker` | >=24.0 | Fake data generation |

---

## Risk Assessment

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| Impacket API instability | Medium | High | Pin version, write adapter layer to isolate changes |
| Async complexity in transport layer | Medium | Medium | Thorough testing, use `asyncio.TaskGroup` for error handling |
| Database schema changes in later phases | High | Low | Alembic migrations from day one |
| Console responsiveness with many modules | Low | Medium | Lazy module loading, background indexing |
| Credential encryption key management | Medium | High | Document key rotation, provide secure defaults |

---

## Definition of Done (Phase 1)

- [x] All 6 milestones pass acceptance criteria
- [x] All unit tests pass (`pytest --cov >= 80%`)
- [x] `mypy --strict` passes with no errors
- [x] `ruff check` passes with no warnings
- [x] Framework starts, loads modules, accepts commands
- [x] At least one transport (WinRM) tested against a live Windows target
- [x] Credentials can be stored, retrieved, and passed to transports
- [x] Database schema is stable with working migrations
- [x] All code has docstrings and type annotations
- [x] Architecture document is up to date
