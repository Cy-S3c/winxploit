# Architecture

This document describes the internal architecture of the Winxploit framework,
including component responsibilities, data flow, and design decisions.

---

## Table of Contents

1. [System Overview](#system-overview)
2. [Component Diagram](#component-diagram)
3. [Data Flow](#data-flow)
4. [Core Engine](#core-engine)
5. [Transport Layer](#transport-layer)
6. [Session Management](#session-management)
7. [Database Layer](#database-layer)
8. [Event System](#event-system)
9. [Attack Path Engine](#attack-path-engine)
10. [OPSEC Engine](#opsec-engine)
11. [Console and CLI](#console-and-cli)
12. [API Server](#api-server)
13. [Plugin System](#plugin-system)
14. [Technology Stack](#technology-stack)

---

## System Overview

Winxploit is a modular, async-first Python framework for authorized Windows
penetration testing. It follows a layered architecture with clear separation
of concerns:

- **Presentation layer** -- Console (prompt_toolkit + rich) and REST API (FastAPI)
- **Application layer** -- Command registry, module loader, OPSEC engine
- **Domain layer** -- Modules, attack path computation, credential management
- **Infrastructure layer** -- Transports, database, event bus

All I/O is non-blocking (asyncio). The framework runs on Linux and targets
remote Windows systems via network protocols.

---

## Component Diagram

```
+-----------------------------------------------------------------------+
|                        Presentation Layer                              |
|                                                                       |
|  +------------------+     +------------------+     +----------------+ |
|  |    Console/TUI   |     |    REST API      |     |   WebSocket    | |
|  |  prompt_toolkit   |     |    FastAPI       |     |   Events       | |
|  |  + rich           |     |    uvicorn       |     |                | |
|  +--------+---------+     +--------+---------+     +-------+--------+ |
|           |                        |                        |          |
+-----------+------------------------+------------------------+----------+
            |                        |                        |
+-----------v------------------------v------------------------v----------+
|                       Application Layer                                |
|                                                                       |
|  +------------------+  +------------------+  +---------------------+  |
|  | CommandRegistry  |  |  ModuleLoader    |  |   OPSEC Engine      |  |
|  | (commands.py)    |  |  (module_loader) |  |   (opsec/)          |  |
|  +--------+---------+  +--------+---------+  +----------+----------+  |
|           |                     |                       |              |
+-----------+---------------------+-----------------------+--------------+
            |                     |                       |
+-----------v---------------------v-----------------------v--------------+
|                         Domain Layer                                   |
|                                                                       |
|  +------------------+  +------------------+  +---------------------+  |
|  |    Modules        |  | Attack Path      |  |  Credential Store   |  |
|  |  (BaseModule)     |  | Engine           |  |  (credentials/)     |  |
|  |  check/run/       |  | (attack_path/)   |  |                     |  |
|  |  cleanup          |  |  Graph Builder   |  +---------------------+  |
|  +--------+---------+  |  Path Computer   |                           |
|           |             |  Path Scorer     |  +---------------------+  |
|           |             |  Recommender     |  |  Workspace Manager  |  |
|           |             |  Visualizer      |  |  (core/workspace)   |  |
|           |             +--------+---------+  +---------------------+  |
|           |                      |                                     |
+-----------+----------------------+-------------------------------------+
            |                      |
+-----------v----------------------v-------------------------------------+
|                      Infrastructure Layer                              |
|                                                                       |
|  +------------------+  +------------------+  +---------------------+  |
|  |   Transports      |  |   Database       |  |    Event Bus        |  |
|  |   (transport/)     |  |   (database/)    |  |    (event_bus.py)   |  |
|  |                    |  |                  |  |                     |  |
|  |  BaseTransport     |  |  SQLAlchemy 2.0  |  |  Pub/Sub            |  |
|  |   +- SmbTransport  |  |  DeclarativeBase |  |  Wildcard patterns  |  |
|  |   +- WinrmTransport|  |  Async sessions  |  |  History buffer     |  |
|  |   +- WmiTransport  |  |  SQLite/PgSQL    |  |                     |  |
|  |   +- SshTransport  |  |                  |  |                     |  |
|  +------------------+  +------------------+  +---------------------+  |
|                                                                       |
+-----------------------------------------------------------------------+
```

---

## Data Flow

### Module Execution Flow

```
User Input                         Framework                          Target
    |                                  |                                |
    | "use escalation/potato/godpotato"|                                |
    +--------------------------------->|                                |
    |                                  | ModuleLoader.get()             |
    |                                  | Instantiate module             |
    |                                  |                                |
    | "set COMMAND whoami"             |                                |
    +--------------------------------->|                                |
    |                                  | module.set_option()            |
    |                                  |                                |
    | "run 1"                          |                                |
    +--------------------------------->|                                |
    |                                  | OPSEC Engine: evaluate risk    |
    |                                  | Validate options               |
    |                                  | Publish module.started         |
    |                                  |                                |
    |                                  | module.run(session)            |
    |                                  +------------------------------->|
    |                                  |         Transport.execute()    |
    |                                  |<--------- CommandResult -------|
    |                                  |                                |
    |                                  | Publish module.completed       |
    |                                  | Store ModuleRun in DB          |
    |                                  | Store Artifacts in DB          |
    |                                  | Store Credentials in DB        |
    |                                  |                                |
    |<---- ModuleResult ---------------|                                |
    |                                  |                                |
```

### Command Dispatch Flow

```
Console Prompt
    |
    v
CommandRegistry.dispatch(line)
    |
    v
Resolve aliases (exploit -> run)
    |
    v
Parse arguments (shlex.split)
    |
    v
cmd_handler(console, args)
    |
    v
Module / Session / Credential operation
    |
    v
Output via OutputFormatter (rich)
```

---

## Core Engine

### Module System

The module system consists of three components:

- **BaseModule** (`core/module_base.py`) -- Abstract base class with metadata,
  options, and lifecycle methods. All modules inherit from this.
- **ModuleLoader** (`core/module_loader.py`) -- Discovers, loads, and indexes
  modules. Supports search by keyword, category, OPSEC rating, and author.
- **ModuleResult** (`core/module_result.py`) -- Typed result containers
  (`ModuleResult`, `CheckResult`, `Artifact`, `CredentialInfo`, `SessionInfo`).

### Configuration

The `Config` class (`core/config.py`) manages YAML-based configuration with
environment variable overrides and workspace-specific settings.

### Workspace

The `WorkspaceManager` (`core/workspace.py`) provides isolated environments
per engagement. Each workspace owns a database, credentials, and configuration.

### Exceptions

All framework exceptions derive from `WinxploitError` (`core/exceptions.py`):

```
WinxploitError
  +-- ModuleLoadError
  +-- ModuleValidationError
  +-- ModuleExecutionError
  +-- WorkspaceError
  +-- TransportError
       +-- ConnectionError
       +-- AuthenticationError
       +-- CommandExecutionError
       +-- FileTransferError
       +-- TimeoutError
```

---

## Transport Layer

The transport layer provides protocol-agnostic remote interaction.

### BaseTransport Interface

All transports implement `BaseTransport` (`transport/base.py`) with methods:

| Method         | Description                              |
|----------------|------------------------------------------|
| `connect()`    | Establish connection with credentials    |
| `disconnect()`  | Tear down the connection                |
| `execute()`    | Execute a shell command                  |
| `upload()`     | Upload a file to the target              |
| `download()`   | Download a file from the target          |
| `is_alive()`   | Check if the connection is still active  |
| `execute_ps()`  | Execute PowerShell (convenience)        |

### Concrete Transports

| Transport        | Protocol | Default Port | Library    |
|------------------|----------|-------------|------------|
| `SmbTransport`   | SMB      | 445         | Impacket   |
| `WinrmTransport` | WinRM    | 5985/5986   | pywinrm    |
| `WmiTransport`   | WMI      | 135         | Impacket   |
| `SshTransport`   | SSH      | 22          | paramiko   |

### Transport Factory

`TransportFactory` (`transport/factory.py`) creates transport instances from
a `TransportProtocol` enum value, handling default port assignment and
configuration.

### Authentication Methods

| Method         | Supported By              |
|----------------|---------------------------|
| Password       | All transports            |
| NTLM Hash      | SMB, WinRM, WMI          |
| Kerberos       | SMB, WinRM, WMI          |
| AES Key        | SMB, WinRM, WMI          |
| Certificate    | WinRM                     |
| SSH Key        | SSH                       |

---

## Session Management

### Session

A `Session` (`session/session.py`) wraps a `BaseTransport` and caches:

- User context (Windows identity)
- Integrity level (Untrusted/Low/Medium/High/System)
- Token privileges
- OS information
- Connection status

### SessionManager

The `SessionManager` (`session/manager.py`) is the public interface for
creating, listing, and closing sessions. It assigns IDs, manages the session
lifecycle, and integrates with the event bus.

### JobManager

The `JobManager` (`session/job.py`) manages background asyncio tasks bound
to sessions. Jobs can be listed, cancelled, and automatically cleaned up
when a session closes.

---

## Database Layer

### ORM Models

Winxploit uses SQLAlchemy 2.0 with `DeclarativeBase` and `mapped_column`:

| Model           | Table          | Description                        |
|-----------------|----------------|------------------------------------|
| `Host`          | `hosts`        | Target hosts                       |
| `Service`       | `services`     | Network services on hosts          |
| `Session`       | `sessions`     | Session records                    |
| `Credential`    | `credentials`  | Harvested credentials              |
| `EventLog`      | `events`       | Auditable framework events         |
| `Loot`          | `loot`         | Collected data and files           |
| `ModuleRun`     | `module_runs`  | Module execution history           |
| `Workspace`     | `workspaces`   | Workspace metadata                 |
| `AttackPath`    | `attack_paths` | Privilege escalation graph edges   |
| `Finding`       | `findings`     | Security findings / vulnerabilities|
| `ArtifactRecord`| `artifacts`    | Forensic artifacts on targets      |

### DatabaseEngine

`DatabaseEngine` (`database/engine.py`) provides factory methods for creating
engine instances:

```python
# SQLite (default)
engine = DatabaseEngine.from_sqlite("~/.winxploit/winxploit.db")

# PostgreSQL (for team use)
engine = DatabaseEngine.from_postgresql("postgresql+asyncpg://user:pass@host/db")
```

Both drivers use async sessions (`aiosqlite`, `asyncpg`).

### Repository Pattern

`Repository` (`database/repository.py`) provides typed CRUD operations for
each model, abstracting raw SQL and session management.

---

## Event System

### EventBus

The `EventBus` (`core/event_bus.py`) provides async pub/sub with:

- **Named channels** -- dot-delimited names (e.g., `module.completed`)
- **Wildcard subscriptions** -- fnmatch patterns (e.g., `module.*`, `*`)
- **Event history** -- ring buffer with replay on late subscription
- **Thread-safe** -- subscription management uses a threading lock
- **Fire-and-forget** -- `publish_nowait()` for non-blocking emission

### Event Object

```python
@dataclass
class Event:
    name: str                  # e.g. "credential.found"
    data: dict[str, Any]       # Arbitrary payload
    timestamp: datetime        # UTC creation time
    event_id: str              # Unique identifier
    source: str                # Publisher label
```

### Integration Points

The event bus connects:

- Console output (print credential discoveries in real-time)
- Database persistence (store events as EventLog records)
- WebSocket relay (push events to connected API clients)
- OPSEC engine (react to artifact creation)
- Reporting engine (build timeline from event history)

---

## Attack Path Engine

The attack path engine computes optimal privilege escalation chains.

### Components

| Component        | File                   | Responsibility                  |
|------------------|------------------------|---------------------------------|
| `GraphBuilder`   | `graph_builder.py`     | Build NetworkX graph from findings |
| `PathComputer`   | `path_computer.py`     | Find paths from current to target state |
| `PathScorer`     | `path_scorer.py`       | Score paths by composite metric  |
| `PathRecommender`| `path_recommender.py`  | Rank and recommend best paths   |
| `Visualizer`     | `visualizer.py`        | Render graphs for reports       |
| `FallbackChain`  | `fallback_chain.py`    | Alternative paths on failure    |
| `FailureAnalyzer`| `failure_analyzer.py`  | Diagnose why a path failed      |
| `ChainReport`    | `chain_report.py`      | Generate human-readable reports  |

### Scoring

Each edge (attack path) has three scores:

- **Success probability** (weight: 0.5) -- likelihood of the technique working
- **OPSEC score** (weight: 0.3) -- stealth of the technique
- **Speed score** (weight: 0.2) -- execution time

The composite score is: `success * 0.5 + opsec * 0.3 + speed * 0.2`

### Graph Structure

```
Nodes: Privilege states (e.g., "Medium/user", "High/admin", "System")
Edges: Techniques that transition between states
       Each edge maps to a Winxploit module
```

---

## OPSEC Engine

The OPSEC engine evaluates and gates module execution based on active profiles.

### Components

| Component          | File                   | Responsibility                  |
|--------------------|------------------------|---------------------------------|
| `OPSECEngine`      | `engine.py`            | Core evaluation logic           |
| `ProfileManager`   | `profiles/base.py`     | Profile CRUD and persistence    |
| `SecurityDetector` | `security_detector.py` | Detect target security products |
| `ArtifactRegistry` | `artifact_registry.py` | Track artifacts across sessions |
| `CleanupEngine`    | `cleanup_engine.py`    | Orchestrate artifact cleanup    |
| `Confirmation`     | `confirmation.py`      | Operator confirmation flow      |
| `Recommendation`   | `recommendation.py`    | Risk-based recommendations      |
| `ArtifactReport`   | `artifact_report.py`   | Artifact status reporting       |
| `LOLDrivers`       | `loldrivers.py`        | Living-off-the-land driver DB   |

### Evaluation Flow

```
Module selected for execution
    |
    v
Check OPSEC rating against profile max_opsec_level
    |
    v
Check if module/technique is blocked by profile
    |
    v
Compute risk score (based on module rating, target defenses, artifacts)
    |
    v
Compare risk score against thresholds:
  - Below auto_approve_threshold -> auto-approve
  - Between thresholds -> request operator confirmation
  - Above block_threshold -> block execution
    |
    v
If approved: execute module
If blocked: display reason and alternatives
```

---

## Console and CLI

### Console Architecture

The console (`console/`) uses:

- **prompt_toolkit** -- Async input with history, completion, key bindings
- **rich** -- Formatted output (tables, panels, syntax highlighting)

| File            | Responsibility                              |
|-----------------|---------------------------------------------|
| `app.py`        | Entry point and main loop                   |
| `console.py`    | WinxploitConsole class (state management)   |
| `commands.py`   | Command handler functions and registry      |
| `completer.py`  | Tab-completion for commands and modules     |
| `output.py`     | OutputFormatter (rich-based rendering)      |

### Command Registration

Commands are registered in the `COMMANDS` dictionary and dispatched by name.
Aliases are resolved before dispatch.

---

## API Server

The REST API (`api/`) uses FastAPI with:

- JWT/API-key authentication
- Automatic OpenAPI documentation
- WebSocket event relay
- CORS support for browser-based frontends

The API server runs in the same asyncio event loop as the console, sharing
the module loader, session manager, and event bus.

---

## Plugin System

External packages can register modules via Python entry points:

```toml
[project.entry-points."winxploit.plugins"]
my_plugin = "my_package:register"
```

The `ModuleLoader` discovers and calls these entry points at startup,
allowing third-party module packages to integrate seamlessly.

---

## Technology Stack

| Component         | Technology                                    |
|-------------------|-----------------------------------------------|
| Language          | Python 3.11+                                  |
| Async runtime     | asyncio                                       |
| CLI               | prompt_toolkit 3.x + rich 13.x               |
| TUI               | textual 0.70+                                 |
| API               | FastAPI + uvicorn                             |
| WebSocket         | websockets 12.x                               |
| ORM               | SQLAlchemy 2.0 (async)                        |
| SQLite driver     | aiosqlite                                     |
| PostgreSQL driver | asyncpg                                       |
| Graph engine      | NetworkX 3.x                                  |
| SMB transport     | Impacket 0.12+                                |
| WinRM transport   | pywinrm 0.4+                                  |
| SSH transport     | paramiko 3.4+                                 |
| LDAP              | ldap3 2.9+                                    |
| Crypto            | cryptography 42+, pycryptodome 3.20+          |
| Templating        | Jinja2 3.1+                                   |
| Validation        | pydantic 2.7+                                 |
| Testing           | pytest + pytest-asyncio + pytest-mock          |
| Linting           | ruff                                          |
| Type checking     | mypy                                          |
