# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository Purpose

Winxploit is a unified, Linux-based Windows privilege escalation framework for authorized penetration testing, CTF competitions, and offensive security research. Maintained by Hackchive Labs.

## Project Structure

```
Winxploit/
├── src/winxploit/           # Main source code (318 files, ~176K lines)
│   ├── core/                # Module system, event bus, config, workspace (8 files)
│   ├── console/             # CLI/TUI with prompt_toolkit + rich (6 files)
│   ├── transport/           # Protocol adapters: SMB, WinRM, WMI, SSH + resilience (8 files)
│   ├── session/             # Session management and background jobs (4 files)
│   ├── credentials/         # Credential store, detection, conversion (5 files)
│   ├── database/            # SQLAlchemy models, engine, repositories (4 files)
│   ├── relay/               # NTLM relay engine: server, attacks, hash capture (4 files)
│   ├── payload/             # Payload factory: DLL/EXE/MSI/script generation + encoders (7 files)
│   ├── modules/             # 160+ modules across 10 categories
│   │   ├── recon/           # System profiling, service/network/defense enumeration
│   │   ├── escalation/      # Potato, token, UAC, service, registry, kernel, PPL
│   │   ├── credential/      # LSASS, hive, kerberos, file, registry credential extraction
│   │   ├── lateral/         # PsExec, SMBExec, WMIExec, PtH, PtT, RDP, SSH
│   │   ├── evasion/         # AMSI, ETW, ETW-TI, Defender, AppLocker, CLM, Sysmon
│   │   ├── persistence/     # Registry, services, scheduled tasks, WMI, COM, golden ticket
│   │   ├── ad/              # ADCS (ESC1-13), SCCM, Azure AD, delegation, relay, coercion
│   │   └── auxiliary/       # Hash cracking, wordlist management
│   └── utils/               # Logging, network, crypto, formatting, locale, defense_check (7 files)
├── tests/                   # 725 tests across 28 files
├── docs/phase_{1..7}/       # Phase tracking docs
├── config/                  # Default configuration
├── pyproject.toml           # Package definition
└── .venv/                   # Virtual environment
```

## Build & Development Commands

```bash
# Activate venv
source .venv/bin/activate

# Install in dev mode
pip install -e ".[dev]"

# Run tests
pytest tests/ -x

# Syntax check a file
python -m py_compile src/winxploit/path/to/file.py

# Run the console
winxploit

# Type checking
mypy src/winxploit/

# Linting
ruff check src/
```

## Architecture

- **Module lifecycle**: `check()` → `run()` → `cleanup()` on BaseModule subclasses
- **Async everywhere**: asyncio-based, all I/O is non-blocking
- **SQLAlchemy 2.0**: DeclarativeBase, mapped_column, async sessions
- **Transport abstraction**: BaseTransport → SmbTransport/WinrmTransport/WmiTransport/SshTransport
- **Event bus**: Async pub/sub with wildcard patterns (fnmatch-style)
- **Factory pattern**: `DatabaseEngine.from_sqlite()` / `.from_postgresql()` — don't pass raw URLs to constructor
- **Transport class names**: `SmbTransport`, `WinrmTransport`, `WmiTransport`, `SshTransport` (not SMBTransport)
- **DB model names**: `EventLog` (not Event), `ArtifactRecord` (not Artifact)
- **Console workflow**: Metasploit-style `use/set/run/back/show/sessions/creds`

## Key Differentiators

1. **Potato Selection Engine** (`escalate/potato/auto`): Automated decision tree
2. **Attack Path Graph**: NetworkX-based local privesc graph with composite scoring
3. **OPSEC Pre-Flight**: Defense posture checks before module execution
4. **Credential Provenance**: Full chain tracking from harvest to reuse
5. **Coercion + Relay Orchestration**: Single-command coercion+relay flows

## Development Phase Tracking

Each phase has docs in `docs/phase_N/` containing:
- `PHASE_PLAN.md` — Milestones, deliverables, acceptance criteria
- `PROGRESS.md` — Current status per milestone
- `COMPLETED.md` — Completed items log
- `ISSUES.md` — Known issues and bugs
- `TODO.md` — Granular task checklists

**Current status**: All 7 phases complete. Post-release: full module audit (v1.1.0) + 10 new feature packages.

## Technology Stack

Python 3.11+, Impacket, pywinrm, paramiko, ldap3, NetworkX, SQLAlchemy, FastAPI, prompt_toolkit, rich, textual, pytest
