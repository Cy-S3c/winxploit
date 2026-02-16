# Changelog

All notable changes to the Winxploit framework are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-02-16

### Summary

Initial public release of the Winxploit framework. This release represents the
culmination of seven development phases, delivering a comprehensive Windows
exploitation framework with 100+ modules, an attack path engine, OPSEC
controls, Active Directory integration, REST API, reporting, and Docker support.

---

### Phase 1: Foundation (Core Engine)

The foundational architecture that all subsequent phases build upon.

#### Added
- **Core module system** -- `BaseModule` abstract base class with three-phase
  lifecycle (`check()` -> `run()` -> `cleanup()`), typed options system
  (`ModuleOption` with validation and coercion), and comprehensive metadata
  (MITRE ATT&CK, OPSEC rating, reliability, required access)
- **Module loader** -- Dynamic module discovery, loading, indexing, and search
  with support for keyword, category, OPSEC rating, and author filtering
- **Module results** -- Typed result containers (`ModuleResult`, `CheckResult`,
  `Artifact`, `CredentialInfo`, `SessionInfo`) with serialization support
- **Console** -- Metasploit-style interactive console built on prompt_toolkit
  and rich, with tab-completion, syntax highlighting, command history, and
  alias support (`use/set/run/back/show/sessions/creds`)
- **Transport layer** -- Protocol-agnostic `BaseTransport` interface with
  concrete implementations for SMB (Impacket), WinRM (pywinrm), WMI
  (Impacket), and SSH (paramiko); support for password, NTLM hash, Kerberos,
  AES key, certificate, and SSH key authentication
- **Session management** -- `Session` dataclass wrapping transport connections
  with cached identity (user context, integrity level, privileges, OS info),
  `SessionManager` for lifecycle management, and `JobManager` for background
  async tasks
- **Credential store** -- Typed credential management (`Credential`,
  `CredentialType`) with search, add, export, import, delete operations;
  credential detection and format conversion utilities
- **Database** -- SQLAlchemy 2.0 ORM with `DeclarativeBase` and `mapped_column`;
  11 models (`Host`, `Service`, `Session`, `Credential`, `EventLog`, `Loot`,
  `ModuleRun`, `Workspace`, `AttackPath`, `Finding`, `ArtifactRecord`);
  async drivers (aiosqlite, asyncpg); factory pattern
  (`DatabaseEngine.from_sqlite()`, `.from_postgresql()`)
- **Event bus** -- Async pub/sub with dot-delimited channel names, fnmatch
  wildcard subscriptions, event history ring buffer with replay, thread-safe
  subscription management
- **Workspace management** -- Isolated per-engagement environments with
  dedicated databases, credentials, and configuration
- **Configuration** -- YAML-based configuration with environment variable
  overrides
- **Utilities** -- Logging, network helpers, cryptographic utilities,
  output formatting

---

### Phase 2: Reconnaissance (15 Modules)

System profiling and enumeration modules.

#### Added
- `recon/profiler` -- Comprehensive target profiling (OS, users, groups, shares)
- `recon/services` -- Windows service enumeration with vulnerability flagging
- `recon/network` -- Network configuration and interface enumeration
- `recon/patches` -- Installed hotfix and patch level enumeration
- `recon/privileges` -- Token privilege enumeration and analysis
- `recon/defense` -- Security product detection (AV, EDR, SIEM agents)
- `recon/drivers` -- Loaded kernel driver enumeration (BYOVD candidates)
- `recon/scheduled_tasks` -- Scheduled task enumeration for persistence and
  escalation opportunities
- `recon/software` -- Installed software enumeration

---

### Phase 3: Privilege Escalation (25+ Modules)

Local privilege escalation techniques for Windows.

#### Added
- **Potato family** (12 modules) -- Automated potato selection engine with
  GodPotato, JuicyPotato, SweetPotato, RottenPotato, RoguePotato,
  HotPotato, LocalPotato, CoercedPotato, EfPotato, GenericPotato,
  SilverPotato, S4UPotato; binary management and prerequisite checking
- **Token abuse** (7 modules) -- SeImpersonatePrivilege, SeBackupPrivilege,
  SeDebugPrivilege, SeLoadDriverPrivilege, SeManageVolumePrivilege,
  SeRestorePrivilege, SeTakeOwnershipPrivilege
- **UAC bypass** (7 modules) -- fodhelper, eventvwr, computerdefaults, sdclt,
  cmstp, disk cleanup, token duplication
- **Service exploitation** (5 modules) -- Unquoted service path, binary
  replacement, DLL hijacking, DACL abuse, service failure abuse
- **Registry exploitation** (4 modules) -- AlwaysInstallElevated, autorun
  abuse, IFEO injection, image path hijack
- **Kernel** (4 modules) -- Exploit suggester, BYOVD framework, binary
  manager, kernel exploit runner

---

### Phase 4: Credential Harvesting & Lateral Movement (37+ Modules)

Credential extraction and host-to-host movement.

#### Added
- **LSASS** (5 modules) -- secretsdump, mimikatz (remote), comsvcs MiniDump,
  nanodump, pypykatz
- **Kerberos** (4 modules) -- Kerberoasting, AS-REP roasting, DCSync,
  ticket extraction
- **Registry** (4 modules) -- Autologon credentials, PuTTY saved sessions,
  VNC passwords, WiFi profiles
- **Files** (5 modules) -- GPP passwords, unattend.xml, web.config, browser
  credentials, PowerShell history
- **Hives** (2 modules) -- SAM dump, DPAPI master key extraction
- **Lateral movement** (12 modules) -- PsExec, SMBExec, WMIExec, AtExec,
  DCOMExec, WinRM lateral, SSH lateral, RDP lateral, pass-the-hash,
  pass-the-ticket, overpass-the-hash, WMI event subscription
- **Hash cracking** (5 modules) -- Hashcat integration, John integration,
  hash exporter, result importer, wordlist manager

---

### Phase 5: Attack Path Engine & OPSEC (18 Components)

Automated attack path computation and operational security controls.

#### Added
- **Attack path engine** -- NetworkX graph builder, path computer,
  composite scorer (success 50% + OPSEC 30% + speed 20%), path recommender,
  fallback chain computation, failure analyzer, chain reporting, graph
  visualizer
- **OPSEC engine** -- Risk scorer, security product detector, artifact
  registry and tracking, cleanup engine, operator confirmation flow,
  risk-based recommendations, artifact reporting
- **OPSEC profiles** -- Four predefined profiles (GHOST, PROFESSIONAL,
  AGGRESSIVE, CTF) with configurable OPSEC level limits, technique
  allow/block lists, artifact limits, and threshold tuning; custom profile
  creation and YAML persistence via `ProfileManager`
- **LOLDrivers integration** -- Living-off-the-land driver database for
  BYOVD detection

---

### Phase 6: AD Integration & Evasion (61+ Modules)

Active Directory attacks and defense evasion capabilities.

#### Added
- **ADCS exploitation** (14 modules) -- Full ESC1 through ESC13 coverage,
  certificate template enumeration, Certipy integration
- **Kerberos delegation** -- Unconstrained, constrained, and resource-based
  constrained delegation abuse
- **ACL abuse** -- DACL manipulation, ownership takeover, GenericAll/
  GenericWrite exploitation
- **GPO abuse** -- Group Policy Object modification for code execution
- **Shadow Credentials** -- msDS-KeyCredentialLink manipulation
- **LAPS** -- Local Administrator Password Solution credential extraction
- **gMSA** -- Group Managed Service Account password retrieval
- **Coercion** -- Authentication coercion with relay orchestration
- **Evasion modules** (8 modules) -- AMSI bypass, ETW patching, Defender
  disabling, AppLocker bypass, CLM bypass, sysmon evasion, logging evasion,
  PPID spoofing
- **Persistence modules** (15 modules) -- Registry run keys, scheduled tasks,
  services, startup folder, COM hijacking, DLL hijacking, WMI event
  subscription, BITSAdmin, netsh helper, print monitor, winlogon, LSA
  security package, golden ticket, skeleton key
- **BloodHound integration** -- Data collection, path import, query engine,
  wrapper for BloodHound CE
- **C2 integrations** -- Metasploit Framework, Sliver, and Havoc C2
  session hand-off
- **Exploit suggester** -- WES-NG integration for kernel exploit recommendation

---

### Phase 7: Reporting, API, Plugins, Docker

Final integration, documentation, and release preparation.

#### Added
- **Reporting engine** -- HTML, PDF, JSON, CSV report generation with
  Jinja2 templates; MITRE ATT&CK Navigator layer export; customizable
  templates
- **REST API** -- FastAPI-powered API server with all CRUD endpoints
  (`/api/v1/modules`, `/api/v1/sessions`, `/api/v1/credentials`,
  `/api/v1/hosts`, `/api/v1/workspaces`, `/api/v1/reports`,
  `/api/v1/attack-paths`, `/api/v1/opsec`, `/api/v1/jobs`);
  API key authentication; OpenAPI documentation
- **WebSocket** -- Real-time event streaming with pattern-based subscription
- **Plugin system** -- External module registration via Python entry points
- **Docker** -- Dockerfile and docker-compose for containerized deployment
- **Documentation** -- User guide, module development guide, API reference,
  architecture guide, OPSEC guide, contributing guide
- **Public release files** -- README, LICENSE (GPLv3), CHANGELOG, SECURITY
  policy, GitHub issue templates

---

## Links

- [Documentation](docs/guides/)
- [Source Code](https://github.com/hackchive-labs/winxploit)
- [Issue Tracker](https://github.com/hackchive-labs/winxploit/issues)
