# Changelog

All notable changes to the Winxploit framework are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.0] - 2026-02-18

### Summary

Major quality and capability upgrade. Full audit and hardening of all 133
modules, 10 new advanced attack packages, payload generation engine, NTLM relay
framework, and native transport integration. Test suite expanded from 280 to
725 tests. Codebase grew from 297 to 318 source files (~176,015 lines).

---

### Module Audit (133 modules, 124 files modified)

#### Security
- **Command injection eliminated** -- all user-supplied inputs sanitized via
  `sanitize_command_arg()` across every module
- **ADCS ESC1-ESC13** -- input sanitization added to all 15 certificate modules

#### Locale Support
- **Multi-locale Windows parsing** -- new `utils/locale.py` with
  `parse_whoami_priv()`, `parse_systeminfo()`, `parse_sc_query()`,
  `parse_reg_query()`, `parse_tasklist()`, `is_system_user()` supporting
  English, German, French, Spanish, Japanese, Italian, Portuguese
- **Integrity level detection** -- all UAC bypass modules now use multi-locale
  integrity level patterns

#### Defense Awareness
- **Defense posture detection** -- new `utils/defense_check.py` with EDR
  detection (CrowdStrike, SentinelOne, Defender ATP, Carbon Black, Cortex XDR),
  ASR rule checking, AppLocker/WDAC/CLM status, Credential Guard and LSA PPL
  detection
- **Pre-flight checks** -- modules now abort with clear messages when defenses
  would block execution

#### Cryptographic Fixes
- **AMSI bypass** -- VirtualProtect size corrected (5 to 6 bytes)
- **ETW bypass** -- prologue patch upgraded (1-byte ret to 3-byte xor eax,eax;ret)
- **SAM dump** -- real RC4/DES decryption replacing MD5 stub
- **Kerberoast** -- RC4 downgrade option added
- **DPAPI** -- real PKCS5 key derivation and credential blob decryption

#### Logic Fixes
- **Unquoted path** -- hijack path generation rewritten (dead code removed)
- **DLL hijack** -- 32-bit KnownDLLs check, correct search order
- **Disk cleanup** -- TEMP hijack method documented, DLL generation via payload factory
- **GPO abuse** -- dead code paths removed
- **OPSEC ratings** -- honest ratings across all modules (e.g., fodhelper LOW→MEDIUM)

### New Features

#### Added
- **NTLM Relay Engine** (`relay/`) -- SMB and HTTP relay servers wrapping
  Impacket, with RBCD, shadow credential, ADCS ESC8, and SMB exec attack
  handlers; Net-NTLMv1/v2 hash capture with hashcat/john export
- **Payload Generation** (`payload/`) -- Factory for DLL, EXE, MSI, PS1, BAT,
  VBS, HTA, SCT, INF payloads; minimal PE DLL construction via PEB-walking
  shellcode; XOR, UUID, IPv4, base64 encoders; string and environment variable
  obfuscation
- **SCCM Attacks** (`modules/ad/sccm/`) -- Site enumeration (LDAP/DNS/WMI),
  NAA credential extraction, client push abuse, CMPivot/script/app deployment,
  site takeover (relay/PXE/rogue)
- **Azure AD Hybrid** (`modules/ad/azure/`) -- PRT theft (CloudAP,
  BrowserCore), AAD Connect database decryption, Seamless SSO silver ticket,
  managed identity IMDS token theft
- **Coerce-and-Relay** (`modules/ad/relay/`) -- Single-command coercion + relay
  chain orchestration
- **PPL Bypass** (`modules/escalation/ppl/`) -- BYOVD-based Protected Process
  Light bypass (RTCore64, DBUtil, IQVW64E drivers) with EPROCESS.Protection
  patching for Win10 20H1 through Win11 24H2
- **ETW-TI Bypass** (`modules/evasion/etw_ti.py`) -- Kernel ETW Threat
  Intelligence provider enumeration and disabling via BYOVD
- **DPAPI-NG Decryption** (`modules/credential/hive/dpapi_ng.py`) -- Full
  CNG DPAPI implementation: KDS root key retrieval, SP800-108 CTR HMAC-SHA256
  key derivation, L0/L1/L2 hierarchy, AES key unwrap, Windows LAPS password
  decryption
- **Diamond & Sapphire Tickets** (`modules/credential/kerberos/diamond_ticket.py`)
  -- Modify legitimate TGT PAC (diamond) or inject S4U2Self-obtained PAC
  (sapphire); RC4-HMAC and AES-256 support
- **Native Token Manipulation** (`modules/escalation/token/native_token.py`) --
  Python ctypes Win32 API token theft, pipe impersonation, handle duplication,
  privilege enabling; bypasses AMSI/CLM/Script Block Logging
- **Transport Resilience** (`transport/resilience.py`) -- Retry with
  exponential backoff, circuit breaker, bulkhead patterns

### Integration

#### Changed
- **Lateral movement modules** -- `psexec.py`, `smbexec.py`, `wmiexec.py`,
  `pass_the_hash.py` refactored to use native `SmbTransport`/`WmiTransport`
  (Impacket protocol-level) as primary execution path with CLI fallback
- **Payload factory integration** -- 6 exploit modules enhanced with automatic
  payload generation: `cmstp` (INF), `disk_cleanup` (DLL), `dll_hijack` (DLL),
  `always_install_elevated` (MSI), `binary_replace` (service EXE),
  `applocker` (HTA/SCT)

### Tests

#### Added
- `test_payload.py` (52 tests) -- payload factory, DLL generation, encoders
- `test_relay.py` (28 tests) -- relay server, attacks, hash capture
- `test_sccm.py` (28 tests) -- SCCM module instantiation and options
- `test_azure.py` (27 tests) -- Azure AD module metadata and options
- `test_advanced_modules.py` (49 tests) -- PPL, ETW-TI, DPAPI-NG, diamond
  ticket, native token, cross-validation
- `test_transport_resilience.py` (28 tests) -- retry, circuit breaker, bulkhead
- `test_defense_check.py` (17 tests) -- defense posture detection
- `test_locale_utils.py` (29 tests) -- multi-locale parsing

> **725 tests passing** (up from 280 in v1.0.0)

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
