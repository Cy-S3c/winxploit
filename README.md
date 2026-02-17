# Winxploit

**Unified Windows Exploitation Framework for Authorized Security Testing**

Winxploit is a comprehensive, Linux-based framework for Windows privilege
escalation, credential harvesting, lateral movement, and Active Directory
attacks. Built for professional penetration testers, red teamers, and security
researchers operating under authorized engagement scopes.

Developed by **D4RK V0RT3X** | [Hackchive Labs](https://github.com/Cy-S3c)

---

## Features

- **160+ Modules** across 10 categories -- reconnaissance, privilege escalation,
  credential harvesting, lateral movement, defense evasion, persistence,
  Active Directory, NTLM relay, SCCM, and auxiliary utilities
- **Metasploit-Style Console** -- familiar `use/set/run/back` workflow with
  tab-completion, syntax highlighting, and rich output formatting
- **Potato Selection Engine** -- automated decision tree for potato-family
  privilege escalation (GodPotato, JuicyPotato, SweetPotato, and more)
- **Attack Path Engine** -- NetworkX-based graph computation that finds optimal
  privilege escalation chains with composite scoring
- **OPSEC Engine** -- configurable risk assessment, artifact tracking, cleanup
  orchestration, and operator confirmation flow
- **Credential Provenance** -- full chain tracking from credential discovery
  to reuse, with verification and admin-on-host mapping
- **AD Certificate Services** -- comprehensive ADCS attack coverage (ESC1-ESC13)
  with Certipy integration
- **NTLM Relay Engine** -- SMB/HTTP relay with RBCD, shadow credential, ADCS
  ESC8, and SMB exec attack handlers; coerce-and-relay orchestration
- **Payload Generation** -- DLL, EXE, MSI, PS1, BAT, VBS, HTA, SCT, INF
  payloads with XOR/UUID/IPv4 encoders and obfuscation
- **SCCM & Azure AD** -- NAA credential extraction, CMPivot abuse, PRT theft,
  AAD Connect exploitation, Seamless SSO silver tickets
- **Multi-Transport** -- SMB, WinRM, PSRP, WMI, and SSH with native
  pass-the-hash, pass-the-ticket, and Kerberos authentication
- **Defense-Aware** -- EDR, ASR, AppLocker, WDAC, Credential Guard, and LSA
  PPL pre-flight detection across all modules
- **REST API & WebSocket** -- FastAPI-powered API for programmatic access and
  real-time event streaming
- **Workspace Isolation** -- per-engagement databases, credentials, and
  configurations
- **Professional Reporting** -- HTML, PDF, JSON, CSV, and MITRE ATT&CK
  Navigator layer export
- **Plugin System** -- extend the framework with custom modules via Python
  entry points
- **Docker Support** -- containerized deployment with persistent data volumes

---

## Module Categories

| Category        | Count  | Description                                    |
|-----------------|--------|------------------------------------------------|
| Reconnaissance  | 10+    | System profiling, service enumeration, defense detection |
| Escalation      | 45+    | Potato exploits, token abuse, UAC bypass, service hijacking, registry, kernel, PPL bypass |
| Credential      | 30+    | LSASS dumps, SAM/NTDS, Kerberoasting, DPAPI/DPAPI-NG, diamond tickets, browser creds |
| Lateral         | 12+    | PsExec, WMIExec, SMBExec, native pass-the-hash, pass-the-ticket, RDP |
| Evasion         | 10+    | AMSI bypass, ETW/ETW-TI patching, Defender disabling, AppLocker bypass |
| Persistence     | 15+    | Registry run keys, scheduled tasks, services, WMI events, golden tickets |
| AD              | 30+    | ADCS (ESC1-13), SCCM, Azure AD, delegation, NTLM relay, coercion |
| Relay           | 3+     | NTLM relay server, coerce-and-relay, hash capture |
| Payload         | 1      | Factory for DLL/EXE/MSI/PS1/BAT/VBS/HTA/SCT/INF with encoders |
| Auxiliary       | 5+     | Hash cracking (Hashcat/John), wordlist management, result import |

---

## Installation

### pip (Recommended)

```bash
pip install winxploit
```

With all optional integrations:

```bash
pip install winxploit[full]
```

### From Source

```bash
git clone https://github.com/Cy-S3c/Winxploit.git
cd winxploit
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Docker

```bash
docker compose up -d
docker attach winxploit
```

### Requirements

- Python 3.11+
- Linux (Kali, Parrot, Ubuntu, Arch, etc.)
- Network access to target Windows systems

---

## Quick Start

```bash
# Launch the framework
winxploit

# Create an engagement workspace
workspace create acme-pentest
workspace switch acme-pentest

# Set global target
setg RHOST 10.10.10.50
setg DOMAIN ACME.LOCAL

# Profile the target
use recon/profiler
run 1

# Check for privilege escalation
use escalation/potato/godpotato
check 1
run 1

# Harvest credentials
use credential/lsass/secretsdump
run 2

# View results
creds
sessions

# Generate report
report html /tmp/acme-report.html
```

---

## Architecture

```
Console / API  -->  Command Registry  -->  Module Loader  -->  Module
                                                                 |
                                                            check/run/cleanup
                                                                 |
                                                          Session + Transport
                                                                 |
                                                           Target Windows
```

- **Async everywhere** -- asyncio-based, all I/O is non-blocking
- **Transport abstraction** -- SMB, WinRM, WMI, SSH behind a unified interface
- **Event-driven** -- pub/sub event bus with wildcard subscriptions
- **SQLAlchemy 2.0** -- async ORM with SQLite (single-user) or PostgreSQL (team)
- **Plugin-ready** -- extend via Python entry points

For the full architecture breakdown, see the
[Architecture Guide](docs/guides/architecture.md).

---

## Documentation

| Guide                                                   | Description                          |
|---------------------------------------------------------|--------------------------------------|
| [Installation](https://Cy-S3c.github.io/winxploit/installation)         | Requirements, pip install, Docker      |
| [Getting Started](https://Cy-S3c.github.io/winxploit/getting-started)   | First launch, workspaces, connections  |
| [Commands](https://Cy-S3c.github.io/winxploit/commands)                 | Full console command reference         |
| [Modules](https://Cy-S3c.github.io/winxploit/modules)                   | All 160+ modules by category           |
| [Transports](https://Cy-S3c.github.io/winxploit/transports)             | Protocol capabilities & auth methods   |
| [OPSEC Engine](https://Cy-S3c.github.io/winxploit/opsec)                | OPSEC profiles and best practices      |
| [Attack Workflows](https://Cy-S3c.github.io/winxploit/attack-workflows) | Step-by-step engagement chains         |
| [REST API](https://Cy-S3c.github.io/winxploit/api)                      | API endpoints and WebSocket streaming  |
| [Docker](https://Cy-S3c.github.io/winxploit/docker)                     | Docker Compose deployment              |
| [Contributing](https://Cy-S3c.github.io/winxploit/contributing)         | Development setup and PR guidelines    |

---

## OPSEC Profiles

Winxploit includes four pre-configured OPSEC profiles that control which
modules and techniques are permitted:

| Profile        | Max Noise | Use Case                               |
|----------------|-----------|----------------------------------------|
| GHOST          | LOW       | Stealth-critical red team engagements  |
| PROFESSIONAL   | HIGH      | Standard penetration tests             |
| AGGRESSIVE     | LOUD      | Purple team / assumed-breach           |
| CTF            | LOUD      | Labs and CTF competitions              |

```
set profile PROFESSIONAL
```

---

## Contributing

Contributions are welcome. Please read the
[Contributing Guide](docs/guides/contributing.md) before submitting a pull
request.

```bash
# Development setup
pip install -e ".[dev]"
pre-commit install

# Run tests
pytest tests/ -x

# Type checking
mypy src/winxploit/

# Linting
ruff check src/
```

---

## Technology Stack

Python 3.11+ | asyncio | SQLAlchemy 2.0 | FastAPI | NetworkX | Impacket |
pywinrm | paramiko | ldap3 | prompt_toolkit | rich | Jinja2 | pydantic

---

## License

This project is licensed under the **GNU General Public License v3.0** --
see the [LICENSE](LICENSE) file for details.

---

## Disclaimer

**Winxploit is designed and intended exclusively for authorized security
testing, penetration testing, and security research.** Use of this tool
against systems without explicit written authorization is illegal and
unethical.

By using this software, you agree that:

1. You have obtained proper authorization before testing any system.
2. You are responsible for complying with all applicable laws and regulations.
3. The authors and contributors are not responsible for any misuse or damage
   caused by this software.
4. This tool is provided as-is, without warranty of any kind.

**Always obtain written authorization before conducting any security testing.**

---

## Acknowledgments

Winxploit builds on the work of many open-source security tools and
researchers. Special thanks to the communities behind Impacket, BloodHound,
Certipy, pypykatz, and the broader offensive security research community.
