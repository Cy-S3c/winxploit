---
layout: default
title: Winxploit - Windows Privilege Escalation Framework
---

# Winxploit

## Escalate Everything

**Winxploit** is a modular Windows privilege escalation framework designed for authorized penetration testing and red team engagements. It provides a unified console for reconnaissance, privilege escalation, credential harvesting, Active Directory attacks, lateral movement, evasion, and persistence on Windows targets.

Built by **D4RK V0RT3X** | [Hackchive Labs](https://github.com/Cy-S3c/Winxploit)

---

## Feature Overview

| Feature | Details |
|---|---|
| **Modules** | 160+ attack and enumeration modules |
| **Categories** | 10 categories: Recon, Escalation, Credential Harvesting, Active Directory, Lateral Movement, Evasion, Persistence, Relay, Payload, Auxiliary |
| **Transports** | 8 protocols: SMB, WinRM, PSRP, WMI, SSH, DCOM, MSSQL, RDP |
| **OPSEC Profiles** | 4 profiles: GHOST, PROFESSIONAL, AGGRESSIVE, CTF |
| **OPSEC Engine** | 5 noise levels with artifact tracking and automatic cleanup |
| **Workspaces** | Isolated engagement workspaces with full data separation |
| **Credential Store** | Centralized credential management with automatic reuse |
| **REST API** | FastAPI-based REST + WebSocket API for integration and automation |
| **Docker Support** | Full Docker Compose deployment with optional PostgreSQL and Neo4j |
| **Reporting** | Export results in JSON, CSV, and HTML formats |
| **Web UI** | React-based Web UI with BRC4-inspired interface (`winxploit-web`) |

---

## Quick Install

```bash
# Clone the repository
git clone https://github.com/Cy-S3c/Winxploit.git
cd Winxploit

# Install with development dependencies
pip install -e ".[dev]"

# Launch the framework
winxploit
```

For detailed installation instructions including Docker deployment, see the [Installation Guide](installation).

---

## Quick Start

```bash
# Launch Winxploit
winxploit -w engagement_01

# Connect to a target via WinRM
winxploit > use transport/winrm
winxploit transport(winrm) > set RHOSTS 10.10.10.50
winxploit transport(winrm) > set USERNAME admin
winxploit transport(winrm) > set PASSWORD P@ssw0rd!
winxploit transport(winrm) > run

# Reconnaissance
winxploit > use recon/systeminfo/profiler
winxploit recon(profiler) > set SESSION 1
winxploit recon(profiler) > run

# Privilege escalation
winxploit > use escalation/potato/sweet
winxploit escalation(sweet_potato) > set SESSION 1
winxploit escalation(sweet_potato) > run

# Credential harvesting
winxploit > use credential/lsass/mimikatz
winxploit credential(mimikatz) > set SESSION 2
winxploit credential(mimikatz) > run

# View harvested credentials
winxploit > creds
```

For a complete walkthrough, see the [Getting Started](getting-started) guide.

---

## Documentation

| Page | Description |
|---|---|
| [Installation](installation) | Requirements, pip install, Docker setup, optional dependencies |
| [Getting Started](getting-started) | First launch, CLI flags, workspaces, first connection and module |
| [Commands](commands) | Full reference for all 24 console commands and aliases |
| [Transports](transports) | All 8 transport protocols, capabilities, authentication methods |
| [Modules](modules) | Complete reference for 160+ modules across 10 categories |
| [OPSEC Engine](opsec) | OPSEC levels, profiles, artifact tracking, cleanup |
| [Attack Workflows](attack-workflows) | Step-by-step attack chains for common engagement scenarios |
| [REST API](api) | API endpoints, authentication, WebSocket streaming |
| [Docker](docker) | Docker Compose, building from source, environment variables |
| [Contributing](contributing) | Development setup, code style, writing modules, PR guidelines |

---

## Disclaimer

Winxploit is intended for **authorized security testing and educational purposes only**. Unauthorized access to computer systems is illegal. Always obtain proper written authorization before conducting any penetration testing activities. The authors assume no liability for misuse of this software.

---

<p align="center">
  <strong>D4RK V0RT3X</strong> | <strong>Hackchive Labs</strong><br>
  <a href="https://github.com/Cy-S3c/Winxploit">GitHub</a>
</p>
