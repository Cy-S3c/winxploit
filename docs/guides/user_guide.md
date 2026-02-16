# Winxploit User Guide

> Winxploit -- Unified Windows Exploitation Framework for Authorized Security Testing

This guide covers installation, configuration, and daily usage of the Winxploit
framework. It assumes you are a penetration tester, red-teamer, or security
researcher operating under an authorized engagement scope.

---

## Table of Contents

1. [Installation](#installation)
2. [Quick Start](#quick-start)
3. [Console Usage](#console-usage)
4. [Module Usage](#module-usage)
5. [Session Management](#session-management)
6. [Workspace Management](#workspace-management)
7. [Credential Management](#credential-management)
8. [Reporting](#reporting)
9. [OPSEC Profiles](#opsec-profiles)
10. [Resource Scripts](#resource-scripts)
11. [Configuration Reference](#configuration-reference)

---

## Installation

### Prerequisites

- Python 3.11 or later
- Linux operating system (Kali, Parrot, Ubuntu, Arch, etc.)
- Network access to target Windows systems (SMB 445, WinRM 5985/5986, etc.)

### Install via pip

The recommended way to install Winxploit for general use:

```bash
pip install winxploit
```

To include all optional integrations (BloodHound, pypykatz, Certipy, NetExec,
Coercer):

```bash
pip install winxploit[full]
```

### Install from Source

Clone the repository and install in editable (development) mode:

```bash
git clone https://github.com/hackchive-labs/winxploit.git
cd winxploit
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Verify the installation:

```bash
winxploit --version
```

### Docker

Run Winxploit inside a container with all dependencies pre-installed:

```bash
# Pull the official image
docker pull hackchivelabs/winxploit:latest

# Run interactively
docker run -it --rm \
  --network host \
  -v $(pwd)/workspaces:/root/.winxploit/workspaces \
  hackchivelabs/winxploit:latest

# Run with persistent data
docker run -it \
  --name winxploit \
  --network host \
  -v winxploit-data:/root/.winxploit \
  hackchivelabs/winxploit:latest
```

Build the image locally:

```bash
cd winxploit
docker build -t winxploit:local .
```

### Verifying Dependencies

After installation, verify that critical dependencies are available:

```bash
# Check Impacket
python -c "import impacket; print(impacket.__version__)"

# Check pywinrm
python -c "import winrm; print('pywinrm OK')"

# Check paramiko
python -c "import paramiko; print(paramiko.__version__)"

# Full dependency check
winxploit --check-deps
```

---

## Quick Start

This five-minute tutorial walks through a basic privilege escalation workflow.

### 1. Launch the Console

```bash
winxploit
```

You will see the framework banner with module, session, and credential counts.

### 2. Create a Workspace

```
winxploit > workspace create pentest-acme
[+] Workspace 'pentest-acme' created.
winxploit > workspace switch pentest-acme
[+] Switched to workspace: pentest-acme
```

### 3. Set Global Options

```
winxploit > setg RHOST 10.10.10.50
[+] Global: RHOST => 10.10.10.50
winxploit > setg DOMAIN ACME
[+] Global: DOMAIN => ACME
```

### 4. Run a Reconnaissance Module

```
winxploit > use recon/profiler
[+] Using module: recon/profiler
winxploit (recon/profiler) > show options
winxploit (recon/profiler) > run 1
```

### 5. Escalate Privileges

```
winxploit > use escalation/potato/godpotato
[+] Using module: escalation/potato/godpotato
winxploit (escalation/potato/godpotato) > check 1
[*] Target appears vulnerable (confidence: 0.95)
winxploit (escalation/potato/godpotato) > run 1
[+] Privilege escalation successful -- SYSTEM shell opened
```

### 6. Harvest Credentials

```
winxploit > use credential/lsass/secretsdump
[+] Using module: credential/lsass/secretsdump
winxploit (credential/lsass/secretsdump) > run 2
[+] 14 credentials harvested
winxploit > creds
```

### 7. Generate a Report

```
winxploit > report html /tmp/acme-report.html
[+] HTML report written to /tmp/acme-report.html
```

---

## Console Usage

### Launching the Console

```bash
# Standard launch
winxploit

# Launch with a specific workspace
winxploit --workspace myproject

# Launch with a resource script
winxploit -r setup.rc

# Launch with debug logging
winxploit --debug

# Launch with a specific database
winxploit --db postgresql://user:pass@localhost/winxploit

# Launch the REST API server
winxploit --api --api-port 8443
```

### Prompt

The console prompt reflects the current context:

```
winxploit >                                    # No module selected
winxploit (recon/profiler) >                   # Module selected
winxploit (escalation/potato/godpotato) >      # Different module
```

### Core Commands

| Command       | Description                                        |
|---------------|----------------------------------------------------|
| `help`        | Show all commands or help for a specific command   |
| `banner`      | Display the framework banner with stats            |
| `search`      | Search modules by keyword, category, or OPSEC      |
| `use`         | Select a module by path                            |
| `back`        | Deselect the current module                        |
| `info`        | Show detailed module information                   |
| `set`         | Set a module option                                |
| `setg`        | Set a global option (persists across modules)      |
| `unset`       | Unset a module option (revert to default)          |
| `show`        | Show options, modules, sessions, creds, etc.       |
| `run`         | Execute the current module                         |
| `check`       | Run the module's vulnerability check               |
| `sessions`    | List or interact with sessions                     |
| `session`     | Interact with a specific session                   |
| `creds`       | List, search, or manage credentials                |
| `workspace`   | Workspace management                               |
| `jobs`        | List or manage background jobs                     |
| `history`     | Show or clear command history                      |
| `exit`        | Exit the framework (graceful cleanup)              |

### Aliases

| Alias     | Maps to   |
|-----------|-----------|
| `exploit` | `run`     |
| `execute` | `run`     |
| `quit`    | `exit`    |
| `?`       | `help`    |
| `options` | `show`    |

### Searching Modules

```bash
# Search by keyword
search potato

# Search by category
search -c escalation

# Search by OPSEC rating
search -o stealth

# Search by reliability
search -r stable

# Search by author
search -a "Hackchive Labs"
```

### Show Command

The `show` command provides quick access to framework state:

```bash
show options       # Current module options
show modules       # All loaded modules
show sessions      # Active sessions
show creds         # Stored credentials
show hosts         # Known hosts
show loot          # Collected loot
show jobs          # Background jobs
show workspaces    # All workspaces
```

---

## Module Usage

### Module Lifecycle

Every module in Winxploit follows a three-phase lifecycle:

1. **check()** -- Non-destructive probe to determine if the target is vulnerable
2. **run()** -- Execute the module's primary action
3. **cleanup()** -- Remove artifacts created during run (if supported)

### Selecting a Module

```bash
# Use tab-completion to browse modules
use escalation/potato/godpotato
use credential/lsass/secretsdump
use recon/profiler
use lateral/psexec
```

### Viewing Module Information

```bash
# With a module selected
info

# For any module
info escalation/potato/juicypotato
```

The info output includes: name, description, authors, references, MITRE ATT&CK
mappings, target OS, required privileges, required access type, OPSEC rating,
reliability, cleanup support, and evasion chain.

### Setting Options

```bash
# Set a module-specific option
set RHOST 10.10.10.50
set RPORT 445
set COMMAND "whoami /all"

# Set a global option (applies to all modules that have this option)
setg RHOST 10.10.10.50
setg DOMAIN ACME.LOCAL

# Unset an option (revert to default)
unset RPORT

# View current options
show options
```

### Running a Module

```bash
# Run without a session (module manages its own connection)
run

# Run against a specific session
run 1

# Check vulnerability first, then run
check 1
run 1
```

### Returning to Base Context

```bash
back
```

### Module Categories

| Category      | Path Prefix    | Description                              |
|---------------|----------------|------------------------------------------|
| Reconnaissance | `recon/`      | System profiling, enumeration            |
| Escalation    | `escalation/`  | Privilege escalation techniques          |
| Credential    | `credential/`  | Credential harvesting and extraction     |
| Lateral       | `lateral/`     | Lateral movement between hosts           |
| Evasion       | `evasion/`     | Defense evasion and bypass               |
| Persistence   | `persistence/` | Persistence mechanisms                   |
| AD            | `ad/`          | Active Directory attacks                 |
| Auxiliary     | `auxiliary/`   | Hash cracking, wordlists, utilities      |

---

## Session Management

Sessions represent live connections to remote Windows hosts. They wrap a
transport (SMB, WinRM, WMI, SSH) and cache identity information.

### Listing Sessions

```bash
# List all sessions
sessions

# List active sessions only
sessions -l

# Show details via the show command
show sessions
```

### Interacting with a Session

```bash
# Interact with session 1 (drops into shell)
sessions -i 1

# Execute a command on a session
session 1 exec whoami /all

# Drop into an interactive shell
session 1 shell

# Refresh session info (re-enumerate user, privs, OS)
session 1 info

# File transfer
session 1 upload /tmp/tool.exe C:\Windows\Temp\tool.exe
session 1 download C:\Users\admin\Desktop\flag.txt /tmp/flag.txt

# Close a session
session 1 close
sessions -k 1
```

### Session Status Values

| Status   | Description                                |
|----------|--------------------------------------------|
| `active` | Connection is alive and usable             |
| `idle`   | Connection is alive but inactive           |
| `dead`   | Connection has been lost                   |
| `closed` | Session was explicitly closed              |

### Session Identity

Each session tracks:

- **User context** -- the Windows identity (e.g., `ACME\admin`)
- **Integrity level** -- Untrusted, Low, Medium, High, or System
- **Privileges** -- enabled token privileges (SeDebugPrivilege, etc.)
- **OS info** -- name, version, build, architecture

Use `session <id> info` to refresh this data at any time.

### Background Jobs

Modules can spawn background jobs within a session:

```bash
# List all background jobs
jobs

# Kill a specific job
jobs -k 3

# Kill all jobs
jobs -K
```

---

## Workspace Management

Workspaces provide isolated environments for different engagements. Each
workspace has its own database, credentials, sessions, and configuration.

### Commands

```bash
# Show current workspace
workspace

# List all workspaces
workspace list

# Create a new workspace
workspace create pentest-q4
workspace create pentest-q4 "Q4 2026 penetration test for ACME Corp"

# Switch to a workspace
workspace switch pentest-q4

# Rename a workspace
workspace rename pentest-q4 acme-2026-q4

# Delete a workspace
workspace delete old-workspace
```

### Workspace Data

Each workspace stores:

- SQLite database (hosts, sessions, credentials, findings, artifacts, loot)
- Module run history
- Configuration overrides
- Generated reports

Workspace data is stored under `~/.winxploit/workspaces/<name>/`.

---

## Credential Management

Winxploit maintains a credential store that tracks passwords, NTLM hashes,
Kerberos tickets, SSH keys, and certificates with full provenance.

### Listing Credentials

```bash
# List all credentials
creds

# Also accessible via show
show creds
```

### Searching Credentials

```bash
# Search by username
creds search -u administrator

# Search by domain
creds search -d ACME.LOCAL

# Search by type
creds search -t ntlm_hash
```

### Adding Credentials Manually

```bash
creds add ACME.LOCAL administrator P@ssw0rd!
```

### Exporting and Importing

```bash
# Export all credentials to a file
creds export /tmp/creds.json

# Import credentials from a file
creds import /tmp/creds.json
```

### Deleting Credentials

```bash
creds delete 42
```

### Credential Types

| Type               | Description                              |
|--------------------|------------------------------------------|
| `plaintext`        | Cleartext password                       |
| `ntlm_hash`       | NTLM hash (LM:NT or NT only)            |
| `kerberos_ticket`  | Kerberos TGT/TGS (.ccache or .kirbi)    |
| `aes_key`          | Kerberos AES-256 key                     |
| `ssh_key`          | SSH private key                          |
| `certificate`      | X.509 client certificate                 |

### Credential Provenance

Every credential records:

- Source module (which module harvested it)
- Source session (which session it was harvested from)
- Source host (which host it was found on)
- Timestamp of discovery
- Verification status
- Verified protocols (which protocols it has been confirmed valid on)
- Admin-on hosts (hosts where this credential has admin access)

---

## Reporting

Winxploit can generate professional engagement reports in multiple formats.

### Generating Reports

```bash
# HTML report
report html /tmp/engagement-report.html

# PDF report
report pdf /tmp/engagement-report.pdf

# JSON export (machine-readable)
report json /tmp/engagement-data.json

# CSV export
report csv /tmp/findings.csv

# MITRE ATT&CK Navigator layer
report mitre /tmp/attack-layer.json
```

### Report Contents

Reports include:

- **Executive Summary** -- high-level findings and risk assessment
- **Scope** -- target hosts and engagement parameters
- **Findings** -- vulnerabilities discovered, ordered by severity
- **Attack Paths** -- privilege escalation chains visualized
- **Credentials** -- harvested credentials (redacted in client reports)
- **MITRE ATT&CK Mapping** -- techniques used during the engagement
- **Artifacts** -- forensic artifacts created and their cleanup status
- **Timeline** -- chronological log of all module executions
- **Recommendations** -- remediation guidance for each finding

### Custom Report Templates

Place custom Jinja2 templates in `~/.winxploit/templates/` to override the
default report styling.

---

## OPSEC Profiles

OPSEC profiles control which modules and techniques are permitted, artifact
limits, and confirmation requirements. They allow you to match framework
behavior to the engagement rules.

### Setting a Profile

```bash
# Set the active OPSEC profile
set profile GHOST
set profile PROFESSIONAL
set profile AGGRESSIVE
set profile CTF
```

### Available Profiles

| Profile        | Max OPSEC | Preflight | Cleanup  | Description                    |
|----------------|-----------|-----------|----------|--------------------------------|
| `GHOST`        | LOW       | Required  | Required | Maximum stealth                |
| `PROFESSIONAL` | HIGH      | Required  | Required | Standard red-team engagement   |
| `AGGRESSIVE`   | LOUD      | Optional  | Optional | Assumed-breach / purple-team   |
| `CTF`          | LOUD      | Disabled  | Disabled | Lab / CTF -- nothing blocked   |

### Profile Details

**GHOST** -- Minimal footprint. Only stealth and low-noise modules are
permitted. Credential dumping techniques (LSASS, SAM, NTDS, DCSync) and
PowerShell execution are blocked. Maximum 2 artifacts per module. All
operations are logged. Cleanup is mandatory.

**PROFESSIONAL** -- Standard professional engagement profile. Most techniques
are permitted up to HIGH OPSEC rating. Pre-flight checks and cleanup are
enforced. All operations are logged for the engagement report. Maximum 5
artifacts per module.

**AGGRESSIVE** -- Assumed-breach or purple-team profile. Nearly all techniques
and modules are permitted, including LOUD operations. Only extreme risk scores
trigger a block. Pre-flight checks and cleanup are optional.

**CTF** -- Capture-the-flag and lab environment. Nothing is blocked. No
confirmations required. Pre-flight and cleanup are disabled.

### Custom Profiles

Create custom profiles based on an existing one:

```python
from winxploit.opsec.profiles.base import ProfileManager

manager = ProfileManager()
custom = manager.create_custom("my_stealth", base="GHOST", max_artifacts=1)
manager.save_profile(custom, "~/.winxploit/profiles/my_stealth.yaml")
```

For more details, see the [OPSEC Guide](opsec_guide.md).

---

## Resource Scripts

Resource scripts are text files containing one Winxploit command per line.
They automate repetitive workflows.

### Running a Resource Script

```bash
# From the console
resource /path/to/script.rc

# At launch
winxploit -r /path/to/script.rc
```

### Example Resource Script

```bash
# setup.rc -- Initial engagement setup
workspace create acme-2026
workspace switch acme-2026
setg RHOST 10.10.10.0/24
setg DOMAIN ACME.LOCAL
setg LHOST 10.10.14.5
set profile PROFESSIONAL
use recon/profiler
run
back
use recon/services
run
back
```

### Comments and Blank Lines

Lines starting with `#` are treated as comments. Blank lines are ignored.

---

## Configuration Reference

### Configuration File

The global configuration file is located at `~/.winxploit/config.yaml`.

### Configuration Options

```yaml
# ~/.winxploit/config.yaml

# General
workspace_dir: ~/.winxploit/workspaces
log_level: INFO
log_file: ~/.winxploit/winxploit.log
history_file: ~/.winxploit/history
history_size: 1000

# Database
database:
  driver: sqlite            # sqlite or postgresql
  path: ~/.winxploit/winxploit.db  # SQLite only
  url: ""                   # PostgreSQL connection URL

# Console
console:
  banner: true
  color: true
  prompt_style: default
  timestamp: false

# Transport defaults
transport:
  timeout: 30
  retries: 3
  retry_delay: 2.0
  ssl_verify: true

# OPSEC
opsec:
  default_profile: PROFESSIONAL
  log_all_operations: true
  confirm_loud_modules: true

# API server
api:
  enabled: false
  host: 127.0.0.1
  port: 8443
  api_key: ""               # Auto-generated if empty
  ssl_cert: ""
  ssl_key: ""

# Reporting
reporting:
  default_format: html
  template_dir: ~/.winxploit/templates
  include_credentials: false
  redact_passwords: true

# Integrations
integrations:
  bloodhound:
    neo4j_url: bolt://localhost:7687
    neo4j_user: neo4j
    neo4j_pass: ""
  c2:
    metasploit:
      host: ""
      port: 55553
      token: ""
    sliver:
      config: ""
    havoc:
      host: ""
      port: 40056
      user: ""
      password: ""
```

### Environment Variables

| Variable               | Description                              |
|------------------------|------------------------------------------|
| `WINXPLOIT_HOME`       | Override the default data directory       |
| `WINXPLOIT_CONFIG`     | Path to an alternative config file       |
| `WINXPLOIT_LOG_LEVEL`  | Override log level (DEBUG, INFO, etc.)    |
| `WINXPLOIT_DB_URL`     | Database connection URL                  |
| `WINXPLOIT_API_KEY`    | API authentication key                   |
| `WINXPLOIT_NO_COLOR`   | Disable colored output (set to `1`)      |

### Command-Line Arguments

```
usage: winxploit [-h] [--version] [--workspace NAME] [--db URL]
                 [--debug] [--no-banner] [--api] [--api-port PORT]
                 [--api-key KEY] [-r SCRIPT] [--check-deps]

options:
  -h, --help          Show help and exit
  --version           Show version and exit
  --workspace NAME    Start with a specific workspace
  --db URL            Database connection URL
  --debug             Enable debug logging
  --no-banner         Suppress the startup banner
  --api               Start the REST API server
  --api-port PORT     API server port (default: 8443)
  --api-key KEY       API authentication key
  -r SCRIPT           Execute a resource script on startup
  --check-deps        Check dependency availability and exit
```

---

## Further Reading

- [Module Development Guide](module_dev_guide.md) -- How to write custom modules
- [API Reference](api_reference.md) -- REST API and WebSocket documentation
- [Architecture](architecture.md) -- System design and component overview
- [OPSEC Guide](opsec_guide.md) -- Detailed OPSEC profile configuration
- [Contributing](contributing.md) -- How to contribute to the project
