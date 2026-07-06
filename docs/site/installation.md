---
layout: default
title: Installation
---

# Installation

[Back to Home](./)

---

## Requirements

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.11+ | Python 3.12 recommended |
| Operating System | Linux | Kali Linux or Parrot OS recommended |
| pip | 23.0+ | For editable installs |
| git | 2.30+ | For cloning the repository |

Winxploit is designed to run on Linux attack platforms. Kali Linux and Parrot OS are recommended because they ship with many of the optional tools (Hashcat, John the Ripper, CrackMapExec) pre-installed.

---

## Install from Source

### 1. Clone the Repository

```bash
git clone https://github.com/Cy-S3c/Winxploit.git
cd Winxploit
```

### 2. Create a Virtual Environment (Recommended)

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Winxploit

Standard installation:

```bash
pip install -e .
```

With development and testing dependencies:

```bash
pip install -e ".[dev]"
```

With all optional dependencies (PSRP, BloodHound, Impacket, Web UI, etc.):

```bash
pip install -e ".[full]"
```

### 4. Verify Installation

```bash
winxploit --version
```

You should see output similar to:

```
Winxploit v1.1.0 - Windows Privilege Escalation Framework
by D4RK V0RT3X | Hackchive Labs
```

---

## Docker Installation

Docker is the fastest way to get a fully configured Winxploit environment with PostgreSQL for persistent storage and optional Neo4j for Active Directory graph visualization.

### Quick Start with Docker Compose

```bash
cd Winxploit
docker compose up -d
docker attach winxploit
```

### Building from Source

```bash
docker build -t winxploit:latest .
docker run -it --name winxploit winxploit:latest
```

For full Docker documentation including service configuration, environment variables, and volume mounts, see the [Docker Guide](docker).

---

## Optional Dependencies

Winxploit has optional dependencies that enable additional functionality. These are not required for core operation but unlock specific modules and transports.

### PSRP Transport

The PowerShell Remoting Protocol (PSRP) transport requires the `pypsrp` library. PSRP is particularly useful for connecting to targets where the user is a member of the "Remote Management Users" group but is not a local administrator.

```bash
pip install pypsrp
```

### BloodHound Integration

For Active Directory graph analysis and attack path visualization:

```bash
pip install bloodhound
```

Winxploit can ingest BloodHound data and use it to identify privilege escalation paths across the domain.

### Hashcat and John the Ripper

For offline password cracking of harvested hashes. These are system packages, not Python libraries.

```bash
# Kali / Debian
sudo apt install hashcat john

# Arch
sudo pacman -S hashcat john
```

Winxploit's auxiliary modules (`auxiliary/hashcat` and `auxiliary/john`) provide a wrapper interface for managing cracking jobs directly from the console.

### Impacket

Winxploit bundles its own transport implementations, but Impacket provides additional protocol support and is used by some lateral movement modules.

```bash
pip install impacket
```

### Neo4j (Optional, for AD Graph)

If you want Active Directory attack path visualization:

```bash
# Using Docker (recommended)
docker run -d --name neo4j -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/bloodhound \
  neo4j:latest
```

### Web UI

Winxploit v1.1.0 includes a React-based Web UI with a BRC4-inspired interface. When installed with the `[full]` extra, launch the Web UI with:

```bash
winxploit-web
```

The Web UI connects to the Winxploit REST API and provides a graphical interface for session management, module execution, credential browsing, and real-time event monitoring. By default it is served at `https://localhost:3443`.

---

## Database Configuration

Winxploit uses SQLite by default for zero-configuration operation. For team engagements or persistent data, PostgreSQL is recommended.

### SQLite (Default)

No configuration needed. Data is stored in `~/.winxploit/winxploit.db`.

### PostgreSQL

Set the database URL in your environment or configuration:

```bash
export WINXPLOIT_DB_URL="postgresql://winxploit:password@localhost:5432/winxploit"
```

Or in the Docker Compose environment, this is configured automatically.

---

## Verifying Installation

After installation, run through this checklist to verify everything is working:

```bash
# Check version
winxploit --version

# Launch and verify module loading
winxploit -q -x "show modules" -x "exit"

# Check available transports
winxploit -q -x "show transports" -x "exit"

# Check OPSEC engine
winxploit -q -x "show opsec" -x "exit"
```

If all commands produce output without errors, your installation is complete.

---

## Troubleshooting

### Python version mismatch

```
ERROR: Requires Python >= 3.11
```

Ensure you are using Python 3.11 or later. Check with `python3 --version`.

### Missing system dependencies

Some modules require system libraries for cryptographic operations:

```bash
sudo apt install libffi-dev libssl-dev build-essential
```

### Permission denied on winxploit command

If `winxploit` is not found after installation, ensure your Python scripts directory is in `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

### Docker: cannot connect to daemon

Ensure Docker is running and your user is in the `docker` group:

```bash
sudo systemctl start docker
sudo usermod -aG docker $USER
# Log out and log back in for group changes to take effect
```

---

[Back to Home](./) | [Next: Getting Started](getting-started)
