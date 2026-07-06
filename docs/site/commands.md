---
layout: default
title: Command Reference
---

# Command Reference

[Back to Home](./)

Winxploit provides 24 core commands and several aliases for navigating the framework, managing sessions, running modules, and organizing engagement data.

---

## Command Summary

| Command | Aliases | Description |
|---|---|---|
| `help` | `?` | Display help information |
| `banner` | | Display the Winxploit banner |
| `use` | | Select a module by path |
| `back` | | Deselect the current module |
| `search` | | Search modules by keyword |
| `show` | | Display information (modules, options, transports, etc.) |
| `set` | | Set a module or global option |
| `setg` | | Set a global option |
| `unset` | | Unset a module option |
| `run` | `exploit`, `execute` | Execute the selected module |
| `check` | | Run the module's check method (pre-flight) |
| `info` | | Display detailed module information |
| `sessions` | | List all active sessions |
| `session` | | Interact with a specific session |
| `creds` | | Manage stored credentials |
| `hosts` | | Manage known hosts |
| `loot` | | Manage collected loot |
| `workspace` | | Manage workspaces |
| `jobs` | | Manage background jobs |
| `history` | | Display command history |
| `report` | | Generate engagement reports (HTML, PDF, JSON, CSV, MITRE ATT&CK) |
| `reload` | | Reload modules from disk |
| `exit` | `quit` | Exit the framework |

---

## Detailed Command Reference

### help

Display help information for the framework or a specific command.

**Syntax:**

```
help [command]
```

**Aliases:** `?`

**Examples:**

```bash
# Show general help with all commands
winxploit > help

# Show help for a specific command
winxploit > help use
winxploit > help set
winxploit > ? sessions
```

---

### banner

Display the Winxploit ASCII art banner with version and statistics.

**Syntax:**

```
banner
```

**Examples:**

```bash
winxploit > banner
```

---

### use

Select a module by its full path. This sets the current module context, changing the prompt and making the module's options available.

**Syntax:**

```
use <module_path>
```

**Examples:**

```bash
# Select a recon module
winxploit > use recon/systeminfo/profiler

# Select an escalation module
winxploit > use escalation/potato/sweet

# Select a credential harvesting module
winxploit > use credential/lsass/mimikatz

# Select a transport
winxploit > use transport/winrm

# Tab completion is supported
winxploit > use esca<TAB>
escalation/potato/sweet     escalation/potato/juicy    ...
```

---

### back

Deselect the current module and return to the root console prompt.

**Syntax:**

```
back
```

**Examples:**

```bash
winxploit recon(profiler) > back
winxploit >
```

---

### search

Search for modules by keyword. Searches module names, descriptions, and tags.

**Syntax:**

```
search <keyword> [keyword2 ...]
search -t <tag>
search -c <category>
search -o <opsec_level>
```

**Options:**

| Flag | Description |
|---|---|
| `-t` | Search by tag |
| `-c` | Search by category |
| `-o` | Filter by maximum OPSEC noise level |
| `-a` | Search author |

**Examples:**

```bash
# Search by keyword
winxploit > search potato
[*] Matching modules:

  #   Module                              Description                    OPSEC
  -   ------                              -----------                    -----
  1   escalation/potato/sweet             Sweet Potato escalation        MEDIUM
  2   escalation/potato/juicy             Juicy Potato escalation        MEDIUM
  3   escalation/potato/god               God Potato escalation          MEDIUM
  4   escalation/potato/rotten            Rotten Potato escalation       HIGH
  ...

# Search by category
winxploit > search -c credential

# Search by OPSEC level (show only STEALTH and LOW)
winxploit > search -o low privilege

# Search by tag
winxploit > search -t kerberos

# Multiple keywords
winxploit > search uac bypass
```

---

### show

Display various types of information depending on the argument provided.

**Syntax:**

```
show <type>
```

**Types:**

| Type | Description |
|---|---|
| `modules` | List all available modules |
| `options` | Show options for the current module (alias: `show settings`) |
| `transports` | List available transport protocols |
| `sessions` | List active sessions |
| `creds` | List stored credentials |
| `hosts` | List known hosts |
| `loot` | List collected loot |
| `opsec` | Show current OPSEC profile and settings |
| `jobs` | List background jobs |
| `advanced` | Show advanced module options |

**Aliases:** `options` is an alias for `show options`

**Examples:**

```bash
# List all modules
winxploit > show modules

# Show current module options
winxploit recon(profiler) > show options

# Show OPSEC status
winxploit > show opsec

# Show advanced options for current module
winxploit escalation(sweet_potato) > show advanced
```

---

### set

Set an option for the currently selected module or a framework-level option.

**Syntax:**

```
set <option> <value>
```

**Examples:**

```bash
# Set target information
winxploit transport(winrm) > set RHOSTS 10.10.10.50
winxploit transport(winrm) > set USERNAME administrator
winxploit transport(winrm) > set PASSWORD P@ssw0rd!

# Set session for a module
winxploit recon(profiler) > set SESSION 1

# Set OPSEC profile
winxploit > set OPSEC_PROFILE ghost

# Set output format
winxploit recon(profiler) > set OUTPUT json

# Set boolean values
winxploit transport(winrm) > set SSL true
```

---

### setg

Set a global option that persists across all modules. Global options are automatically applied to any module that has a matching option name.

**Syntax:**

```
setg <option> <value>
```

**Examples:**

```bash
# Set a global session (applied to all modules with a SESSION option)
winxploit > setg SESSION 1

# Set global target
winxploit > setg RHOSTS 10.10.10.50

# Set global credentials
winxploit > setg USERNAME administrator
winxploit > setg PASSWORD P@ssw0rd!

# Set global OPSEC profile
winxploit > setg OPSEC_PROFILE professional
```

---

### unset

Clear a previously set module option.

**Syntax:**

```
unset <option>
```

**Examples:**

```bash
winxploit transport(winrm) > unset PASSWORD
winxploit transport(winrm) > unset NTLM_HASH
```

---

### run

Execute the currently selected module. This is the primary command for launching attacks, running enumeration, and establishing connections.

**Syntax:**

```
run [options]
run -j          # Run as background job
run -o <file>   # Save output to file
```

**Aliases:** `exploit`, `execute`

**Options:**

| Flag | Description |
|---|---|
| `-j` | Run the module as a background job |
| `-o` | Save module output to the specified file |
| `-q` | Quiet mode (minimal output) |

**Examples:**

```bash
# Run the current module
winxploit recon(profiler) > run

# Run as a background job
winxploit escalation(sweet_potato) > run -j
[*] Module running as job 1

# Run with output saved to file
winxploit recon(profiler) > run -o /tmp/recon_results.json

# Using aliases
winxploit escalation(sweet_potato) > exploit
winxploit escalation(sweet_potato) > execute
```

---

### check

Run the module's pre-flight check method to verify if the target is vulnerable without executing the full exploit. Not all modules support the check method.

**Syntax:**

```
check
```

**Examples:**

```bash
winxploit escalation(sweet_potato) > set SESSION 1
winxploit escalation(sweet_potato) > check

[*] Checking if target is vulnerable to Sweet Potato...
[+] Target appears VULNERABLE
    - SeImpersonatePrivilege: Enabled
    - OS: Windows Server 2019 (Build 17763)
    - DCOM port available: Yes
```

---

### info

Display detailed information about the currently selected module, including description, author, references, OPSEC rating, and required options.

**Syntax:**

```
info [module_path]
```

**Examples:**

```bash
# Info for the currently selected module
winxploit escalation(sweet_potato) > info

  Name:        Sweet Potato
  Module:      escalation/potato/sweet
  Category:    Escalation
  Author:      D4RK V0RT3X
  Description: Exploits SeImpersonatePrivilege using a combination of
               COM/DCOM NTLM reflection and token impersonation to obtain
               SYSTEM-level access.
  References:
    - https://github.com/CCob/SweetPotato
  OPSEC Level: MEDIUM
  Reliability: Excellent
  Targets:     Windows 10, Windows Server 2016/2019/2022
  Required:    SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege

# Info for a module by path (without selecting it)
winxploit > info escalation/potato/juicy
```

---

### sessions

List all active sessions with their transport type, target, user, and connection time.

**Syntax:**

```
sessions [-v]
sessions -k <id>
sessions -K
sessions -u <id>
```

**Options:**

| Flag | Description |
|---|---|
| `-v` | Verbose output with additional session details |
| `-k` | Kill (close) a specific session by ID |
| `-K` | Kill all active sessions |
| `-u` | Upgrade a session (e.g., elevate privileges) |

**Examples:**

```bash
# List all sessions
winxploit > sessions

Active Sessions:
  ID  Transport  Target        User               Arch  Integrity  Opened
  --  ---------  ------        ----               ----  ---------  ------
  1   WinRM      10.10.10.50   CORP\svc_backup    x64   Medium     5 min ago
  2   WinRM      10.10.10.50   CORP\SYSTEM        x64   SYSTEM     2 min ago
  3   SMB        10.10.10.51   CORP\admin          x64   High       30 sec ago

# Kill a session
winxploit > sessions -k 3
[*] Closing session 3...
[+] Session 3 closed.

# Kill all sessions
winxploit > sessions -K
[!] Closing all 2 active sessions...
[+] All sessions closed.

# Verbose listing
winxploit > sessions -v
```

---

### session

Interact directly with a specific session. Opens an interactive shell or PowerShell prompt on the target.

**Syntax:**

```
session <id>
session -i <id>
```

**Examples:**

```bash
# Interact with session 1
winxploit > session 1
[*] Interacting with session 1 (WinRM -> 10.10.10.50)
[*] Type 'background' or press Ctrl+Z to return to Winxploit

PS C:\Users\svc_backup> whoami
corp\svc_backup

PS C:\Users\svc_backup> background
[*] Backgrounding session 1...
winxploit >
```

---

### creds

Manage the credential store. View, add, delete, and search stored credentials.

**Syntax:**

```
creds [-a] [-d <id>] [-s <keyword>] [-t <type>]
```

**Options:**

| Flag | Description |
|---|---|
| (none) | List all stored credentials |
| `-a` | Add a credential manually |
| `-d` | Delete a credential by ID |
| `-s` | Search credentials by keyword |
| `-t` | Filter by type (password, ntlm, kerberos, ticket) |

**Examples:**

```bash
# List all credentials
winxploit > creds

# Add a credential manually
winxploit > creds -a
[?] Type [password/ntlm/kerberos]: password
[?] Username: CORP\admin
[?] Password: P@ssw0rd!
[+] Credential added (ID: 5)

# Search credentials
winxploit > creds -s admin

# Filter by type
winxploit > creds -t ntlm

# Delete a credential
winxploit > creds -d 3
```

---

### hosts

Manage known hosts discovered during the engagement.

**Syntax:**

```
hosts [-a] [-d <id>] [-s <keyword>]
```

**Options:**

| Flag | Description |
|---|---|
| (none) | List all known hosts |
| `-a` | Add a host manually |
| `-d` | Delete a host by ID |
| `-s` | Search hosts by keyword |

**Examples:**

```bash
# List all hosts
winxploit > hosts

# Add a host manually
winxploit > hosts -a 10.10.10.52 -n FILE01 -o "Windows Server 2022"

# Search
winxploit > hosts -s DC

# Delete
winxploit > hosts -d 2
```

---

### loot

Manage collected loot (files, hashes, tickets, and other artifacts).

**Syntax:**

```
loot [-t <type>] [-d <id>]
```

**Options:**

| Flag | Description |
|---|---|
| (none) | List all collected loot |
| `-t` | Filter by type (hashes, tickets, files, configs) |
| `-d` | Delete a loot entry by ID |

**Examples:**

```bash
# List all loot
winxploit > loot

# Filter by type
winxploit > loot -t hashes
winxploit > loot -t tickets

# Delete
winxploit > loot -d 1
```

---

### workspace

Manage engagement workspaces. See the [Getting Started](getting-started) guide for detailed workspace usage.

**Syntax:**

```
workspace [name]
workspace -a <name>
workspace -d <name>
workspace -r <old_name> <new_name>
```

**Options:**

| Flag | Description |
|---|---|
| (none) | List all workspaces |
| `name` | Switch to the named workspace |
| `-a` | Add (create) a new workspace |
| `-d` | Delete a workspace |
| `-r` | Rename a workspace |

**Examples:**

```bash
winxploit > workspace
winxploit > workspace -a new_engagement
winxploit > workspace new_engagement
winxploit > workspace -r new_engagement client_q4
winxploit > workspace -d client_q4
```

---

### jobs

Manage background jobs. Modules executed with `run -j` appear here.

**Syntax:**

```
jobs [-k <id>] [-K] [-v]
```

**Options:**

| Flag | Description |
|---|---|
| (none) | List all background jobs |
| `-k` | Kill a specific job by ID |
| `-K` | Kill all background jobs |
| `-v` | Verbose output |

**Examples:**

```bash
# List jobs
winxploit > jobs

Background Jobs:
  ID  Module                        Status    Started
  --  ------                        ------    -------
  1   escalation/potato/sweet       Running   2 min ago
  2   credential/lsass/mimikatz     Complete  5 min ago

# Kill a job
winxploit > jobs -k 1
[*] Killing job 1...
[+] Job 1 killed.
```

---

### history

Display the command history for the current session.

**Syntax:**

```
history [count]
history -c
```

**Options:**

| Flag | Description |
|---|---|
| `count` | Show the last N commands |
| `-c` | Clear command history |

**Examples:**

```bash
# Show full history
winxploit > history

# Show last 10 commands
winxploit > history 10

# Clear history
winxploit > history -c
```

---

### report

Generate engagement reports in various formats. Reports include findings, credentials, hosts, sessions, attack paths, and MITRE ATT&CK mapping.

**Syntax:**

```
report [options]
report --format <format>
report --output <file>
report --sections <section1,section2,...>
```

**Options:**

| Flag | Description |
|---|---|
| `--format` | Report format: `html`, `pdf`, `json`, `csv`, `mitre` |
| `--output` | Output file path |
| `--sections` | Comma-separated list of sections to include |
| `--workspace` | Workspace to report on (default: current) |

**Examples:**

```bash
# Generate HTML report for current workspace
winxploit > report --format html --output /tmp/report.html

# Generate PDF report with specific sections
winxploit > report --format pdf --sections summary,hosts,credentials,loot --output /tmp/report.pdf

# Export MITRE ATT&CK mapping
winxploit > report --format mitre --output /tmp/attack_map.json

# Generate CSV export of credentials
winxploit > report --format csv --sections credentials --output /tmp/creds.csv
```

---

### reload

Reload all modules from disk. Useful during development or after updating module files.

**Syntax:**

```
reload
```

**Examples:**

```bash
winxploit > reload
[*] Reloading modules...
[+] 153 modules loaded successfully.
```

---

### exit

Exit the Winxploit framework. If active sessions exist, you will be prompted for confirmation.

**Syntax:**

```
exit [-y]
quit [-y]
```

**Aliases:** `quit`

**Options:**

| Flag | Description |
|---|---|
| `-y` | Skip confirmation prompt |

**Examples:**

```bash
winxploit > exit
[!] You have 3 active sessions. Exit anyway? [y/N]: y
[*] Closing all sessions...
[*] Goodbye.

# Skip confirmation
winxploit > exit -y
```

---

## Alias Summary

| Alias | Resolves To |
|---|---|
| `exploit` | `run` |
| `execute` | `run` |
| `quit` | `exit` |
| `?` | `help` |
| `options` | `show options` |
| `reload` | `reload` |

---

[Back to Home](./) | [Previous: Getting Started](getting-started) | [Next: Transports](transports)
