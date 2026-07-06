---
layout: default
title: Transports
---

# Transports

[Back to Home](./)

Winxploit supports 8 transport protocols for connecting to and interacting with Windows targets. Each transport has different capabilities, requirements, and use cases.

---

## Transport Overview

| Transport | Default Port | Protocol | Admin Required | Auth Methods |
|---|---|---|---|---|
| **SMB** | 445 | Named Pipes | Yes | Password, NTLM, Kerberos |
| **WinRM** | 5985 / 5986 | HTTP(S)/SOAP | Yes* | Password, NTLM, Kerberos |
| **PSRP** | 5985 / 5986 | HTTP(S)/PSRP | No | Password, NTLM, Kerberos |
| **WMI** | 135 | DCOM/RPC | Yes | Password, NTLM, Kerberos |
| **SSH** | 22 | SSH | Depends | Password, Key |
| **DCOM** | 135 | DCOM/RPC | Yes | Password, NTLM, Kerberos |
| **MSSQL** | 1433 | TDS | No | Password, Windows Auth |
| **RDP** | 3389 | RDP/NLA | No | Password, NTLM |

\* WinRM requires local admin by default. Non-admin users in the "Remote Management Users" group can connect but will have limited capabilities. Use PSRP for non-admin remoting.

---

## Capability Matrix

| Capability | SMB | WinRM | PSRP | WMI | SSH | DCOM | MSSQL | RDP |
|---|---|---|---|---|---|---|---|---|
| Command execution | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Limited |
| PowerShell execution | Yes | Yes | Yes | No | No | No | No | No |
| File upload | Yes | Yes | Yes | No | Yes | No | No | No |
| File download | Yes | Yes | Yes | No | Yes | No | No | No |
| Interactive shell | No | Yes | Yes | No | Yes | No | Yes | Yes |
| Pass-the-hash | Yes | Yes | Yes | Yes | No | Yes | No | Yes |
| Kerberos auth | Yes | Yes | Yes | Yes | No | Yes | No | No |
| Non-admin access | No | Limited | Yes | No | Yes | No | Yes | Yes |
| Stealth rating | Medium | Medium | High | Low | Medium | Low | High | Low |
| Firewall friendly | Medium | High | High | Low | High | Low | Medium | Medium |

---

## SMB (Server Message Block)

SMB transport communicates over port 445 using named pipes. It is the most universally available transport on Windows networks since file sharing is almost always enabled.

### Configuration

| Option | Default | Description |
|---|---|---|
| RHOSTS | | Target host(s) |
| RPORT | 445 | SMB port |
| USERNAME | | Authentication username |
| PASSWORD | | Authentication password |
| NTLM_HASH | | NTLM hash for pass-the-hash |
| DOMAIN | | Domain for authentication |
| PIPE_NAME | svcctl | Named pipe to use |
| TIMEOUT | 30 | Connection timeout (seconds) |

### When to Use SMB

- Target has port 445 open (very common)
- WinRM is not enabled
- You need file transfer capabilities
- You have an NTLM hash and want to use pass-the-hash

### Example

```bash
winxploit > use transport/smb
winxploit transport(smb) > set RHOSTS 10.10.10.50
winxploit transport(smb) > set USERNAME administrator
winxploit transport(smb) > set PASSWORD P@ssw0rd!
winxploit transport(smb) > set DOMAIN corp.local
winxploit transport(smb) > run

[*] Connecting to 10.10.10.50:445 via SMB...
[+] Session 1 opened (SMB) -> 10.10.10.50 as CORP\administrator
```

---

## WinRM (Windows Remote Management)

WinRM is Microsoft's implementation of WS-Management, providing remote management over HTTP (port 5985) or HTTPS (port 5986). It is the recommended transport when available.

### Configuration

| Option | Default | Description |
|---|---|---|
| RHOSTS | | Target host(s) |
| RPORT | 5985 | WinRM port (5986 for SSL) |
| USERNAME | | Authentication username |
| PASSWORD | | Authentication password |
| NTLM_HASH | | NTLM hash for pass-the-hash |
| DOMAIN | | Domain for authentication |
| SSL | false | Use HTTPS (port 5986) |
| TIMEOUT | 30 | Connection timeout (seconds) |
| REALM | | Kerberos realm |
| SPN | | Service Principal Name |

### When to Use WinRM

- Port 5985 or 5986 is open
- You need PowerShell execution capabilities
- You need file upload/download
- You need an interactive shell
- Default choice for most engagements

### SSL/TLS Configuration

For HTTPS connections on port 5986:

```bash
winxploit transport(winrm) > set SSL true
winxploit transport(winrm) > set RPORT 5986
winxploit transport(winrm) > run
```

### Example

```bash
winxploit > use transport/winrm
winxploit transport(winrm) > set RHOSTS 10.10.10.50
winxploit transport(winrm) > set USERNAME administrator
winxploit transport(winrm) > set PASSWORD P@ssw0rd!
winxploit transport(winrm) > run

[*] Connecting to 10.10.10.50:5985 via WinRM...
[+] Session 1 opened (WinRM) -> 10.10.10.50 as CORP\administrator
```

---

## PSRP (PowerShell Remoting Protocol)

PSRP is a native PowerShell remoting protocol that operates over the same ports as WinRM (5985/5986) but uses a different protocol layer. The key advantage of PSRP is that it works for non-admin users who are members of the "Remote Management Users" group.

### PSRP vs WinRM

| Feature | WinRM | PSRP |
|---|---|---|
| Port | 5985/5986 | 5985/5986 |
| Admin required | Yes (default) | No (Remote Management Users) |
| PowerShell support | Yes | Yes (native) |
| Protocol overhead | Lower | Slightly higher |
| Stealth | Medium | Higher |
| Dependency | Built-in | Requires `pypsrp` |
| Constrained mode | Cannot bypass | Better handling |

### When to Use PSRP

- Target user is a non-admin member of "Remote Management Users"
- You want better handling of PowerShell Constrained Language Mode
- You need native PowerShell remoting semantics
- Higher stealth is desired (traffic looks like legitimate PS remoting)

### Example

```bash
winxploit > use transport/psrp
winxploit transport(psrp) > set RHOSTS 10.10.10.50
winxploit transport(psrp) > set USERNAME svc_backup
winxploit transport(psrp) > set PASSWORD BackupSvc123!
winxploit transport(psrp) > run

[*] Connecting to 10.10.10.50:5985 via PSRP...
[+] Session 1 opened (PSRP) -> 10.10.10.50 as CORP\svc_backup
[*] Note: Non-admin session. Some modules may require escalation.
```

---

## WMI (Windows Management Instrumentation)

WMI transport uses DCOM over RPC (port 135) to execute commands via the WMI service. It provides semi-interactive command execution but does not support file transfer natively.

### Configuration

| Option | Default | Description |
|---|---|---|
| RHOSTS | | Target host(s) |
| RPORT | 135 | WMI/RPC port |
| USERNAME | | Authentication username |
| PASSWORD | | Authentication password |
| NTLM_HASH | | NTLM hash for pass-the-hash |
| DOMAIN | | Domain for authentication |
| NAMESPACE | root\cimv2 | WMI namespace |

### When to Use WMI

- Other transports are unavailable
- You want to execute commands via WMI (common in lateral movement)
- You need WQL query capabilities
- Port 135 is available

### Example

```bash
winxploit > use transport/wmi
winxploit transport(wmi) > set RHOSTS 10.10.10.50
winxploit transport(wmi) > set USERNAME administrator
winxploit transport(wmi) > set PASSWORD P@ssw0rd!
winxploit transport(wmi) > run

[*] Connecting to 10.10.10.50:135 via WMI...
[+] Session 1 opened (WMI) -> 10.10.10.50 as CORP\administrator
```

---

## SSH (Secure Shell)

SSH transport connects to Windows targets running an SSH server (OpenSSH for Windows). This is increasingly common on modern Windows installations.

### Configuration

| Option | Default | Description |
|---|---|---|
| RHOSTS | | Target host(s) |
| RPORT | 22 | SSH port |
| USERNAME | | Authentication username |
| PASSWORD | | Authentication password |
| KEY_FILE | | Path to SSH private key |
| TIMEOUT | 30 | Connection timeout (seconds) |

### When to Use SSH

- Target has OpenSSH for Windows installed
- You prefer SSH-based interaction
- Other Windows-specific transports are unavailable
- Cross-platform consistency is important

### Example

```bash
winxploit > use transport/ssh
winxploit transport(ssh) > set RHOSTS 10.10.10.50
winxploit transport(ssh) > set USERNAME administrator
winxploit transport(ssh) > set KEY_FILE /home/kali/.ssh/id_rsa
winxploit transport(ssh) > run

[*] Connecting to 10.10.10.50:22 via SSH...
[+] Session 1 opened (SSH) -> 10.10.10.50 as administrator
```

---

## DCOM (Distributed Component Object Model)

DCOM transport uses the Distributed Component Object Model over RPC to execute commands remotely. It leverages various DCOM objects (MMC20.Application, ShellWindows, ShellBrowserWindow) for code execution.

### Configuration

| Option | Default | Description |
|---|---|---|
| RHOSTS | | Target host(s) |
| RPORT | 135 | RPC port |
| USERNAME | | Authentication username |
| PASSWORD | | Authentication password |
| NTLM_HASH | | NTLM hash for pass-the-hash |
| DOMAIN | | Domain for authentication |
| OBJECT | MMC20 | DCOM object to use |

### DCOM Objects

| Object | Description |
|---|---|
| `MMC20` | MMC20.Application - ExecuteShellCommand |
| `ShellWindows` | ShellWindows - via Document.Application.ShellExecute |
| `ShellBrowserWindow` | ShellBrowserWindow - via Document.Application.ShellExecute |

### When to Use DCOM

- Other transports are blocked
- You want an alternative to SMB/WinRM for lateral movement
- RPC port 135 is available

### Example

```bash
winxploit > use transport/dcom
winxploit transport(dcom) > set RHOSTS 10.10.10.50
winxploit transport(dcom) > set USERNAME administrator
winxploit transport(dcom) > set PASSWORD P@ssw0rd!
winxploit transport(dcom) > set OBJECT MMC20
winxploit transport(dcom) > run

[*] Connecting to 10.10.10.50:135 via DCOM (MMC20.Application)...
[+] Session 1 opened (DCOM) -> 10.10.10.50 as CORP\administrator
```

---

## MSSQL (Microsoft SQL Server)

MSSQL transport connects to Microsoft SQL Server instances and leverages `xp_cmdshell` or other stored procedures for command execution.

### Configuration

| Option | Default | Description |
|---|---|---|
| RHOSTS | | Target host(s) |
| RPORT | 1433 | MSSQL port |
| USERNAME | | SQL or Windows username |
| PASSWORD | | Authentication password |
| DOMAIN | | Domain for Windows auth |
| DATABASE | master | Initial database |
| WINDOWS_AUTH | true | Use Windows authentication |

### When to Use MSSQL

- Target runs SQL Server with accessible port 1433
- You have SQL SA credentials or sysadmin role
- You want to leverage xp_cmdshell for command execution
- SQL Server is the initial foothold

### Example

```bash
winxploit > use transport/mssql
winxploit transport(mssql) > set RHOSTS 10.10.10.50
winxploit transport(mssql) > set USERNAME sa
winxploit transport(mssql) > set PASSWORD SqlAdmin123!
winxploit transport(mssql) > set WINDOWS_AUTH false
winxploit transport(mssql) > run

[*] Connecting to 10.10.10.50:1433 via MSSQL...
[+] Session 1 opened (MSSQL) -> 10.10.10.50 as sa
[*] xp_cmdshell enabled successfully
```

---

## RDP (Remote Desktop Protocol)

RDP transport provides access via Remote Desktop Protocol. This is primarily used for GUI-based interaction and specific attack scenarios.

### Configuration

| Option | Default | Description |
|---|---|---|
| RHOSTS | | Target host(s) |
| RPORT | 3389 | RDP port |
| USERNAME | | Authentication username |
| PASSWORD | | Authentication password |
| NTLM_HASH | | NTLM hash (Restricted Admin mode) |
| NLA | true | Network Level Authentication |

### When to Use RDP

- You need GUI interaction with the target
- Restricted Admin mode is enabled (for pass-the-hash)
- Other command-based transports are unavailable
- You want to interact with applications that require a desktop session

### Example

```bash
winxploit > use transport/rdp
winxploit transport(rdp) > set RHOSTS 10.10.10.50
winxploit transport(rdp) > set USERNAME administrator
winxploit transport(rdp) > set PASSWORD P@ssw0rd!
winxploit transport(rdp) > run

[*] Connecting to 10.10.10.50:3389 via RDP...
[+] Session 1 opened (RDP) -> 10.10.10.50 as CORP\administrator
```

---

## Authentication Methods

### Password Authentication

Standard username and password authentication. Supported by all transports.

```bash
set USERNAME administrator
set PASSWORD P@ssw0rd!
```

### NTLM Hash (Pass-the-Hash)

Use an NTLM hash instead of a plaintext password. The hash format is `LMHash:NTHash`. In most cases, the LM hash portion is `aad3b435b51404eeaad3b435b51404ee` (empty LM hash).

Supported by: SMB, WinRM, PSRP, WMI, DCOM, RDP (Restricted Admin mode).

```bash
set USERNAME administrator
set NTLM_HASH aad3b435b51404eeaad3b435b51404ee:2b576acbe6bcfda7294d6bd18041b8fe
```

### Kerberos Authentication

Use Kerberos tickets for authentication. Requires a valid TGT or configuration of a KDC.

Supported by: SMB, WinRM, PSRP, WMI, DCOM.

```bash
set USERNAME administrator
set DOMAIN corp.local
set REALM CORP.LOCAL
set KDC_HOST 10.10.10.50
set KERBEROS true
# Or provide a ccache file
set CCACHE /tmp/krb5cc_admin
```

### SSH Key Authentication

For SSH transport only. Use a private key file instead of a password.

```bash
set USERNAME administrator
set KEY_FILE /home/kali/.ssh/id_rsa
```

---

## Transport Selection Guide

Use this flowchart to choose the right transport for your engagement:

1. **Is port 5985/5986 open?**
   - Yes, and you have admin credentials -> **WinRM**
   - Yes, and you have non-admin credentials in Remote Management Users -> **PSRP**
2. **Is port 445 open?**
   - Yes, and you have admin credentials -> **SMB**
3. **Is port 22 open?**
   - Yes -> **SSH**
4. **Is port 135 open?**
   - Yes, prefer WMI queries -> **WMI**
   - Yes, prefer DCOM objects -> **DCOM**
5. **Is port 1433 open?**
   - Yes, and you have SQL credentials -> **MSSQL**
6. **Is port 3389 open?**
   - Yes, and you need GUI access -> **RDP**

---

## Transport Resilience

*New in v1.1.0*

All transports now include built-in resilience patterns to handle unreliable network conditions and prevent target overload.

### Retry with Exponential Backoff

Transient connection failures are automatically retried with exponential backoff. By default, transports retry up to 3 times with increasing delays (1s, 2s, 4s). This is configurable per transport:

```bash
winxploit transport(winrm) > set RETRY_COUNT 5
winxploit transport(winrm) > set RETRY_DELAY 2
winxploit transport(winrm) > set RETRY_BACKOFF exponential
```

### Circuit Breaker

If a transport connection fails repeatedly, the circuit breaker trips and temporarily prevents further connection attempts to the same target/port combination. This avoids flooding unresponsive targets and triggering lockout policies.

| State | Description |
|---|---|
| **CLOSED** | Normal operation, requests flow through |
| **OPEN** | Failures exceeded threshold, requests immediately fail for a cooldown period |
| **HALF-OPEN** | After cooldown, a single probe request is sent to test recovery |

The circuit breaker threshold and cooldown are configurable via global options:

```bash
winxploit > setg CIRCUIT_BREAKER_THRESHOLD 5
winxploit > setg CIRCUIT_BREAKER_COOLDOWN 60
```

### Bulkhead (Concurrency Limiting)

When targeting multiple hosts simultaneously (e.g., via RHOSTS with a CIDR range), the bulkhead pattern limits the number of concurrent connections to prevent resource exhaustion on both the attack platform and target network:

```bash
winxploit > setg MAX_CONCURRENT_CONNECTIONS 10
```

### Native SMB/WMI Transport

In addition to the Impacket-based transports, v1.1.0 introduces native SMB and WMI transport implementations that reduce external dependencies and provide improved stability. These are selected automatically when Impacket is unavailable, or can be forced with:

```bash
winxploit transport(smb) > set TRANSPORT_IMPL native
winxploit transport(wmi) > set TRANSPORT_IMPL native
```

---

[Back to Home](./) | [Previous: Commands](commands) | [Next: Modules](modules)
