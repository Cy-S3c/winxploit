---
layout: default
title: OPSEC Engine
---

# OPSEC Engine

[Back to Home](./)

Winxploit includes a built-in Operational Security (OPSEC) engine that helps operators manage the noise level of their activities, track artifacts left on target systems, and maintain awareness of defensive controls.

---

## What is OPSEC in Winxploit?

The OPSEC engine serves three primary functions:

1. **Noise Control** -- Every module has an assigned OPSEC level indicating how likely it is to trigger detection. The OPSEC profile can block modules that exceed a configured noise threshold.

2. **Artifact Tracking** -- When modules create files, registry keys, services, or scheduled tasks on a target, the OPSEC engine records these artifacts for later cleanup.

3. **Security Detection** -- Before executing modules, the engine can run preflight checks to identify defensive controls (AV, EDR, Sysmon, AMSI) and warn the operator or automatically adapt.

---

## OPSEC Levels

Every module is assigned one of five OPSEC levels indicating its noise footprint:

| Level | Description | Typical Detection Risk |
|---|---|---|
| **STEALTH** | Read-only operations, no artifacts, no process creation | Minimal -- unlikely to trigger alerts |
| **LOW** | Minor artifacts, standard API calls, blends with normal activity | Low -- may appear in verbose logs |
| **MEDIUM** | Creates processes, writes temporary files, makes network calls | Moderate -- may trigger behavioral rules |
| **HIGH** | Creates services, modifies registry, writes to protected locations | High -- likely to trigger AV/EDR alerts |
| **LOUD** | Kernel operations, driver loading, LSASS manipulation | Very high -- expected to trigger multiple alerts |

### Viewing Module OPSEC Levels

```bash
# Check a module's OPSEC level
winxploit > info escalation/potato/sweet

  ...
  OPSEC Level: MEDIUM
  ...

# Search for stealthy modules only
winxploit > search -o stealth

# Search for modules up to LOW noise
winxploit > search -o low
```

---

## OPSEC Profiles

Winxploit provides 4 pre-configured OPSEC profiles that control how the framework behaves during an engagement.

### GHOST

The most restrictive profile. Designed for engagements with mature security teams and active threat hunting.

| Setting | Value |
|---|---|
| **Max OPSEC Level** | LOW |
| **Preflight Checks** | Always (mandatory) |
| **Auto Cleanup** | Enabled (immediate) |
| **Blocked Techniques** | LSASS access, driver loading, service creation, kernel exploits |
| **Artifact Limit** | 5 (maximum artifacts before forced cleanup) |
| **Logging Awareness** | Active (checks for Sysmon, Script Block Logging) |
| **File Writes** | Restricted (in-memory only where possible) |

```bash
winxploit > set OPSEC_PROFILE ghost
[*] OPSEC Profile: GHOST
[*] Max noise level: LOW
[*] Preflight checks: MANDATORY
[*] Auto cleanup: ENABLED
[!] The following module categories are BLOCKED:
    - credential/lsass/* (LSASS access)
    - escalation/kernel/* (kernel exploitation)
    - persistence/service (service creation)
    - persistence/golden_ticket (DC persistence)
    - persistence/skeleton_key (DC persistence)
    - evasion/defender_manipulation (AV tampering)
    - evasion/sysmon_evasion (log tampering)
```

### PROFESSIONAL

Balanced profile for standard penetration testing engagements. Allows most techniques but enforces preflight checks and artifact tracking.

| Setting | Value |
|---|---|
| **Max OPSEC Level** | MEDIUM |
| **Preflight Checks** | Recommended (warning if skipped) |
| **Auto Cleanup** | Enabled (deferred to session close) |
| **Blocked Techniques** | Kernel exploits, skeleton key |
| **Artifact Limit** | 20 |
| **Logging Awareness** | Active |
| **File Writes** | Allowed with tracking |

```bash
winxploit > set OPSEC_PROFILE professional
[*] OPSEC Profile: PROFESSIONAL
[*] Max noise level: MEDIUM
[*] Preflight checks: RECOMMENDED
[*] Auto cleanup: ENABLED (deferred)
[!] The following module categories are BLOCKED:
    - escalation/kernel/byovd (driver loading)
    - escalation/kernel/runner (kernel exploits)
    - persistence/skeleton_key (DC persistence)
```

### AGGRESSIVE

Permissive profile for time-constrained engagements where speed matters more than stealth. Most techniques are allowed.

| Setting | Value |
|---|---|
| **Max OPSEC Level** | HIGH |
| **Preflight Checks** | Optional (disabled by default) |
| **Auto Cleanup** | Disabled (manual cleanup) |
| **Blocked Techniques** | None |
| **Artifact Limit** | Unlimited |
| **Logging Awareness** | Passive (informational only) |
| **File Writes** | Unrestricted |

```bash
winxploit > set OPSEC_PROFILE aggressive
[*] OPSEC Profile: AGGRESSIVE
[*] Max noise level: HIGH
[*] Preflight checks: OPTIONAL
[*] Auto cleanup: DISABLED
[*] No techniques blocked.
```

### CTF

No restrictions. All safety checks disabled. Designed for CTF competitions and lab environments.

| Setting | Value |
|---|---|
| **Max OPSEC Level** | LOUD |
| **Preflight Checks** | Disabled |
| **Auto Cleanup** | Disabled |
| **Blocked Techniques** | None |
| **Artifact Limit** | Unlimited |
| **Logging Awareness** | Disabled |
| **File Writes** | Unrestricted |

```bash
winxploit > set OPSEC_PROFILE ctf
[*] OPSEC Profile: CTF
[*] Max noise level: LOUD
[*] All safety checks DISABLED.
[!] WARNING: This profile provides NO operational security.
    Only use in lab/CTF environments.
```

---

## Profile Comparison

| Feature | GHOST | PROFESSIONAL | AGGRESSIVE | CTF |
|---|---|---|---|---|
| Max OPSEC Level | LOW | MEDIUM | HIGH | LOUD |
| Preflight Checks | Mandatory | Recommended | Optional | Disabled |
| Auto Cleanup | Immediate | Deferred | Disabled | Disabled |
| Blocked Techniques | Many | Some | None | None |
| Artifact Limit | 5 | 20 | Unlimited | Unlimited |
| Logging Awareness | Active | Active | Passive | Disabled |
| Recommended For | Red team, APT sim | Standard pentest | Time-limited | CTF/Labs |

---

## Artifact Tracking

The OPSEC engine automatically tracks artifacts created on target systems during module execution. Artifacts include:

- **Files** -- Executables, DLLs, scripts, dumps written to disk
- **Registry Keys** -- Run keys, COM objects, IFEO entries
- **Services** -- Windows services installed for execution or persistence
- **Scheduled Tasks** -- Tasks created for persistence or execution
- **WMI Objects** -- Event subscriptions, filters, consumers
- **Processes** -- Spawned processes that may still be running

### Viewing Artifacts

```bash
winxploit > show artifacts

Tracked Artifacts (Session 2 - 10.10.10.50):
  ID  Type       Path/Name                              Module                    Status
  --  ----       ---------                              ------                    ------
  1   File       C:\Windows\Temp\wx_8f3a.exe            escalation/potato/sweet   Active
  2   Service    wxsvc                                  lateral/psexec            Cleaned
  3   RegKey     HKCU\Software\Classes\ms-settings      escalation/uac/fodhelper  Active
  4   Task       \Microsoft\Windows\WxTask              persistence/scheduled_task Active
  5   File       C:\Windows\Temp\debug.dmp              credential/lsass/nanodump Cleaned
```

### Manual Cleanup

```bash
# Clean up a specific artifact
winxploit > cleanup 1
[*] Removing file C:\Windows\Temp\wx_8f3a.exe from 10.10.10.50...
[+] Artifact 1 cleaned.

# Clean up all artifacts for a session
winxploit > cleanup --session 2
[*] Cleaning 3 active artifacts on session 2...
[+] All artifacts cleaned.

# Clean up all artifacts across all sessions
winxploit > cleanup --all
[*] Cleaning 7 active artifacts across 3 sessions...
[+] All artifacts cleaned.
```

---

## LOLDrivers Integration

Winxploit integrates with the LOLDrivers project to identify known-vulnerable drivers on target systems and for BYOVD (Bring Your Own Vulnerable Driver) attacks.

### How It Works

1. The `recon/drivers` module enumerates loaded kernel drivers on the target.
2. Driver hashes are compared against the LOLDrivers database.
3. Vulnerable drivers are flagged for potential BYOVD exploitation.
4. The `escalation/kernel/byovd` module can deploy and exploit known vulnerable drivers.

```bash
winxploit > use recon/drivers
winxploit recon(drivers) > set SESSION 1
winxploit recon(drivers) > run

[*] Enumerating loaded drivers...
[*] Comparing against LOLDrivers database (1,247 entries)...

[+] Loaded Drivers: 142
[!] Potentially Vulnerable Drivers Found:
    Driver: RTCore64.sys (MSI Afterburner)
    Hash:   01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862571c2056d6b856
    Status: Known vulnerable (CVE-2019-16098) - Arbitrary R/W
    LOLDrivers: https://www.loldrivers.io/drivers/xxx/

[+] Results saved to workspace.
```

---

## Security Detector

The security detector runs as a preflight check before module execution (when enabled by the OPSEC profile). It identifies defensive controls that might detect the module's activities.

### Detected Controls

| Control | Detection Method |
|---|---|
| Windows Defender | Service status, exclusions, real-time protection |
| CrowdStrike Falcon | Process and driver presence |
| Carbon Black | Process and driver presence |
| SentinelOne | Process and driver presence |
| Sysmon | Service and driver presence, config analysis |
| AMSI | AmsiInitialize availability |
| AppLocker | Policy enumeration |
| WDAC | CI policy check |
| Script Block Logging | Registry key check |
| Module Logging | Registry key check |
| Transcription | Registry key check |
| Credential Guard | Registry and WMI check |
| PPL (Protected Process Light) | LSASS protection status |

### Preflight Check Example

```bash
winxploit credential(mimikatz) > run

[*] OPSEC Preflight Check (Profile: PROFESSIONAL)
[*] Module: credential/lsass/mimikatz (OPSEC Level: HIGH)
[!] WARNING: Module OPSEC level (HIGH) exceeds profile maximum (MEDIUM)

[*] Security Controls Detected:
    [!] Windows Defender: ACTIVE (Real-time protection ON)
    [!] AMSI: ENABLED
    [!] Sysmon: ACTIVE (logging process creation, image loads)
    [!] Script Block Logging: ENABLED
    [!] LSASS PPL: NOT ENABLED
    [!] Credential Guard: NOT ENABLED

[!] Recommendations:
    1. Run evasion/amsi_bypass before LSASS access
    2. Run evasion/etw_patch to suppress ETW events
    3. Consider credential/lsass/nanodump (OPSEC: MEDIUM) as alternative

[?] Proceed anyway? [y/N]:
```

---

## Setting the OPSEC Profile

### Via Console

```bash
# Set profile for current session
winxploit > set OPSEC_PROFILE ghost

# Set profile globally
winxploit > setg OPSEC_PROFILE professional

# View current OPSEC status
winxploit > show opsec
```

### Via CLI Flag

```bash
winxploit --opsec ghost
winxploit --opsec professional
```

### Via Resource File

```
# engagement.rc
set OPSEC_PROFILE professional
setg SESSION 1
```

```bash
winxploit -r engagement.rc
```

---

## Defense Pre-Checks

*New in v1.1.0*

The defense pre-check system has been significantly expanded to provide comprehensive detection of security controls before module execution. Pre-checks are performed automatically based on the active OPSEC profile.

### EDR Detection

Winxploit now detects the following EDR/AV products by checking for running processes, services, and kernel drivers:

| Product | Detection Method |
|---|---|
| **CrowdStrike Falcon** | CSFalconService, csagent.sys driver |
| **SentinelOne** | SentinelAgent.exe, SentinelMonitor driver |
| **Carbon Black** | CbDefense/CbResponse services, CbStream driver |
| **Microsoft Defender for Endpoint** | MsSense.exe, SenseIR service |
| **Windows Defender** | WinDefend service, MsMpEng.exe, real-time protection status |
| **Sophos** | SavService, HitmanPro services |
| **Symantec/Broadcom** | SepMasterService, ccSvcHst.exe |
| **Cortex XDR** | CyveraService, traps process |

### ASR Rule Checking

Attack Surface Reduction (ASR) rules in Windows Defender can block common attack techniques. Winxploit enumerates active ASR rules and warns when a module's technique conflicts with an enabled rule:

```bash
[*] ASR Rules Detected:
    [!] Block credential stealing from LSASS: ENABLED (Block)
    [!] Block process creations from PSExec/WMI: ENABLED (Audit)
    [!] Block executable content from email/webmail: ENABLED (Block)
    [ ] Block Office applications from creating child processes: DISABLED
```

### AppLocker and WDAC Status

The pre-check system identifies AppLocker and Windows Defender Application Control (WDAC) policies that may prevent payload execution:

- **AppLocker**: Enumerates rules for EXE, DLL, Script, and MSI execution
- **WDAC/Code Integrity**: Checks for UMCI (User Mode Code Integrity) and HVCI enforcement

### Credential Guard and PPL Detection

Before attempting LSASS-based credential extraction, Winxploit checks for:

- **Credential Guard**: Virtualization-based security isolating LSASS secrets
- **PPL (Protected Process Light)**: Kernel-level protection on the LSASS process
- **RunAsPPL registry key**: Determines if LSASS runs as a protected process

When PPL is detected, the pre-check recommends using `escalation/ppl/ppl_bypass` before credential harvesting.

---

## Multi-Locale Windows Support

*New in v1.1.0*

Winxploit modules now support multi-locale Windows installations. Command output parsing and privilege name matching work correctly on Windows systems configured in the following languages:

| Language | Locale Code |
|---|---|
| English | en-US |
| German | de-DE |
| French | fr-FR |
| Spanish | es-ES |
| Japanese | ja-JP |
| Italian | it-IT |
| Portuguese | pt-BR |

This means modules like `recon/privileges` correctly identify token privileges (e.g., `SeImpersonatePrivilege`) regardless of whether the target outputs localized privilege names. Service enumeration, scheduled task parsing, and registry queries also handle locale-specific output formats.

---

## Custom OPSEC Rules

Advanced operators can define custom OPSEC rules by creating a profile configuration:

```python
# custom_profile.py
from winxploit.opsec import OpsecProfile, OpsecLevel

class CustomProfile(OpsecProfile):
    name = "custom_stealth"
    max_level = OpsecLevel.LOW
    preflight_required = True
    auto_cleanup = True
    cleanup_mode = "immediate"
    artifact_limit = 10
    blocked_modules = [
        "credential/lsass/mimikatz",
        "escalation/kernel/*",
        "persistence/golden_ticket",
        "persistence/skeleton_key",
    ]
    blocked_techniques = [
        "lsass_access",
        "driver_load",
        "service_creation",
    ]
```

Load custom profiles with:

```bash
winxploit > set OPSEC_PROFILE /path/to/custom_profile.py
[*] Custom OPSEC Profile loaded: custom_stealth
```

---

[Back to Home](./) | [Previous: Modules](modules) | [Next: Attack Workflows](attack-workflows)
