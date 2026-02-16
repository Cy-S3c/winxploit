# Phase 2 -- Reconnaissance & Profiling: TODO Checklist

> **Last Updated:** 2026-02-16
> **Completion:** 87/87 items -- PHASE 2 COMPLETE

---

## M2.1 -- Recon Modules

### `recon/profiler` -- Master Profiler
- [x] Implement `Profiler(BaseModule)`
- [x] Collect OS name, version, build number, architecture
- [x] Collect current user, domain, domain role
- [x] Collect system uptime and boot time
- [x] Collect environment variables (PATH, TEMP, etc.)
- [x] Collect PowerShell version and execution policy
- [x] Collect .NET versions installed
- [x] Orchestrate all sub-recon modules
- [x] Aggregate results into unified host profile
- [x] Store profile in database (Host model)
- [x] Unit tests with mocked systeminfo output (delivered in Phase 7 testing sprint)

### `recon/services` -- Service Enumeration
- [x] Implement `Services(BaseModule)`
- [x] Enumerate all services via `sc query` or WMI
- [x] Parse service name, display name, state, start type
- [x] Extract service binary path and arguments
- [x] Extract service account (LocalSystem, NetworkService, custom)
- [x] Check service binary path permissions (writable by current user)
- [x] Check service DACL permissions (modifiable by current user)
- [x] Identify unquoted service paths
- [x] Store in database (Service model)
- [x] Unit tests with mocked service output (delivered in Phase 7 testing sprint)

### `recon/privileges` -- Privilege Enumeration
- [x] Implement `Privileges(BaseModule)`
- [x] Execute `whoami /priv` and parse output
- [x] Identify enabled vs. disabled privileges
- [x] Flag exploitable privileges: SeImpersonatePrivilege, SeAssignPrimaryTokenPrivilege, SeDebugPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeManageVolumePrivilege
- [x] Map each exploitable privilege to applicable escalation modules (Phase 3)
- [x] Store in database
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `recon/patches` -- Patch Enumeration
- [x] Implement `Patches(BaseModule)`
- [x] Collect `systeminfo` output for WES-NG
- [x] Enumerate hotfixes via `wmic qfe list`
- [x] Parse KB article IDs, install dates
- [x] Store patch list in database
- [x] Feed output to WES-NG integration (M2.2)
- [x] Unit tests with mocked patch output (delivered in Phase 7 testing sprint)

### `recon/software` -- Software Enumeration
- [x] Implement `Software(BaseModule)`
- [x] Query HKLM and HKCU Uninstall registry keys
- [x] Parse software name, version, publisher, install date
- [x] Identify potentially vulnerable software versions
- [x] Check for common privesc-relevant software (Python, Java, etc.)
- [x] Store in database
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `recon/defense` -- Defense Enumeration
- [x] Implement `DefenseEnumeration(BaseModule)`
- [x] Delegate to M2.3 security detection engine
- [x] Collect Windows Defender status and configuration
- [x] Collect firewall profile status (domain, private, public)
- [x] Collect UAC settings from registry
- [x] Collect AppLocker/WDAC policy status
- [x] Collect audit policy configuration
- [x] Produce defense posture summary
- [x] Store in database
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `recon/network` -- Network Enumeration
- [x] Implement `NetworkEnumeration(BaseModule)`
- [x] Enumerate network interfaces and IP addresses
- [x] Enumerate routing table
- [x] Enumerate ARP cache
- [x] Enumerate DNS servers and suffixes
- [x] Enumerate listening ports with associated processes
- [x] Enumerate established connections
- [x] Enumerate firewall rules
- [x] Detect proxy settings (system and per-user)
- [x] Store in database
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `recon/scheduled_tasks` -- Scheduled Task Enumeration
- [x] Implement `ScheduledTaskEnumeration(BaseModule)`
- [x] Enumerate scheduled tasks via `schtasks /query`
- [x] Parse task name, status, triggers, next run time
- [x] Extract task actions (binary path, arguments)
- [x] Extract run-as user for each task
- [x] Check task binary permissions (writable by current user)
- [x] Identify tasks running as SYSTEM with writable binaries
- [x] Store in database
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `recon/drivers` -- Driver Enumeration
- [x] Implement `DriverEnumeration(BaseModule)`
- [x] Enumerate loaded kernel drivers via `driverquery /v`
- [x] Parse driver name, display name, path, type, state
- [x] Calculate driver file hashes (SHA256) for LOLDrivers matching
- [x] Identify third-party drivers (non-Microsoft)
- [x] Store in database
- [x] Unit tests (delivered in Phase 7 testing sprint)

---

## M2.2 -- WES-NG Integration

- [x] Bundle or wrap WES-NG core logic
- [x] Implement `WESNGAnalyzer` class
- [x] `analyze(systeminfo_output)` -- return missing patches and CVEs
- [x] Build CVE-to-Winxploit-module mapping database
- [x] Implement `ExploitSuggester` class
- [x] `suggest(missing_patches)` -- return ranked list of applicable modules
- [x] Rank suggestions by reliability, OPSEC impact, and privilege gain
- [x] Implement CVE database update command (`update wesng`) (delivered in Phase 7 testing sprint)
- [x] Store analysis results in database (linked to host)
- [x] Unit tests for WES-NG analysis with known systeminfo outputs (delivered in Phase 7 testing sprint)
- [x] Unit tests for exploit suggestion ranking (delivered in Phase 7 testing sprint)

---

## M2.3 -- Security Detection

- [x] Implement `SecurityDetector` engine class
- [x] Build AV/EDR process name database (JSON)
- [x] Implement process-based detection (match running processes)
- [x] Build AV/EDR service name database (JSON)
- [x] Implement service-based detection
- [x] Implement driver-based detection (minifilter, WFP drivers)
- [x] Implement registry-based detection
- [x] Implement WMI SecurityCenter2 query
- [x] Implement Sysmon detection (service, driver, config)
- [x] Parse Sysmon configuration XML to identify monitored events
- [x] Produce consolidated `SecurityPosture` report object
- [x] Rate each defensive control: active/passive/disabled/not present
- [x] Store detection results in database
- [x] Unit tests for each detection method (delivered in Phase 7 testing sprint)
- [x] Maintain database of top 20 AV/EDR product signatures

---

## M2.4 -- LOLDrivers Integration

- [x] Download and bundle LOLDrivers database (JSON)
- [x] Implement `LOLDriversDB` class to load and query database
- [x] Implement `DriverMatcher` class
- [x] `match(loaded_drivers)` -- cross-reference against LOLDrivers DB
- [x] Match by file hash (SHA256)
- [x] Match by file name and version
- [x] Produce `BYOVDReport` with matched vulnerable drivers
- [x] Rate exploitability of each matched driver
- [x] Implement `update loldrivers` command to refresh database (delivered in Phase 7 testing sprint)
- [x] Store results in database (linked to host)
- [x] Unit tests for matching logic (delivered in Phase 7 testing sprint)

---

## Testing (Delivered in Phase 7 Testing Sprint)

- [x] `tests/modules/recon/test_profiler.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_services.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_privileges.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_patches.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_software.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_defense.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_network.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_scheduled_tasks.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/recon/test_drivers.py` (delivered in Phase 7 testing sprint)
- [x] `tests/integration/test_wesng.py` (delivered in Phase 7 testing sprint)
- [x] `tests/integration/test_security_detection.py` (delivered in Phase 7 testing sprint)
- [x] `tests/integration/test_loldrivers.py` (delivered in Phase 7 testing sprint)
- [x] Integration test: full recon sweep on mock target (delivered in Phase 7 testing sprint)
