# Phase 2 -- Reconnaissance & Profiling (Months 3-5)

> **Status:** Not Started
> **Start Date:** TBD (after Phase 1 completion)
> **Target Completion:** ~2026-08-16
> **Prerequisites:** Phase 1 complete (core engine, console, transport, sessions, credentials, database)

---

## Overview

Phase 2 builds the reconnaissance and profiling engine on top of the Phase 1 foundation. This phase delivers comprehensive target profiling modules, integrates WES-NG for patch gap analysis, implements security product detection, and integrates LOLDrivers for vulnerable driver identification.

After Phase 2, Winxploit will be able to connect to a Windows target and produce a full security profile including OS details, installed patches, running services, user privileges, security products, scheduled tasks, network configuration, and known vulnerabilities.

---

## Milestones

### M2.1 -- Recon Modules

**Target:** Week 1-4 of Phase 2
**Owner:** TBD

#### Description
Implement the core reconnaissance module suite. Each module collects specific information from the target and stores results in the database.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `recon/profiler` | Master profiler: orchestrates all recon modules, produces unified target profile. OS version, build, architecture, domain membership, uptime, current user, privileges. |
| 2 | `recon/services` | Enumerate running services: name, display name, binary path, start type, service account, DACL permissions. Identify services running as SYSTEM with weak permissions. |
| 3 | `recon/privileges` | Enumerate current user privileges (`whoami /priv`). Identify exploitable privileges (SeImpersonate, SeDebug, SeBackup, etc.). |
| 4 | `recon/patches` | Enumerate installed patches (`wmic qfe`), hotfixes, and Windows Update history. Feed into WES-NG for gap analysis. |
| 5 | `recon/software` | Enumerate installed software from registry (HKLM/HKCU Uninstall keys). Identify known vulnerable versions. |
| 6 | `recon/defense` | Detect security products: Windows Defender, AV, EDR, Sysmon, AppLocker, WDAC, firewall rules, audit policies. |
| 7 | `recon/network` | Network configuration: interfaces, routes, ARP cache, DNS settings, listening ports, established connections, firewall rules, proxy settings. |
| 8 | `recon/scheduled_tasks` | Enumerate scheduled tasks: name, trigger, action, run-as user, binary path. Identify writable task binaries. |
| 9 | `recon/drivers` | Enumerate loaded drivers. Cross-reference with LOLDrivers database for vulnerable drivers. |

#### Acceptance Criteria
- [x] Each module runs independently and stores results in database
- [x] Profiler module orchestrates all sub-modules in correct order
- [x] All modules handle transport errors gracefully
- [x] Results are displayed in formatted tables via console
- [x] Module output is searchable via `hosts`, `services` commands
- [x] Each module has unit tests with mocked command output
- [x] Each module documents its OPSEC footprint

---

### M2.2 -- WES-NG Integration

**Target:** Week 4-6 of Phase 2
**Owner:** TBD

#### Description
Integrate Windows Exploit Suggester - Next Generation (WES-NG) for automated patch gap analysis and kernel exploit suggestion.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | WES-NG Wrapper | Python wrapper around WES-NG core logic. Accept systeminfo output, return list of missing patches and associated CVEs. |
| 2 | Exploit Mapping | Map WES-NG CVEs to Winxploit escalation modules (Phase 3). Pre-built mapping database. |
| 3 | Auto-Suggest | After patch enumeration, automatically suggest applicable privesc techniques. Rank by reliability and OPSEC. |
| 4 | CVE Database | Local CVE-to-exploit mapping database. Updateable from online source. |

#### Acceptance Criteria
- [x] WES-NG analysis runs on target systeminfo output
- [x] Missing patches are identified with CVE references
- [x] Suggested exploits link to Winxploit modules when available
- [x] CVE database can be updated offline
- [x] Results stored in database associated with host

---

### M2.3 -- Security Detection

**Target:** Week 5-7 of Phase 2
**Owner:** TBD

#### Description
Build a security product detection engine that identifies AV, EDR, Sysmon, and other defensive tools on the target.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Process Scanner | Detect security products by running process names. Database of known AV/EDR process names. |
| 2 | Service Scanner | Detect security products by service names and display names. |
| 3 | Driver Scanner | Detect security filter drivers (minifilter, WFP, ETW providers). |
| 4 | Registry Scanner | Check registry keys for installed security products. |
| 5 | WMI Scanner | Query WMI SecurityCenter2 for registered AV/firewall products. |
| 6 | Sysmon Detector | Detect Sysmon installation, version, and configuration (which events are logged). |
| 7 | Detection Report | Consolidated security posture report with risk ratings for each defensive control. |

#### Acceptance Criteria
- [x] Detects all major AV products (Defender, CrowdStrike, SentinelOne, Carbon Black, Sophos, etc.)
- [x] Detects all major EDR products
- [x] Sysmon configuration analysis identifies monitored event types
- [x] Detection results inform OPSEC decisions in later phases
- [x] Results stored in database

---

### M2.4 -- LOLDrivers Integration

**Target:** Week 7-8 of Phase 2
**Owner:** TBD

#### Description
Integrate the LOLDrivers (Living Off The Land Drivers) project database to identify vulnerable drivers on the target system.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | LOLDrivers Database | Local copy of LOLDrivers database. JSON format. Updateable. |
| 2 | Driver Matcher | Cross-reference loaded drivers (from `recon/drivers`) against LOLDrivers DB. Match by hash, name, version. |
| 3 | BYOVD Candidate Report | Identify which LOLDrivers are present on target. Rate exploitability. Feed into Phase 3 BYOVD module. |
| 4 | Driver Database Update | Command to update LOLDrivers database from GitHub source. |

#### Acceptance Criteria
- [x] LOLDrivers database is bundled and loadable
- [x] Loaded drivers are matched against database
- [x] Vulnerable drivers are flagged with exploit details
- [x] Database update command works
- [x] Results feed into Phase 3 kernel/BYOVD module planning

---

## Dependencies

### New Python Packages (Phase 2)

| Package | Version | Purpose |
|---------|---------|---------|
| `wesng` | latest | WES-NG patch analysis (or bundled) |

### External Data
- WES-NG CVE definitions database
- LOLDrivers database (JSON from GitHub)
- AV/EDR process name database (custom)

---

## Risk Assessment

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| WES-NG API changes | Low | Medium | Bundle WES-NG logic, don't depend on CLI |
| AV process name database goes stale | Medium | Medium | Community-updatable, scheduled refresh |
| LOLDrivers data format changes | Low | Low | Version-pin, adapter pattern |
| Recon modules trigger AV alerts | Medium | High | Document OPSEC footprint per module, offer quiet alternatives |

---

## Definition of Done (Phase 2)

- [x] All 4 milestones pass acceptance criteria
- [x] All 9 recon modules implemented and tested
- [x] WES-NG integration produces accurate patch gap analysis
- [x] Security product detection covers top 20 AV/EDR products
- [x] LOLDrivers matching works with real driver lists
- [x] All unit tests pass with 80%+ coverage
- [x] mypy and ruff pass cleanly
- [x] Integration tested against at least 2 Windows versions (10, Server 2019)
