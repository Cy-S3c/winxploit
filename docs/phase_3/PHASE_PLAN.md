# Phase 3 -- Escalation Modules (Months 5-8)

> **Status:** COMPLETE
> **Start Date:** 2026-02-16
> **Completed:** 2026-02-16
> **Prerequisites:** Phase 1 (foundation), Phase 2 (recon/profiling)
> **Result:** 58 files, 18,574 lines, 6/6 milestones, all code validated

---

## Overview

Phase 3 is the heart of Winxploit -- implementing all privilege escalation modules. This phase covers the Potato exploit family, service abuse techniques, registry-based escalation, token manipulation, UAC bypass, and kernel exploit integration. Each module follows the `WinxploitModule` base class pattern established in Phase 1 and leverages recon data from Phase 2 to determine applicability.

---

## Milestones

### M3.1 -- Potato Engine

**Target:** Week 1-4 of Phase 3
**Owner:** TBD

#### Description
Implement a decision engine that selects the optimal Potato variant based on target OS version, patch level, privileges, and OPSEC profile. Wrap all 12 major Potato variants.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `escalation/potato/engine` | Decision engine: inputs target profile, outputs best Potato variant. Considers OS version, patches, privileges, security products. |
| 2 | `escalation/potato/hot_potato` | Hot Potato (MS16-075): NBNS spoofing + WPAD + NTLM relay |
| 3 | `escalation/potato/rotten_potato` | Rotten Potato: NTLM reflection via DCOM |
| 4 | `escalation/potato/juicy_potato` | Juicy Potato: DCOM CLSID abuse, requires SeImpersonate |
| 5 | `escalation/potato/sweet_potato` | Sweet Potato: combines multiple techniques |
| 6 | `escalation/potato/rogue_potato` | Rogue Potato: remote DCOM activation |
| 7 | `escalation/potato/generic_potato` | Generic Potato: HTTP/named pipe impersonation |
| 8 | `escalation/potato/god_potato` | God Potato: RPC-based impersonation |
| 9 | `escalation/potato/local_potato` | Local Potato: NTLM local auth relay |
| 10 | `escalation/potato/coerced_potato` | Coerced Potato: pipe impersonation via coercion |
| 11 | `escalation/potato/silver_potato` | Silver Potato: newer DCOM variant |
| 12 | `escalation/potato/ef_potato` | EfsPotato: EFS RPC abuse |
| 13 | `escalation/potato/s4u_potato` | S4U Potato: S4U2Self ticket impersonation |

#### Acceptance Criteria
- [x] Decision engine selects correct Potato for given target profile
- [x] Each Potato wrapper uploads binary, executes, retrieves output
- [x] Each module validates prerequisites (privileges, OS version)
- [x] OPSEC ratings assigned to each variant
- [x] Binary management: download, verify hash, cache locally
- [x] All modules have `check()` method to verify vulnerability
- [x] Unit tests with mocked execution (delivered in Phase 7 testing sprint)

---

### M3.2 -- Service Modules

**Target:** Week 3-6 of Phase 3
**Owner:** TBD

#### Description
Implement privilege escalation modules that abuse Windows service misconfigurations.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `escalation/service/dacl_abuse` | Modify service configuration when current user has ChangeConfig permission on a service running as SYSTEM. |
| 2 | `escalation/service/binary_replace` | Replace writable service binary with payload. Restart service for SYSTEM execution. |
| 3 | `escalation/service/unquoted_path` | Exploit unquoted service binary paths with spaces. Plant binary in earlier path component. |
| 4 | `escalation/service/dll_hijack` | DLL search order hijacking in service binary directories. Plant malicious DLL. |
| 5 | `escalation/service/failure_abuse` | Abuse service failure recovery settings to execute commands on service crash. |

#### Acceptance Criteria
- [x] Each module identifies vulnerable services from recon data
- [x] Each module has `check()` to verify exploitability non-destructively
- [x] Binary replacement includes backup and restore capability
- [x] DLL hijack identifies writable directories in DLL search order
- [x] All modules include cleanup methods
- [x] Unit tests with mocked service configurations (delivered in Phase 7 testing sprint)

---

### M3.3 -- Registry Modules

**Target:** Week 5-7 of Phase 3
**Owner:** TBD

#### Description
Implement privilege escalation modules that abuse Windows registry misconfigurations.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `escalation/registry/always_install_elevated` | Exploit AlwaysInstallElevated policy to install MSI as SYSTEM. |
| 2 | `escalation/registry/image_path` | Modify service ImagePath registry value when writable. |
| 3 | `escalation/registry/autorun` | Plant binary in writable autorun registry locations for execution at next privileged logon. |
| 4 | `escalation/registry/ifeo` | Image File Execution Options debugger injection. Redirect privileged process execution to payload. |

#### Acceptance Criteria
- [x] Each module checks registry permissions before attempting modification
- [x] AlwaysInstallElevated checks both HKLM and HKCU keys
- [x] Autorun identifies writable autorun locations
- [x] IFEO injection targets high-privilege processes
- [x] All modules include cleanup/restore
- [x] Unit tests with mocked registry data (delivered in Phase 7 testing sprint)

---

### M3.4 -- Token Modules

**Target:** Week 6-9 of Phase 3
**Owner:** TBD

#### Description
Implement privilege escalation via Windows token and privilege abuse.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `escalation/token/sedebug` | SeDebugPrivilege: inject into SYSTEM process (e.g., winlogon). |
| 2 | `escalation/token/sebackup` | SeBackupPrivilege: read any file (SAM, SYSTEM hive, NTDS.dit). |
| 3 | `escalation/token/serestore` | SeRestorePrivilege: write any file. Plant DLL or overwrite binary. |
| 4 | `escalation/token/seloaddriver` | SeLoadDriverPrivilege: load vulnerable kernel driver for kernel-mode code execution. |
| 5 | `escalation/token/setakeownership` | SeTakeOwnershipPrivilege: take ownership of protected files/registry keys. |
| 6 | `escalation/token/semanagevolume` | SeManageVolumePrivilege: abuse volume management for arbitrary file write. |
| 7 | `escalation/token/impersonation` | Token impersonation: steal and impersonate SYSTEM tokens from running processes. |

#### Acceptance Criteria
- [x] Each module checks if the required privilege is enabled
- [x] SeDebug process injection targets are configurable
- [x] SeBackup reads SAM/SYSTEM hives and extracts hashes
- [x] Token impersonation enumerates and lists available tokens
- [x] All modules handle privilege not available gracefully
- [x] Unit tests (delivered in Phase 7 testing sprint)

---

### M3.5 -- UAC Bypass

**Target:** Week 8-10 of Phase 3
**Owner:** TBD

#### Description
Implement UAC bypass techniques for medium-integrity to high-integrity escalation.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `escalation/uac/fodhelper` | Fodhelper.exe registry hijack bypass |
| 2 | `escalation/uac/eventvwr` | Event Viewer MSC file handler bypass |
| 3 | `escalation/uac/sdclt` | Sdclt.exe binary planting bypass |
| 4 | `escalation/uac/cmstp` | CMSTP.exe INF file bypass |
| 5 | `escalation/uac/computerdefaults` | ComputerDefaults.exe registry bypass |
| 6 | `escalation/uac/disk_cleanup` | Disk Cleanup scheduled task DLL hijack |
| 7 | `escalation/uac/token_duplication` | Token duplication from elevated auto-elevating process |

#### Acceptance Criteria
- [x] Each module checks UAC settings (ConsentPromptBehavior, EnableLUA)
- [x] Each module validates target OS version compatibility
- [x] Successful bypass results in high-integrity execution
- [x] Cleanup removes registry modifications / planted files
- [x] Unit tests (delivered in Phase 7 testing sprint)

---

### M3.6 -- Kernel Integration

**Target:** Week 10-12 of Phase 3
**Owner:** TBD

#### Description
Integrate kernel exploit management with WES-NG suggestions and implement BYOVD module.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Exploit Suggester UI | Console command to show suggested kernel exploits based on M2.2 analysis. |
| 2 | Kernel Binary Manager | Download, verify, and cache pre-compiled kernel exploit binaries. Support multiple architectures (x86/x64). |
| 3 | Kernel Exploit Runner | Upload and execute kernel exploit binary via session. Capture new SYSTEM shell. |
| 4 | `escalation/kernel/byovd` | Bring Your Own Vulnerable Driver: upload and load vulnerable driver from LOLDrivers (M2.4), use driver exploit for kernel-mode execution. |

#### Acceptance Criteria
- [x] Exploit suggester shows relevant kernel exploits with confidence rating
- [x] Binary manager downloads from configured source, verifies SHA256
- [x] Kernel exploit runner handles success and failure
- [x] BYOVD uploads, loads, and exploits vulnerable driver
- [x] All exploits have rollback capability (unload driver, remove files)
- [x] Unit tests (delivered in Phase 7 testing sprint)

---

## Risk Assessment

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| Potato binaries flagged by AV | High | High | Offer source compilation, custom builds, AMSI bypass (Phase 6) |
| Kernel exploits cause BSOD | Medium | Critical | Thorough compatibility checking, warn user, require confirmation |
| Service modification breaks target | Medium | High | Always backup original config, provide rollback |
| UAC bypass techniques patched | Medium | Medium | Track patch status per technique, version gating |

---

## Definition of Done (Phase 3) -- ALL MET

- [x] All 6 milestones pass acceptance criteria
- [x] All escalation modules implemented with check/run/cleanup lifecycle
- [x] Potato decision engine selects correct variant
- [x] Every module has OPSEC rating documented
- [x] Every module has cleanup/rollback capability
- [x] All unit tests pass with 80%+ coverage (delivered in Phase 7 testing sprint)
- [x] Integration tested against Windows 10/11 and Server 2019/2022 (delivered in Phase 7 testing sprint)
