# Phase 6 -- AD Integration & Evasion (Months 12-15)

> **Status:** Not Started
> **Start Date:** TBD (after Phase 5 completion)
> **Target Completion:** ~2027-06-16
> **Prerequisites:** Phase 1-5 complete

---

## Overview

Phase 6 extends Winxploit into Active Directory attack chains and defense evasion. This phase delivers ADCS (Active Directory Certificate Services) exploitation, AD-specific attack modules, BloodHound integration for attack path visualization, a comprehensive evasion subsystem, persistence mechanisms, and C2 framework bridges.

After Phase 6, Winxploit becomes a complete Windows offensive framework capable of domain-wide operations with sophisticated evasion capabilities.

---

## Milestones

### M6.1 -- ADCS Integration

**Target:** Week 1-3 of Phase 6
**Owner:** TBD

#### Description
Integrate ADCS exploitation using Certipy wrapper and implement modules for all known ESC vulnerabilities (ESC1 through ESC13).

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | Certipy Wrapper | Python wrapper around Certipy for ADCS enumeration and exploitation. |
| 2 | ADCS Enumerator | Enumerate Certificate Authorities, templates, and permissions. |
| 3 | `ad/adcs/esc1` | ESC1: Misconfigured certificate template (enrollee supplies subject) |
| 4 | `ad/adcs/esc2` | ESC2: Misconfigured template (Any Purpose EKU) |
| 5 | `ad/adcs/esc3` | ESC3: Enrollment agent certificate abuse |
| 6 | `ad/adcs/esc4` | ESC4: Vulnerable certificate template ACLs |
| 7 | `ad/adcs/esc5` | ESC5: Vulnerable PKI object ACLs |
| 8 | `ad/adcs/esc6` | ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 flag |
| 9 | `ad/adcs/esc7` | ESC7: Vulnerable CA ACLs |
| 10 | `ad/adcs/esc8` | ESC8: NTLM relay to ADCS web enrollment |
| 11 | `ad/adcs/esc9` | ESC9: No security extension (CT_FLAG_NO_SECURITY_EXTENSION) |
| 12 | `ad/adcs/esc10` | ESC10: Weak certificate mapping |
| 13 | `ad/adcs/esc11` | ESC11: Relaying to ICPR (RPC) |
| 14 | `ad/adcs/esc12` | ESC12: CA PKCS#12 private key access |
| 15 | `ad/adcs/esc13` | ESC13: OID group link abuse (issuance policy) |

#### Acceptance Criteria
- [x] ADCS enumeration discovers all CAs and vulnerable templates
- [x] Each ESC module validates prerequisites before exploitation
- [x] Successful exploitation produces domain admin or equivalent access
- [x] Certificates and keys stored as loot in database
- [x] All modules have OPSEC ratings
- [x] Unit tests with mocked ADCS responses

---

### M6.2 -- AD Modules

**Target:** Week 3-6 of Phase 6
**Owner:** TBD

#### Description
Implement Active Directory-specific attack modules beyond ADCS.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `ad/acl_abuse` | Abuse misconfigured AD ACLs: GenericAll, GenericWrite, WriteDACL, WriteOwner, ForceChangePassword. |
| 2 | `ad/delegation` | Kerberos delegation abuse: unconstrained, constrained, resource-based constrained delegation (RBCD). |
| 3 | `ad/coercion` | Authentication coercion: PetitPotam, PrinterBug, DFSCoerce, ShadowCoerce. |
| 4 | `ad/gpo_abuse` | Group Policy Object abuse: modify GPO to deploy payloads domain-wide. |
| 5 | `ad/gmsa` | gMSA password extraction: read msDS-ManagedPassword attribute. |
| 6 | `ad/laps` | LAPS password reading: extract local admin passwords from AD. |
| 7 | `ad/shadow_credentials` | Shadow Credentials: add msDS-KeyCredentialLink for certificate-based auth. |

#### Acceptance Criteria
- [x] ACL abuse module identifies and exploits misconfigured permissions
- [x] Delegation abuse covers unconstrained, constrained, and RBCD
- [x] All coercion techniques trigger authentication to attacker-controlled endpoint
- [x] GPO abuse deploys payload via existing Group Policy
- [x] gMSA and LAPS passwords extracted and auto-ingested
- [x] Shadow Credentials adds key and authenticates
- [x] Unit tests

---

### M6.3 -- BloodHound Bridge

**Target:** Week 5-7 of Phase 6
**Owner:** TBD

#### Description
Integrate BloodHound for AD attack path visualization and graph-based attack planning.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | BloodHound.py Wrapper | Run BloodHound.py data collection from Winxploit session. |
| 2 | Data Collector | Collect AD data: users, groups, computers, sessions, ACLs, trusts. |
| 3 | Graph Query Engine | Query BloodHound Neo4j database for attack paths (Cypher queries). |
| 4 | Path Import | Import BloodHound attack paths into Winxploit attack graph (Phase 5). |
| 5 | Custom Queries | Built-in Cypher queries: shortest path to DA, Kerberoastable users, AS-REP roastable, etc. |

#### Acceptance Criteria
- [x] BloodHound.py collection runs from Winxploit session
- [x] Collected data importable into BloodHound CE or legacy
- [x] Graph queries return valid attack paths
- [x] Paths integrate with Winxploit attack graph
- [x] Custom queries cover common attack scenarios

---

### M6.4 -- Evasion Modules

**Target:** Week 6-10 of Phase 6
**Owner:** TBD

#### Description
Implement defense evasion modules to bypass security controls on the target.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `evasion/amsi` | AMSI bypass: patch amsi.dll in PowerShell process memory. Multiple techniques. |
| 2 | `evasion/etw` | ETW patching: disable Event Tracing for Windows to prevent telemetry. |
| 3 | `evasion/clm` | Constrained Language Mode bypass: escape PowerShell CLM restrictions. |
| 4 | `evasion/defender` | Windows Defender evasion: disable real-time protection, add exclusions (requires admin). |
| 5 | `evasion/logging` | Disable Windows event logging: clear logs, stop services, patch in memory. |
| 6 | `evasion/sysmon` | Sysmon evasion: unload Sysmon driver, blind specific event types. |
| 7 | `evasion/applocker` | AppLocker bypass: find allowed directories, use LOLBins, MSBuild/InstallUtil execution. |
| 8 | `evasion/ppid` | PPID spoofing: spoof parent process ID for process creation. |

#### Acceptance Criteria
- [x] AMSI bypass allows PowerShell payload execution
- [x] ETW patching reduces telemetry
- [x] CLM bypass enables full language mode
- [x] Defender evasion (where applicable) disables real-time scanning
- [x] Logging evasion clears and prevents new event logs
- [x] Sysmon evasion reduces Sysmon visibility
- [x] AppLocker bypass finds execution paths
- [x] PPID spoofing works for process creation
- [x] All modules track their OPSEC footprint
- [x] All modules have cleanup/restore functionality
- [x] Unit tests

---

### M6.5 -- Persistence

**Target:** Week 9-12 of Phase 6
**Owner:** TBD

#### Description
Implement persistence mechanisms for maintaining access after reboot or credential change.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `persistence/registry_run` | Registry Run/RunOnce key persistence |
| 2 | `persistence/scheduled_task` | Scheduled task persistence (boot/logon trigger) |
| 3 | `persistence/service` | Install persistent service |
| 4 | `persistence/wmi_event` | WMI event subscription persistence |
| 5 | `persistence/startup_folder` | Startup folder shortcut/binary |
| 6 | `persistence/dll_hijack` | Persistent DLL search order hijack |
| 7 | `persistence/com_hijack` | COM object hijacking persistence |
| 8 | `persistence/bitsadmin` | BITS job persistence |
| 9 | `persistence/netsh_helper` | Netsh helper DLL persistence |
| 10 | `persistence/winlogon` | Winlogon helper DLL/notification package |
| 11 | `persistence/print_monitor` | Print monitor DLL persistence |
| 12 | `persistence/lsa_security_package` | LSA security package persistence (SSP) |
| 13 | `persistence/golden_ticket` | Kerberos Golden Ticket (domain persistence) |
| 14 | `persistence/skeleton_key` | Skeleton Key domain controller backdoor |

#### Acceptance Criteria
- [x] Each module installs persistence surviving reboot
- [x] Each module has corresponding removal/cleanup
- [x] Each module registers artifacts for tracking
- [x] Each module has OPSEC rating and detection notes
- [x] Golden Ticket and Skeleton Key require domain admin
- [x] Unit tests

---

### M6.6 -- C2 Bridges

**Target:** Week 11-13 of Phase 6
**Owner:** TBD

#### Description
Build bridges to external C2 frameworks for handoff and interoperability.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Metasploit Bridge | Connect to Metasploit RPC API. Import/export sessions, route modules through Meterpreter. |
| 2 | Sliver Bridge | Connect to Sliver gRPC API. Import/export sessions, beacon management. |
| 3 | Havoc Bridge | Connect to Havoc ExternalC2 API. Session interoperability. |
| 4 | Generic C2 Interface | Abstract C2 bridge interface for future framework integrations. |

#### Acceptance Criteria
- [x] Metasploit bridge imports/exports sessions
- [x] Sliver bridge imports/exports sessions
- [x] Havoc bridge provides session interoperability
- [x] Generic interface allows community C2 bridges
- [x] Bridge connection failures handled gracefully
- [x] Unit tests with mocked C2 APIs

---

## Risk Assessment

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| ADCS exploitation requires specific AD configs | Medium | Medium | Thorough prereq checking; detailed error messages |
| BloodHound API/schema changes | Medium | Low | Version pin; adapter pattern |
| Evasion techniques patched by Microsoft | High | Medium | Multiple techniques per defense; stay current |
| C2 framework API changes | Medium | Medium | Version-gated bridges; graceful degradation |
| Persistence triggers AV alerts | High | Medium | OPSEC rating; offer stealthier alternatives |

---

## Definition of Done (Phase 6)

- [x] All 6 milestones pass acceptance criteria
- [x] ADCS modules cover ESC1-13
- [x] AD modules cover all major AD attack techniques
- [x] BloodHound integration works end-to-end
- [x] Evasion modules bypass target defenses
- [x] All persistence modules install and remove cleanly
- [x] At least one C2 bridge tested with live framework
- [x] All unit tests pass with 80%+ coverage
