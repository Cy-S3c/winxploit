# Phase 4 -- Credential Harvesting & Lateral Movement (Months 8-10)

> **Status:** Not Started
> **Start Date:** TBD (after Phase 3 completion)
> **Target Completion:** ~2027-01-16
> **Prerequisites:** Phase 1 (foundation), Phase 2 (recon), Phase 3 (escalation)

---

## Overview

Phase 4 delivers the complete credential harvesting suite and lateral movement modules. After escalating privileges in Phase 3, this phase extracts credentials from memory, files, registry, and Kerberos infrastructure, then uses those credentials to move laterally across the Windows environment. This phase also integrates hash cracking tools for offline credential recovery.

---

## Milestones

### M4.1 -- LSASS Modules

**Target:** Week 1-3 of Phase 4
**Owner:** TBD

#### Description
Implement multiple LSASS credential extraction techniques, from Impacket-native secretsdump to external tool wrappers.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `credential/lsass/secretsdump` | Impacket secretsdump: remote SAM/LSA/NTDS extraction. No binary upload needed. |
| 2 | `credential/lsass/mimikatz` | Mimikatz wrapper: upload, execute, parse output. logonpasswords, dcsync, tickets. |
| 3 | `credential/lsass/comsvcs` | Comsvcs.dll MiniDump: dump LSASS using built-in comsvcs.dll. LOLBin technique. |
| 4 | `credential/lsass/nanodump` | Nanodump wrapper: stealthier LSASS dump via syscalls. |
| 5 | `credential/lsass/pypykatz` | Pypykatz integration: pure Python LSASS parsing. Parse minidumps locally on Linux. |

#### Acceptance Criteria
- [x] Secretsdump extracts SAM, LSA secrets, and cached credentials remotely
- [x] Mimikatz wrapper handles upload, execution, output parsing, and cleanup
- [x] Comsvcs dump works without uploading external binaries
- [x] Nanodump provides stealthier alternative with configurable options
- [x] Pypykatz parses LSASS dumps locally without requiring Windows tools
- [x] All extracted credentials auto-ingested into credential store
- [x] Each module has OPSEC rating and detection notes
- [x] Unit tests with mocked outputs

---

### M4.2 -- Hive/File/Registry Credential Modules

**Target:** Week 3-6 of Phase 4
**Owner:** TBD

#### Description
Extract credentials from files, registry, and application stores on the target system.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `credential/hive/sam_dump` | Extract SAM + SYSTEM hives, parse locally for NTLM hashes |
| 2 | `credential/hive/dpapi` | DPAPI master key and credential blob decryption |
| 3 | `credential/file/unattend` | Parse unattend.xml, sysprep.xml for plaintext creds |
| 4 | `credential/file/gpp` | Group Policy Preferences: cPassword decryption (MS14-025) |
| 5 | `credential/file/web_config` | Parse IIS web.config for connection strings and credentials |
| 6 | `credential/file/ps_history` | PowerShell ConsoleHost_history.txt for command history with creds |
| 7 | `credential/file/browser_creds` | Chrome, Firefox, Edge saved passwords and cookies |
| 8 | `credential/registry/autologon` | Winlogon registry autologon credentials |
| 9 | `credential/registry/putty` | PuTTY saved session credentials and SSH keys |
| 10 | `credential/registry/vnc` | VNC stored passwords (UltraVNC, TightVNC, RealVNC) |
| 11 | `credential/registry/wifi` | WiFi profile passwords (WPA/WPA2 PSK) |

#### Acceptance Criteria
- [x] SAM dump produces valid NTLM hashes
- [x] DPAPI decryption handles user and machine master keys
- [x] All file-based modules find and parse credential files
- [x] Browser credential extraction covers Chrome, Firefox, Edge
- [x] All extracted credentials auto-ingested into credential store
- [x] Each module has unit tests with sample data

---

### M4.3 -- Kerberos

**Target:** Week 5-7 of Phase 4
**Owner:** TBD

#### Description
Implement Kerberos-based attack modules for domain credential extraction.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `credential/kerberos/kerberoast` | Request TGS tickets for SPNed accounts, extract for offline cracking |
| 2 | `credential/kerberos/asreproast` | AS-REP roasting for accounts without pre-auth |
| 3 | `credential/kerberos/dcsync` | DCSync via Impacket secretsdump (replication rights required) |
| 4 | `credential/kerberos/ticket_extract` | Extract Kerberos tickets from memory (TGT/TGS), export to ccache/kirbi |

#### Acceptance Criteria
- [x] Kerberoast identifies SPNed accounts and extracts hashes
- [x] AS-REP roast identifies vulnerable accounts and extracts hashes
- [x] DCSync extracts all domain hashes with proper permissions
- [x] Ticket extraction exports reusable tickets
- [x] Hash output formats compatible with hashcat/john
- [x] All credentials auto-ingested into credential store
- [x] Unit tests

---

### M4.4 -- Lateral Movement

**Target:** Week 6-9 of Phase 4
**Owner:** TBD

#### Description
Implement lateral movement modules to pivot across the Windows network using harvested credentials.

#### Deliverables

| # | Module | Description |
|---|--------|-------------|
| 1 | `lateral/psexec` | PsExec-style service-based execution via Impacket |
| 2 | `lateral/wmiexec` | WMI-based command execution |
| 3 | `lateral/smbexec` | SMB-based command execution |
| 4 | `lateral/atexec` | Scheduled task execution via Impacket |
| 5 | `lateral/dcomexec` | DCOM-based execution (MMC20, ShellWindows, ShellBrowserWindow) |
| 6 | `lateral/winrm` | WinRM-based execution and shell |
| 7 | `lateral/ssh` | SSH-based lateral movement (Windows OpenSSH) |
| 8 | `lateral/rdp` | RDP session hijacking and shadowing |
| 9 | `lateral/pass_the_hash` | PTH wrapper: use NTLM hash with any supported transport |
| 10 | `lateral/pass_the_ticket` | PTT: inject Kerberos ticket and authenticate |
| 11 | `lateral/overpass_the_hash` | Overpass-the-hash: NTLM to Kerberos TGT |
| 12 | `lateral/wmi_event_sub` | WMI event subscription for persistent lateral execution |

#### Acceptance Criteria
- [x] Each module creates a new session on the target host
- [x] Each module supports password and hash-based authentication
- [x] Each module has OPSEC rating
- [x] New sessions registered in session manager with correct host info
- [x] New hosts discovered during lateral movement added to database
- [x] Unit tests with mocked transport calls

---

### M4.5 -- Hash Cracking

**Target:** Week 8-10 of Phase 4
**Owner:** TBD

#### Description
Integrate hashcat and John the Ripper for offline credential cracking.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | `auxiliary/crack/hashcat` | Hashcat integration: auto-detect hash type, configure attack mode, launch cracking, import results |
| 2 | `auxiliary/crack/john` | John the Ripper integration: similar to hashcat |
| 3 | Hash Exporter | Export hashes from credential store in hashcat/john format |
| 4 | Result Importer | Import cracked passwords from potfiles back into credential store |
| 5 | Wordlist Manager | Manage wordlists and rules for cracking |

#### Acceptance Criteria
- [x] Hashcat integration detects hash type and configures correct mode
- [x] John integration works as alternative cracking engine
- [x] Cracked passwords auto-imported into credential store
- [x] Wordlist manager provides default lists and custom list support
- [x] Unit tests

---

## Risk Assessment

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| LSASS dumps blocked by AV/EDR | High | High | Multiple techniques; comsvcs LOLBin; Phase 6 evasion |
| Mimikatz heavily signatured | High | High | Multiple alternatives; pypykatz; secretsdump |
| Kerberos attacks require domain context | Medium | Medium | Validate domain membership before running |
| Lateral movement blocked by firewall | Medium | Medium | Test connectivity before attempting; offer alternatives |
| Hash cracking tools not installed | Low | Low | Detect availability; provide installation guidance |

---

## Definition of Done (Phase 4)

- [x] All 5 milestones pass acceptance criteria
- [x] All credential modules auto-ingest to credential store
- [x] All lateral movement modules create new sessions
- [x] Hash cracking integration imports cracked passwords
- [x] All modules have OPSEC ratings
- [x] All unit tests pass with 80%+ coverage
- [x] Integration tested in domain environment
