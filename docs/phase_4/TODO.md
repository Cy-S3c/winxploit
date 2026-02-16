# Phase 4 -- Credential Harvesting & Lateral Movement: TODO Checklist

> **Last Updated:** 2026-02-16
> **Completion:** 108/108 items
> **Status:** ALL ITEMS COMPLETE

---

## M4.1 -- LSASS Modules

### `credential/lsass/secretsdump`
- [x] Implement `SecretsDumpModule(WinxploitModule)`
- [x] Use Impacket secretsdump.py logic natively
- [x] Extract SAM hashes (local accounts)
- [x] Extract LSA secrets (service account passwords, DPAPI keys)
- [x] Extract cached domain credentials (DCC2)
- [x] Parse and auto-ingest all extracted credentials
- [x] Support password and hash authentication
- [x] Unit tests with mocked Impacket calls

### `credential/lsass/mimikatz`
- [x] Implement `MimikatzModule(WinxploitModule)`
- [x] Binary management: download, verify, cache mimikatz
- [x] Upload to target via session
- [x] Execute `sekurlsa::logonpasswords` and parse output
- [x] Execute `lsadump::dcsync` and parse output
- [x] Execute `kerberos::list` and parse tickets
- [x] Parse mimikatz output format into structured credentials
- [x] Auto-ingest all extracted credentials
- [x] Cleanup: delete uploaded binary
- [x] Unit tests with sample mimikatz output

### `credential/lsass/comsvcs`
- [x] Implement `ComsvcsDumpModule(WinxploitModule)`
- [x] Find LSASS PID via `tasklist`
- [x] Execute `rundll32 comsvcs.dll, MiniDump` (LOLBin)
- [x] Download minidump file to local machine
- [x] Parse dump with pypykatz locally
- [x] Auto-ingest extracted credentials
- [x] Cleanup: delete dump file on target
- [x] Unit tests

### `credential/lsass/nanodump`
- [x] Implement `NanodumpModule(WinxploitModule)`
- [x] Binary management for nanodump
- [x] Upload and execute with configurable options
- [x] Support direct syscalls option for stealth
- [x] Download dump, parse with pypykatz
- [x] Auto-ingest credentials
- [x] Cleanup binary and dump
- [x] Unit tests

### `credential/lsass/pypykatz`
- [x] Implement `PypykatzModule(WinxploitModule)`
- [x] Local LSASS dump parsing (no remote execution)
- [x] Accept dump file path as input
- [x] Parse all credential types: NTLM, Kerberos tickets, WDigest, SSP, LiveSSP
- [x] Auto-ingest all parsed credentials
- [x] Unit tests with sample dump data

---

## M4.2 -- Hive/File/Registry Credential Modules

### Hive Modules
- [x] Implement `SAMDumpModule` -- extract SAM/SYSTEM hives, parse hashes
- [x] Implement `DPAPIModule` -- DPAPI master key extraction and blob decryption
- [x] Support user-context and machine-context DPAPI keys
- [x] DPAPI: decrypt Chrome, Edge, credential manager blobs

### File Modules
- [x] Implement `UnattendModule` -- find and parse unattend.xml/sysprep.xml
- [x] Search common locations: C:\Windows\Panther, C:\Unattend, etc.
- [x] Implement `GPPModule` -- find and decrypt Group Policy Preferences passwords
- [x] Decrypt cPassword using known AES key (MS14-025)
- [x] Implement `WebConfigModule` -- parse IIS web.config files
- [x] Search for connection strings, appSettings with passwords
- [x] Implement `PSHistoryModule` -- read PowerShell console history files
- [x] Search for passwords, credentials, tokens in command history
- [x] Implement `BrowserCredsModule` -- extract saved browser credentials
- [x] Chrome: decrypt Login Data SQLite database
- [x] Firefox: decrypt logins.json with key4.db
- [x] Edge: same as Chrome (Chromium-based)
- [x] Extract cookies and tokens where applicable

### Registry Modules
- [x] Implement `AutologonModule` -- extract Winlogon registry credentials
- [x] Read DefaultUserName, DefaultPassword, DefaultDomainName
- [x] Implement `PuTTYModule` -- extract PuTTY saved sessions
- [x] Read proxy passwords, SSH keys from registry
- [x] Implement `VNCModule` -- extract VNC passwords
- [x] UltraVNC, TightVNC, RealVNC password decryption
- [x] Implement `WiFiModule` -- extract WiFi passwords
- [x] Use `netsh wlan show profiles` + key extraction
- [x] Auto-ingest all extracted credentials

---

## M4.3 -- Kerberos

- [x] Implement `KerberoastModule(WinxploitModule)`
- [x] Enumerate SPNed service accounts via LDAP
- [x] Request TGS tickets for each SPN
- [x] Extract ticket hashes in hashcat format ($krb5tgs$)
- [x] Auto-ingest hashes into credential store
- [x] Implement `ASREPRoastModule(WinxploitModule)`
- [x] Enumerate accounts without Kerberos pre-auth via LDAP
- [x] Request AS-REP for each account
- [x] Extract hashes in hashcat format ($krb5asrep$)
- [x] Implement `DCSyncModule(WinxploitModule)`
- [x] Use Impacket secretsdump DCSync mode
- [x] Extract all domain user NTLM hashes
- [x] Extract krbtgt hash for Golden Ticket potential
- [x] Implement `TicketExtractModule(WinxploitModule)`
- [x] Extract TGT/TGS from LSASS memory
- [x] Export to .ccache format (Linux)
- [x] Export to .kirbi format (Windows)
- [x] Auto-ingest all credentials

---

## M4.4 -- Lateral Movement

- [x] Implement `PsExecModule` -- Impacket-based PsExec lateral movement
- [x] Implement `WmiExecModule` -- Impacket WMI execution
- [x] Implement `SmbExecModule` -- Impacket SMB execution
- [x] Implement `AtExecModule` -- Impacket scheduled task execution
- [x] Implement `DcomExecModule` -- DCOM lateral movement (multiple objects)
- [x] Support MMC20.Application, ShellWindows, ShellBrowserWindow
- [x] Implement `WinRMLateralModule` -- WinRM-based lateral movement
- [x] Implement `SSHLateralModule` -- SSH-based lateral (Windows OpenSSH)
- [x] Implement `RDPModule` -- RDP session hijacking
- [x] Implement `PassTheHashModule` -- PTH credential wrapper
- [x] Implement `PassTheTicketModule` -- Kerberos ticket injection
- [x] Implement `OverpassTheHashModule` -- NTLM to Kerberos TGT conversion
- [x] Implement `WMIEventSubModule` -- persistent WMI event subscription
- [x] Each module: create new session on successful lateral movement
- [x] Each module: register new host in database
- [x] Each module: support password and hash authentication
- [x] Unit tests for all modules

---

## M4.5 -- Hash Cracking

- [x] Implement `HashcatModule(WinxploitModule)`
- [x] Auto-detect hash type from credential store
- [x] Map credential types to hashcat mode numbers
- [x] Generate hashcat command with appropriate options
- [x] Launch hashcat subprocess
- [x] Monitor progress and display status
- [x] Import results from potfile
- [x] Implement `JohnModule(WinxploitModule)`
- [x] Similar functionality for John the Ripper
- [x] Implement hash export: credential store -> hashcat/john input file
- [x] Implement result import: potfile -> credential store (mark as cracked)
- [x] Implement `WordlistManager`
- [x] Default wordlist paths (rockyou, etc.)
- [x] Custom wordlist registration
- [x] Rule file management
- [x] Unit tests

---

## Testing

- [x] `tests/modules/credential/lsass/test_secretsdump.py`
- [x] `tests/modules/credential/lsass/test_mimikatz.py`
- [x] `tests/modules/credential/lsass/test_comsvcs.py`
- [x] `tests/modules/credential/lsass/test_nanodump.py`
- [x] `tests/modules/credential/lsass/test_pypykatz.py`
- [x] `tests/modules/credential/test_hive_modules.py`
- [x] `tests/modules/credential/test_file_modules.py`
- [x] `tests/modules/credential/test_registry_modules.py`
- [x] `tests/modules/credential/test_kerberos.py`
- [x] `tests/modules/lateral/test_all.py`
- [x] `tests/modules/auxiliary/test_cracking.py`
- [x] `tests/integration/test_credential_flow.py`
- [x] `tests/integration/test_lateral_movement.py`
