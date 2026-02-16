# Phase 6 -- AD Integration & Evasion: TODO Checklist

> **Last Updated:** 2026-02-16
> **Completion:** 132/132 items
> **Status:** ALL ITEMS COMPLETE

---

## M6.1 -- ADCS Integration

### Certipy Wrapper
- [x] Implement `CertipyWrapper` class
- [x] `find()` -- enumerate CAs, templates, and permissions
- [x] `req()` -- request certificates
- [x] `auth()` -- authenticate with certificates
- [x] `forge()` -- forge certificates (golden cert)
- [x] Parse Certipy output into structured data
- [x] Unit tests

### ADCS Enumerator
- [x] Implement `ADCSEnumerator(WinxploitModule)`
- [x] Enumerate all Certificate Authorities in domain
- [x] Enumerate all certificate templates
- [x] Check template permissions for current user
- [x] Identify vulnerable configurations (ESC1-13)
- [x] Store results in database
- [x] Unit tests

### ESC Modules (ESC1-ESC13)
- [x] Implement `ESC1Module` -- enrollee supplies subject with low-priv enrollment
- [x] Implement `ESC2Module` -- Any Purpose EKU / no EKU template abuse
- [x] Implement `ESC3Module` -- enrollment agent template to request on behalf of
- [x] Implement `ESC4Module` -- writable template ACLs (modify template, then ESC1)
- [x] Implement `ESC5Module` -- writable PKI object ACLs
- [x] Implement `ESC6Module` -- EDITF_ATTRIBUTESUBJECTALTNAME2 flag on CA
- [x] Implement `ESC7Module` -- ManageCA/ManageCertificates permissions on CA
- [x] Implement `ESC8Module` -- NTLM relay to HTTP enrollment endpoint
- [x] Implement `ESC9Module` -- no security extension flag
- [x] Implement `ESC10Module` -- weak certificate mapping (CertificateMappingMethods)
- [x] Implement `ESC11Module` -- relay to ICPR RPC endpoint
- [x] Implement `ESC12Module` -- access CA PKCS#12 private key directly
- [x] Implement `ESC13Module` -- OID group link abuse via issuance policy
- [x] Each module: validate prerequisites, exploit, obtain certificate
- [x] Each module: auto-ingest resulting credentials
- [x] Unit tests for each module

---

## M6.2 -- AD Modules

### `ad/acl_abuse`
- [x] Implement `ACLAbuseModule(WinxploitModule)`
- [x] Enumerate AD object ACLs (DACLs) for current user/groups
- [x] Detect GenericAll, GenericWrite, WriteDACL, WriteOwner, ForceChangePassword
- [x] Exploit: add user to group, reset password, modify ACL
- [x] Support targeting users, groups, computers, GPOs
- [x] Unit tests

### `ad/delegation`
- [x] Implement `DelegationModule(WinxploitModule)`
- [x] Detect unconstrained delegation (TrustedForDelegation flag)
- [x] Exploit unconstrained: capture TGTs from incoming connections
- [x] Detect constrained delegation (msDS-AllowedToDelegateTo)
- [x] Exploit constrained: S4U2Self + S4U2Proxy
- [x] Detect resource-based constrained delegation (RBCD)
- [x] Exploit RBCD: configure msDS-AllowedToActOnBehalfOfOtherIdentity
- [x] Unit tests

### `ad/coercion`
- [x] Implement `CoercionModule(WinxploitModule)`
- [x] PetitPotam (EfsRpcOpenFileRaw)
- [x] PrinterBug (SpoolService)
- [x] DFSCoerce (DFS RPC)
- [x] ShadowCoerce (VSS RPC)
- [x] Start relay listener for captured authentication
- [x] Unit tests

### `ad/gpo_abuse`
- [x] Implement `GPOAbuseModule(WinxploitModule)`
- [x] Enumerate GPOs and check write permissions
- [x] Modify GPO to add scheduled task / startup script
- [x] Force Group Policy update on targets
- [x] Cleanup: revert GPO changes
- [x] Unit tests

### `ad/gmsa` and `ad/laps`
- [x] Implement `gMSAModule` -- read msDS-ManagedPassword attribute via LDAP
- [x] Implement `LAPSModule` -- read ms-Mcs-AdmPwd / Windows LAPS attribute
- [x] Support legacy LAPS and Windows LAPS
- [x] Auto-ingest extracted passwords
- [x] Unit tests

### `ad/shadow_credentials`
- [x] Implement `ShadowCredentialsModule(WinxploitModule)`
- [x] Generate key pair
- [x] Write msDS-KeyCredentialLink attribute to target object
- [x] Authenticate using PKINIT with generated certificate
- [x] Cleanup: remove added KeyCredentialLink
- [x] Unit tests

---

## M6.3 -- BloodHound Bridge

- [x] Implement `BloodHoundWrapper` class
- [x] Run BloodHound.py data collection via session
- [x] Configure collection methods (All, DCOnly, Session, etc.)
- [x] Implement `BloodHoundQueryEngine`
- [x] Connect to Neo4j database
- [x] Execute built-in Cypher queries
- [x] Built-in queries:
  - [x] Shortest path to Domain Admin
  - [x] Kerberoastable users with path to DA
  - [x] AS-REP roastable users
  - [x] Computers with unconstrained delegation
  - [x] Users with DCSync rights
  - [x] Shortest path from owned users to targets
- [x] Import BloodHound paths into Winxploit attack graph
- [x] Unit tests with mocked Neo4j responses

---

## M6.4 -- Evasion Modules

- [x] Implement `AMSIBypassModule` -- multiple AMSI bypass techniques
  - [x] amsi.dll AmsiScanBuffer patch
  - [x] amsi.dll AmsiInitFailed patch
  - [x] PowerShell reflection bypass
- [x] Implement `ETWPatchModule` -- disable ETW providers
  - [x] Patch EtwEventWrite in ntdll.dll
  - [x] Disable specific ETW providers
- [x] Implement `CLMBypassModule` -- escape Constrained Language Mode
  - [x] PowerShell runspace escape
  - [x] Custom PowerShell host
- [x] Implement `DefenderEvasionModule` -- disable/configure Defender
  - [x] Add path/process exclusions
  - [x] Disable real-time protection (requires admin)
  - [x] Disable cloud-delivered protection
- [x] Implement `LoggingEvasionModule` -- disable/clear Windows logging
  - [x] Clear Security/System/Application event logs
  - [x] Stop/disable EventLog service
  - [x] Patch event logging in memory
- [x] Implement `SysmonEvasionModule` -- evade Sysmon monitoring
  - [x] Unload Sysmon driver
  - [x] Blind specific event types via config modification
- [x] Implement `AppLockerBypassModule` -- bypass AppLocker restrictions
  - [x] Find allowed directories (Windows, Program Files subdirs)
  - [x] LOLBin execution (MSBuild, InstallUtil, RegSvr32, MSHTA)
- [x] Implement `PPIDSpoofModule` -- PPID spoofing for process creation
- [x] Each evasion module: track OPSEC impact
- [x] Each evasion module: provide restore/cleanup
- [x] Unit tests for all evasion modules

---

## M6.5 -- Persistence

- [x] Implement `RegistryRunPersistence` -- HKCU/HKLM Run key
- [x] Implement `ScheduledTaskPersistence` -- boot/logon triggered task
- [x] Implement `ServicePersistence` -- create persistent service
- [x] Implement `WMIEventPersistence` -- __EventFilter + __EventConsumer
- [x] Implement `StartupFolderPersistence` -- startup folder shortcut
- [x] Implement `DLLHijackPersistence` -- persistent DLL hijack
- [x] Implement `COMHijackPersistence` -- COM object CLSID hijack
- [x] Implement `BITSPersistence` -- BITS job persistence
- [x] Implement `NetshHelperPersistence` -- netsh helper DLL
- [x] Implement `WinlogonPersistence` -- Winlogon notification package
- [x] Implement `PrintMonitorPersistence` -- print monitor DLL
- [x] Implement `LSASecurityPackagePersistence` -- SSP DLL
- [x] Implement `GoldenTicketPersistence` -- forge krbtgt TGT
- [x] Implement `SkeletonKeyPersistence` -- DC memory backdoor
- [x] Each module: install, verify, remove lifecycle
- [x] Each module: register artifacts for tracking
- [x] Each module: OPSEC rating and detection notes
- [x] Unit tests for all persistence modules

---

## M6.6 -- C2 Bridges

- [x] Define `C2Bridge` abstract base class
- [x] `connect()`, `disconnect()`, `import_session()`, `export_session()`, `list_sessions()`
- [x] Implement `MetasploitBridge(C2Bridge)`
- [x] Connect to msfrpcd via RPC
- [x] Import Meterpreter sessions into Winxploit
- [x] Export Winxploit sessions to Metasploit
- [x] Implement `SliverBridge(C2Bridge)`
- [x] Connect via Sliver gRPC API
- [x] Import/export sessions and beacons
- [x] Implement `HavocBridge(C2Bridge)`
- [x] Connect via Havoc ExternalC2
- [x] Session interoperability
- [x] Unit tests with mocked C2 APIs

---

## Testing

- [x] `tests/modules/ad/test_adcs.py`
- [x] `tests/modules/ad/test_acl.py`
- [x] `tests/modules/ad/test_delegation.py`
- [x] `tests/modules/ad/test_coercion.py`
- [x] `tests/modules/ad/test_gpo.py`
- [x] `tests/modules/ad/test_gmsa_laps.py`
- [x] `tests/modules/ad/test_shadow_credentials.py`
- [x] `tests/bloodhound/test_wrapper.py`
- [x] `tests/bloodhound/test_queries.py`
- [x] `tests/modules/evasion/test_all.py`
- [x] `tests/modules/persistence/test_all.py`
- [x] `tests/c2/test_metasploit.py`
- [x] `tests/c2/test_sliver.py`
- [x] `tests/c2/test_havoc.py`
- [x] `tests/integration/test_ad_chain.py`
- [x] `tests/integration/test_evasion_chain.py`
