# Phase 3 -- Escalation Modules: TODO Checklist

> **Last Updated:** 2026-02-16
> **Completion:** 124/124 items -- PHASE 3 COMPLETE

---

## M3.1 -- Potato Engine

### Decision Engine
- [x] Implement `PotatoEngine` class
- [x] Input: target profile (OS version, build, patches, privileges, security products)
- [x] Output: ranked list of applicable Potato variants
- [x] Compatibility matrix: OS version x Potato variant
- [x] Factor in OPSEC profile when ranking
- [x] Factor in security product detection (avoid known detections)
- [x] Unit tests with various target profiles (delivered in Phase 7 testing sprint)

### Potato Binary Management
- [x] Implement `BinaryManager` class for Potato executables
- [x] Download binaries from configured source
- [x] Verify SHA256 hash before execution
- [x] Cache binaries locally (`~/.winxploit/data/binaries/potato/`)
- [x] Support x86 and x64 variants
- [x] Manifest file mapping variant -> binary -> hash -> URL

### Potato Module Template
- [x] Create `PotatoModuleBase(WinxploitModule)` base class
- [x] Common options: `CLSID`, `LISTENER_PORT`, `COMMAND`, `SESSION`
- [x] Common `check()`: verify SeImpersonate/SeAssignPrimaryToken
- [x] Common `run()` flow: upload -> execute -> capture output -> cleanup
- [x] Common `cleanup()`: remove uploaded binary

### Individual Potato Modules (12 modules)
- [x] `escalation/potato/hot_potato` -- MS16-075, Windows 7/8/10 pre-1803
- [x] `escalation/potato/rotten_potato` -- NTLM reflection, Windows 10/Server 2016
- [x] `escalation/potato/juicy_potato` -- CLSID abuse, requires SeImpersonate, Windows 10 pre-1809/Server 2019
- [x] `escalation/potato/sweet_potato` -- combined techniques, wide OS support
- [x] `escalation/potato/rogue_potato` -- remote DCOM, Windows 10 1809+/Server 2019
- [x] `escalation/potato/generic_potato` -- HTTP/pipe impersonation
- [x] `escalation/potato/god_potato` -- RPC-based, Windows 2012-2022
- [x] `escalation/potato/local_potato` -- local NTLM relay, Windows 10/11/Server 2019+
- [x] `escalation/potato/coerced_potato` -- pipe coercion impersonation
- [x] `escalation/potato/silver_potato` -- newer DCOM variant
- [x] `escalation/potato/ef_potato` -- EFS RPC abuse
- [x] `escalation/potato/s4u_potato` -- S4U2Self impersonation
- [x] Unit tests for each module with mocked execution (delivered in Phase 7 testing sprint)

---

## M3.2 -- Service Modules

### `escalation/service/dacl_abuse`
- [x] Implement `ServiceDACLAbuse(WinxploitModule)`
- [x] Check service DACLs for ChangeConfig/Start/Stop permissions
- [x] Modify service binpath to payload command
- [x] Restart service to trigger SYSTEM execution
- [x] Restore original binpath in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `escalation/service/binary_replace`
- [x] Implement `ServiceBinaryReplace(WinxploitModule)`
- [x] Check file permissions on service binary path
- [x] Backup original binary
- [x] Replace with payload binary
- [x] Restart service
- [x] Restore original binary in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `escalation/service/unquoted_path`
- [x] Implement `UnquotedServicePath(WinxploitModule)`
- [x] Identify services with unquoted paths containing spaces
- [x] Determine which path component is writable
- [x] Plant binary at writable path location
- [x] Restart service to trigger execution
- [x] Remove planted binary in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `escalation/service/dll_hijack`
- [x] Implement `ServiceDLLHijack(WinxploitModule)`
- [x] Analyze service binary DLL imports
- [x] Determine DLL search order for service
- [x] Identify writable directories in search path
- [x] Plant malicious DLL
- [x] Restart service to load DLL
- [x] Remove planted DLL in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `escalation/service/failure_abuse`
- [x] Implement `ServiceFailureAbuse(WinxploitModule)`
- [x] Check service failure recovery configuration
- [x] Modify failure action to execute payload command
- [x] Trigger service failure
- [x] Restore original failure configuration in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

---

## M3.3 -- Registry Modules

### `escalation/registry/always_install_elevated`
- [x] Implement `AlwaysInstallElevated(WinxploitModule)`
- [x] Check HKLM and HKCU AlwaysInstallElevated keys (both must be 1)
- [x] Generate malicious MSI payload
- [x] Execute MSI installation (runs as SYSTEM)
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `escalation/registry/image_path`
- [x] Implement `ServiceImagePath(WinxploitModule)`
- [x] Check registry permissions on service ImagePath keys
- [x] Modify ImagePath to payload command
- [x] Restart service
- [x] Restore original ImagePath in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `escalation/registry/autorun`
- [x] Implement `AutorunAbuse(WinxploitModule)`
- [x] Enumerate autorun registry locations (Run, RunOnce, etc.)
- [x] Check permissions on autorun keys and referenced binaries
- [x] Plant binary or modify autorun entry
- [x] Wait for privileged logon or trigger
- [x] Remove planted entry in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

### `escalation/registry/ifeo`
- [x] Implement `IFEOInjection(WinxploitModule)`
- [x] Check permissions on IFEO registry keys
- [x] Set Debugger value for target high-privilege binary
- [x] Trigger target binary execution
- [x] Remove IFEO debugger entry in `cleanup()`
- [x] Unit tests (delivered in Phase 7 testing sprint)

---

## M3.4 -- Token Modules

- [x] Implement `SeDebugAbuse(WinxploitModule)` -- inject into SYSTEM process
- [x] Implement `SeBackupAbuse(WinxploitModule)` -- read SAM/SYSTEM/NTDS.dit
- [x] Implement `SeRestoreAbuse(WinxploitModule)` -- write arbitrary files
- [x] Implement `SeLoadDriverAbuse(WinxploitModule)` -- load vulnerable driver
- [x] Implement `SeTakeOwnershipAbuse(WinxploitModule)` -- take ownership of files
- [x] Implement `SeManageVolumeAbuse(WinxploitModule)` -- volume management exploit
- [x] Implement `TokenImpersonation(WinxploitModule)` -- enumerate and impersonate tokens
- [x] Each module: check privilege is enabled before attempting
- [x] Each module: handle privilege not present gracefully
- [x] Unit tests for each module (delivered in Phase 7 testing sprint)

---

## M3.5 -- UAC Bypass

- [x] Implement `FodhelperBypass(WinxploitModule)` -- registry hijack
- [x] Implement `EventVwrBypass(WinxploitModule)` -- MSC handler bypass
- [x] Implement `SdcltBypass(WinxploitModule)` -- binary planting
- [x] Implement `CMSTPBypass(WinxploitModule)` -- INF file bypass
- [x] Implement `ComputerDefaultsBypass(WinxploitModule)` -- registry bypass
- [x] Implement `DiskCleanupBypass(WinxploitModule)` -- DLL hijack
- [x] Implement `TokenDuplicationBypass(WinxploitModule)` -- token from elevated process
- [x] Each module: check UAC level and EnableLUA setting
- [x] Each module: verify OS version compatibility
- [x] Each module: cleanup registry/files after execution
- [x] Unit tests for each module (delivered in Phase 7 testing sprint)

---

## M3.6 -- Kernel Integration

- [x] Implement `ExploitSuggesterCommand` console command
- [x] Display WES-NG suggested exploits with confidence rating
- [x] Implement `KernelBinaryManager` class
- [x] Download pre-compiled kernel exploit binaries
- [x] Verify SHA256 hashes
- [x] Cache locally with architecture-specific paths
- [x] Implement `KernelExploitRunner` class
- [x] Upload binary to target via session
- [x] Execute with appropriate arguments
- [x] Monitor for success (new SYSTEM session) or failure
- [x] Handle BSOD prevention (version/build checking)
- [x] Implement `escalation/kernel/byovd` BYOVD module
- [x] Select vulnerable driver from LOLDrivers database
- [x] Upload driver to target
- [x] Load driver (requires SeLoadDriver or admin)
- [x] Execute driver exploit
- [x] Unload and remove driver in `cleanup()`
- [x] Unit tests for all components (delivered in Phase 7 testing sprint)

---

## Testing (delivered in Phase 7 testing sprint)

- [x] `tests/modules/escalation/potato/test_engine.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/potato/test_modules.py` (parameterized for all 12) (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/service/test_dacl.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/service/test_binary.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/service/test_unquoted.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/service/test_dll.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/service/test_failure.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/registry/test_all.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/token/test_all.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/uac/test_all.py` (delivered in Phase 7 testing sprint)
- [x] `tests/modules/escalation/kernel/test_byovd.py` (delivered in Phase 7 testing sprint)
- [x] `tests/integration/test_potato_decision.py` (delivered in Phase 7 testing sprint)
- [x] `tests/integration/test_escalation_lifecycle.py` (delivered in Phase 7 testing sprint)
