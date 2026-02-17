"""
winxploit.modules.auxiliary.crack.hashcat_module - Hashcat Integration
======================================================================

Provides a fully-featured integration with Hashcat, the world's fastest
and most advanced password recovery utility.  Supports dictionary,
combinator, brute-force, and hybrid attack modes against a wide range of
hash types commonly encountered during Active Directory and Windows
penetration testing engagements.

The module handles:

* Automatic hash-type detection from hash format patterns.
* Building and executing Hashcat command lines with GPU workload tuning.
* Real-time progress monitoring via Hashcat's ``--status`` output.
* Importing cracked results from the potfile into the framework's
  credential store.

This is a **local-only** module: it does not interact with any remote
target.  It is intended to run on the operator's cracking rig after
hashes have been extracted via credential harvesting modules.

MITRE ATT&CK: T1110.002 (Brute Force: Password Cracking)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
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
    CredentialInfo,
    ModuleResult,
)
from winxploit.utils.locale import sanitize_command_arg

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Mapping from friendly hash-type names to Hashcat mode numbers.
HASH_TYPE_MAP: dict[str, int] = {
    "auto": 0,
    "md5": 0,
    "sha1": 100,
    "sha256": 1400,
    "sha512": 1700,
    "ntlm": 1000,
    "ntlmv2": 5600,
    "netlmv2": 5600,
    "lm": 3000,
    "krb5tgs": 13100,
    "kerberoast": 13100,
    "krb5asrep": 18200,
    "asrep": 18200,
    "dcc": 1100,
    "dcc2": 2100,
    "mscash2": 2100,
    "netntlmv1": 5500,
    "netntlmv2": 5600,
    "sha256crypt": 7400,
    "sha512crypt": 1800,
    "bcrypt": 3200,
    "md5crypt": 500,
    "descrypt": 1500,
    "wpapsk": 22000,
    "mysql323": 200,
    "mysql41": 300,
    "mssql2005": 132,
    "mssql2012": 1731,
    "postgres": 12,
    "oracle11g": 112,
    "phpass": 400,
    "dpapi_masterkey_v1": 15300,
    "dpapi_masterkey_v2": 15900,
}

#: Mapping from Hashcat attack mode names to numeric identifiers.
ATTACK_MODE_MAP: dict[str, int] = {
    "dictionary": 0,
    "combinator": 1,
    "bruteforce": 3,
    "hybrid_wl_mask": 6,
    "hybrid_mask_wl": 7,
}

#: Regular expressions for automatic hash type detection.
HASH_PATTERNS: list[tuple[str, str, int]] = [
    # (pattern, friendly_name, hashcat_mode)
    (r"^\$krb5tgs\$23\$", "Kerberos 5 TGS-REP (etype 23)", 13100),
    (r"^\$krb5tgs\$17\$", "Kerberos 5 TGS-REP (etype 17)", 19600),
    (r"^\$krb5tgs\$18\$", "Kerberos 5 TGS-REP (etype 18)", 19700),
    (r"^\$krb5asrep\$23\$", "Kerberos 5 AS-REP (etype 23)", 18200),
    (r"^\$DCC2\$", "MS Cache v2 (DCC2)", 2100),
    (r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$", "NTLM (pwdump format)", 1000),
    (r"^[0-9a-fA-F]{32}$", "NTLM (bare hash)", 1000),
    (r"^.+::\S+:\S+:\S+:[0-9a-fA-F]+$", "NTLMv2 (NetNTLMv2)", 5600),
    (r"^[0-9a-fA-F]{40}$", "SHA-1", 100),
    (r"^[0-9a-fA-F]{64}$", "SHA-256", 1400),
    (r"^[0-9a-fA-F]{128}$", "SHA-512", 1700),
    (r"^\$2[ayb]\$\d+\$", "bcrypt", 3200),
    (r"^\$6\$", "SHA-512 crypt", 1800),
    (r"^\$5\$", "SHA-256 crypt", 7400),
    (r"^\$1\$", "MD5 crypt", 500),
    (r"^\$P\$", "phpass", 400),
]

#: Default potfile location.
DEFAULT_POTFILE = os.path.expanduser("~/.hashcat/hashcat.potfile")

#: Default wordlist.
DEFAULT_WORDLIST = "/usr/share/wordlists/rockyou.txt"


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class HashcatModule(BaseModule):
    """Hashcat offline password cracking integration.

    Executes Hashcat on the local operator machine to crack password hashes
    extracted from target systems.  Supports all major hash types found in
    Active Directory environments (NTLM, Kerberoast, AS-REP roast, DCC2)
    as well as many common *nix and application hash formats.

    The module builds the appropriate Hashcat command line, executes it as
    a subprocess, monitors progress, and then imports any cracked results
    from the potfile back into structured output.

    **Prerequisites**:

    * Hashcat installed and available on ``$PATH`` (or specify ``HASHCAT_PATH``).
    * For GPU acceleration, the appropriate OpenCL or CUDA drivers must be
      installed.  CPU-only cracking is supported but significantly slower.

    **Attack modes**:

    * ``dictionary``       -- Straight wordlist attack (mode 0)
    * ``combinator``       -- Combine two wordlists (mode 1)
    * ``bruteforce``       -- Pure mask/brute-force (mode 3)
    * ``hybrid_wl_mask``   -- Wordlist + mask appended (mode 6)
    * ``hybrid_mask_wl``   -- Mask + wordlist appended (mode 7)
    """

    # -- Module metadata ----------------------------------------------------

    name = "auxiliary/crack/hashcat"
    description = (
        "Hashcat integration for offline GPU-accelerated password cracking "
        "with automatic hash-type detection and potfile import"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://hashcat.net/hashcat/",
        "https://hashcat.net/wiki/doku.php?id=hashcat",
        "https://attack.mitre.org/techniques/T1110/002/",
    ]
    mitre_attack = ["T1110.002"]
    target_os = ["Linux"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.STEALTH
    opsec_artifacts: list[str] = []
    reliability = Reliability.STABLE
    cleanup_supported = False

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        """Register all configurable options for Hashcat integration."""
        self.register_option(
            name="HASH_FILE",
            description="Path to the file containing hashes to crack",
            option_type=OptionType.PATH,
            required=True,
        )
        self.register_option(
            name="HASH_TYPE",
            description="Hash type (use 'auto' for automatic detection)",
            option_type=OptionType.ENUM,
            required=False,
            default="auto",
            choices=list(HASH_TYPE_MAP.keys()),
        )
        self.register_option(
            name="ATTACK_MODE",
            description="Hashcat attack mode",
            option_type=OptionType.ENUM,
            required=False,
            default="dictionary",
            choices=list(ATTACK_MODE_MAP.keys()),
        )
        self.register_option(
            name="WORDLIST",
            description="Path to wordlist file for dictionary-based attacks",
            option_type=OptionType.PATH,
            required=False,
            default=DEFAULT_WORDLIST,
        )
        self.register_option(
            name="RULES_FILE",
            description="Path to Hashcat rules file (e.g. best64.rule)",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="HASHCAT_PATH",
            description="Path to the hashcat binary",
            option_type=OptionType.PATH,
            required=False,
            default="hashcat",
        )
        self.register_option(
            name="OUTPUT_FILE",
            description="Path to write cracked hash:password pairs",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="POTFILE",
            description="Path to the hashcat potfile",
            option_type=OptionType.PATH,
            required=False,
            default=DEFAULT_POTFILE,
        )
        self.register_option(
            name="WORKLOAD",
            description="Hashcat workload profile (1=low, 2=default, 3=high, 4=nightmare)",
            option_type=OptionType.ENUM,
            required=False,
            default="3",
            choices=["1", "2", "3", "4"],
        )
        self.register_option(
            name="GPU_DEVICES",
            description="Comma-separated GPU device IDs to use (e.g. '1,2')",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="SHOW_CRACKED",
            description="Also display previously cracked hashes from the potfile",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="MASK",
            description="Mask pattern for brute-force / hybrid attacks (e.g. ?a?a?a?a?a?a)",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="INCREMENT",
            description="Enable incremental mask mode",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )
        self.register_option(
            name="INCREMENT_MIN",
            description="Minimum password length for incremental mode",
            option_type=OptionType.INTEGER,
            required=False,
            default=1,
        )
        self.register_option(
            name="INCREMENT_MAX",
            description="Maximum password length for incremental mode",
            option_type=OptionType.INTEGER,
            required=False,
            default=12,
        )
        self.register_option(
            name="EXTRA_ARGS",
            description="Additional raw arguments to pass to hashcat",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="TIMEOUT",
            description="Maximum execution time in seconds (0 for unlimited)",
            option_type=OptionType.INTEGER,
            required=False,
            default=0,
        )

    # -- Check --------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Verify that Hashcat is installed and operational.

        Checks:

        1. The hashcat binary exists and is executable.
        2. At least one OpenCL or CUDA device is available.
        3. The specified hash file exists and is readable.
        4. The specified wordlist exists (for dictionary-based attacks).

        Args:
            session: Not used (local operation).

        Returns:
            A :class:`CheckResult` indicating readiness.
        """
        issues: list[str] = []
        details_parts: list[str] = []

        # -- 1. Check hashcat binary -----------------------------------------
        hashcat_path = self.get_option("HASHCAT_PATH") or "hashcat"
        hashcat_bin = shutil.which(hashcat_path)

        if hashcat_bin is None:
            issues.append(
                f"Hashcat binary not found: '{hashcat_path}'. "
                "Install hashcat or set HASHCAT_PATH."
            )
        else:
            details_parts.append(f"Hashcat binary found: {hashcat_bin}")

            # Try to get version
            version_info = await self._get_hashcat_version(hashcat_bin)
            if version_info:
                details_parts.append(f"Hashcat version: {version_info}")

        # -- 2. Check GPU / compute devices -----------------------------------
        if hashcat_bin:
            device_info = await self._get_device_info(hashcat_bin)
            if device_info:
                details_parts.append(f"Compute devices:\n{device_info}")
            else:
                issues.append(
                    "No OpenCL/CUDA devices detected. Hashcat may fall back "
                    "to CPU-only mode which is significantly slower."
                )

        # -- 3. Check hash file -----------------------------------------------
        hash_file = self.get_option("HASH_FILE")
        if hash_file:
            hash_path = Path(hash_file)
            if not hash_path.exists():
                issues.append(f"Hash file not found: {hash_file}")
            elif not hash_path.is_file():
                issues.append(f"Hash file is not a regular file: {hash_file}")
            elif hash_path.stat().st_size == 0:
                issues.append(f"Hash file is empty: {hash_file}")
            else:
                line_count = self._count_lines(hash_path)
                details_parts.append(
                    f"Hash file: {hash_file} ({line_count} lines)"
                )
        else:
            issues.append("HASH_FILE option is not set.")

        # -- 4. Check wordlist (for dictionary attacks) -----------------------
        attack_mode = self.get_option("ATTACK_MODE") or "dictionary"
        if attack_mode in ("dictionary", "combinator", "hybrid_wl_mask"):
            wordlist = self.get_option("WORDLIST") or DEFAULT_WORDLIST
            wl_path = Path(wordlist)
            if not wl_path.exists():
                issues.append(f"Wordlist not found: {wordlist}")
            else:
                wl_size = wl_path.stat().st_size
                details_parts.append(
                    f"Wordlist: {wordlist} "
                    f"({self._human_size(wl_size)})"
                )

        # -- 5. Check rules file (if specified) --------------------------------
        rules_file = self.get_option("RULES_FILE")
        if rules_file:
            rf_path = Path(rules_file)
            if not rf_path.exists():
                issues.append(f"Rules file not found: {rules_file}")
            else:
                details_parts.append(f"Rules file: {rules_file}")

        # -- Build result -----------------------------------------------------
        details = "\n".join(details_parts)
        if issues:
            details += "\n\nIssues:\n" + "\n".join(f"  - {i}" for i in issues)

        if not hashcat_bin or any("Hash file" in i for i in issues):
            return CheckResult(
                vulnerable=False,
                confidence=1.0,
                details=details,
                requirements=issues,
            )

        return CheckResult(
            vulnerable=True,
            confidence=0.95,
            details=details,
            requirements=issues,
        )

    # -- Run ----------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Execute Hashcat against the provided hash file.

        The execution flow is:

        1. Validate all options and resolve file paths.
        2. Auto-detect hash type if ``HASH_TYPE`` is ``auto``.
        3. Build the Hashcat command line.
        4. Execute Hashcat as an async subprocess.
        5. Monitor and capture stdout/stderr.
        6. Parse cracked results from the potfile.
        7. Return structured results with cracked credentials.

        Args:
            session: Not used (local operation).

        Returns:
            A :class:`ModuleResult` with cracked credentials and statistics.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []

        # -- Validate prerequisites -------------------------------------------
        hashcat_path = self.get_option("HASHCAT_PATH") or "hashcat"
        hashcat_bin = shutil.which(hashcat_path)
        if not hashcat_bin:
            return ModuleResult.failure(
                error=f"Hashcat binary not found: '{hashcat_path}'",
                output="Install hashcat or configure the HASHCAT_PATH option.",
            )

        hash_file = self.get_option("HASH_FILE")
        if not hash_file or not Path(hash_file).exists():
            return ModuleResult.failure(
                error=f"Hash file not found: {hash_file}",
            )

        # Sanitize file paths to prevent injection
        try:
            sanitize_command_arg(hash_file)
        except ValueError as exc:
            return ModuleResult.failure(
                error=f"Invalid HASH_FILE path: {exc}",
            )

        # -- Read sample hashes for auto-detection ----------------------------
        hash_type_name = self.get_option("HASH_TYPE") or "auto"
        hash_mode: int | None = None

        if hash_type_name == "auto":
            detected = self._auto_detect_hash_type(Path(hash_file))
            if detected:
                hash_mode = detected[0]
                friendly_name = detected[1]
                output_lines.append(
                    f"[*] Auto-detected hash type: {friendly_name} "
                    f"(mode {hash_mode})"
                )
            else:
                output_lines.append(
                    "[!] Could not auto-detect hash type. "
                    "Letting hashcat attempt auto-detection (mode 0)."
                )
                hash_mode = 0
        else:
            hash_mode = HASH_TYPE_MAP.get(hash_type_name.lower())
            if hash_mode is None:
                return ModuleResult.failure(
                    error=f"Unknown hash type: {hash_type_name}",
                    output=f"Supported types: {', '.join(HASH_TYPE_MAP.keys())}",
                )
            output_lines.append(
                f"[*] Using hash type: {hash_type_name} (mode {hash_mode})"
            )

        # -- Count input hashes -----------------------------------------------
        hash_count = self._count_lines(Path(hash_file))
        output_lines.append(f"[*] Loaded {hash_count} hashes from {hash_file}")

        # -- Build command ----------------------------------------------------
        cmd = self._build_command(hashcat_bin, hash_file, hash_mode)
        output_lines.append(f"[*] Command: {' '.join(cmd)}")
        output_lines.append("")
        output_lines.append("[*] Starting hashcat...")
        output_lines.append("")

        # -- Execute ----------------------------------------------------------
        returncode: int = -1
        try:
            stdout, stderr, returncode = await self._execute_hashcat(cmd)
        except TimeoutError:
            return ModuleResult.failure(
                error="Hashcat execution timed out",
                output="\n".join(output_lines),
            )
        except Exception as exc:
            return ModuleResult.failure(
                error=f"Hashcat execution failed: {exc}",
                output="\n".join(output_lines),
            )

        output_lines.append(stdout)

        if stderr and stderr.strip():
            # Hashcat writes informational messages to stderr; only
            # treat non-zero return codes as fatal errors.
            if returncode not in (0, 1):
                # returncode 1 means hashcat exhausted the keyspace
                # (not necessarily an error).
                output_lines.append(f"\n[!] Hashcat stderr:\n{stderr}")

        # -- Parse results from potfile ---------------------------------------
        cracked = self._parse_potfile(
            self.get_option("POTFILE") or DEFAULT_POTFILE,
            Path(hash_file),
        )

        # -- Show previously cracked (if requested) ---------------------------
        show_cracked = self.get_option("SHOW_CRACKED")
        if show_cracked:
            show_output = await self._show_cracked(hashcat_bin, hash_file, hash_mode)
            if show_output:
                output_lines.append("\n[*] All cracked hashes (including previous):")
                output_lines.append(show_output)

        # -- Write output file (if requested) ---------------------------------
        output_file = self.get_option("OUTPUT_FILE")
        artifacts: list[Artifact] = []
        if output_file and cracked:
            try:
                self._write_results(output_file, cracked)
                output_lines.append(f"\n[+] Results written to {output_file}")
                artifacts.append(Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=output_file,
                    action=ArtifactAction.CREATED,
                    description="Hashcat cracked results output file",
                ))
            except OSError as exc:
                output_lines.append(
                    f"\n[!] Failed to write output file: {exc}"
                )

        # -- Build credential info objects ------------------------------------
        credentials: list[CredentialInfo] = []
        for entry in cracked:
            credentials.append(CredentialInfo(
                cred_type="plaintext",
                domain=entry.get("domain", "."),
                username=entry.get("username", "unknown"),
                value=entry.get("password", ""),
                source=f"hashcat (mode {hash_mode})",
            ))

        # -- Summary ----------------------------------------------------------
        total_hashes = hash_count
        cracked_count = len(cracked)
        crack_rate = (
            f"{(cracked_count / total_hashes * 100):.1f}%"
            if total_hashes > 0
            else "N/A"
        )

        output_lines.append("")
        output_lines.append("=" * 60)
        output_lines.append("[+] Cracking complete")
        output_lines.append(f"    Total hashes:   {total_hashes}")
        output_lines.append(f"    Cracked:        {cracked_count}")
        output_lines.append(f"    Crack rate:     {crack_rate}")
        output_lines.append(f"    Hash mode:      {hash_mode}")
        output_lines.append("=" * 60)

        end_time = datetime.now(UTC)

        structured = {
            "hash_file": hash_file,
            "hash_mode": hash_mode,
            "hash_type": hash_type_name,
            "attack_mode": self.get_option("ATTACK_MODE") or "dictionary",
            "total_hashes": total_hashes,
            "cracked_count": cracked_count,
            "crack_rate_pct": round(
                cracked_count / total_hashes * 100, 2
            ) if total_hashes > 0 else 0.0,
            "cracked_entries": cracked,
            "hashcat_returncode": returncode,
            "potfile": self.get_option("POTFILE") or DEFAULT_POTFILE,
        }

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            credentials_found=credentials,
            artifacts_created=artifacts,
            mitre_techniques_used=["T1110.002"],
            start_time=start_time,
            end_time=end_time,
        )

    # -- Private helpers: command building -----------------------------------

    def _build_command(
        self,
        hashcat_bin: str,
        hash_file: str,
        hash_mode: int,
    ) -> list[str]:
        """Construct the full Hashcat command-line argument list.

        Args:
            hashcat_bin: Resolved path to the hashcat binary.
            hash_file:   Path to the input hash file.
            hash_mode:   Numeric hash mode for ``-m``.

        Returns:
            A list of strings suitable for ``asyncio.create_subprocess_exec``.
        """
        attack_mode_name = self.get_option("ATTACK_MODE") or "dictionary"
        attack_mode_num = ATTACK_MODE_MAP.get(attack_mode_name, 0)

        cmd: list[str] = [
            hashcat_bin,
            "--force",
            "-m", str(hash_mode),
            "-a", str(attack_mode_num),
            "--status",
            "--status-timer", "10",
            "--potfile-path", self.get_option("POTFILE") or DEFAULT_POTFILE,
        ]

        # Workload profile
        workload = self.get_option("WORKLOAD") or "3"
        cmd.extend(["-w", str(workload)])

        # GPU devices
        gpu_devices = self.get_option("GPU_DEVICES")
        if gpu_devices:
            cmd.extend(["-d", gpu_devices])

        # Output file
        output_file = self.get_option("OUTPUT_FILE")
        if output_file:
            cmd.extend(["-o", output_file])

        # Rules file
        rules_file = self.get_option("RULES_FILE")
        if rules_file:
            cmd.extend(["-r", rules_file])

        # Incremental mode
        increment = self.get_option("INCREMENT")
        if increment:
            cmd.append("--increment")
            inc_min = self.get_option("INCREMENT_MIN")
            if inc_min is not None:
                cmd.extend(["--increment-min", str(inc_min)])
            inc_max = self.get_option("INCREMENT_MAX")
            if inc_max is not None:
                cmd.extend(["--increment-max", str(inc_max)])

        # Extra arguments (sanitize each token to prevent injection)
        extra_args = self.get_option("EXTRA_ARGS")
        if extra_args:
            for arg in extra_args.split():
                try:
                    sanitize_command_arg(arg)
                except ValueError:
                    continue  # Skip dangerous arguments silently
                cmd.append(arg)

        # Positional: hash file and then wordlist/mask
        cmd.append(hash_file)

        if attack_mode_name in ("dictionary", "combinator", "hybrid_wl_mask"):
            wordlist = self.get_option("WORDLIST") or DEFAULT_WORDLIST
            cmd.append(wordlist)

        if attack_mode_name in ("bruteforce", "hybrid_wl_mask", "hybrid_mask_wl"):
            mask = self.get_option("MASK")
            if mask:
                cmd.append(mask)

        if attack_mode_name == "hybrid_mask_wl":
            mask = self.get_option("MASK")
            wordlist = self.get_option("WORDLIST") or DEFAULT_WORDLIST
            if mask:
                # For mode 7, mask comes before wordlist in the positional
                # args, but we already appended the hash file.  Hashcat
                # expects: hashcat -a 7 hash mask wordlist
                cmd.append(mask)
            cmd.append(wordlist)

        return cmd

    # -- Private helpers: execution ------------------------------------------

    async def _execute_hashcat(
        self,
        cmd: list[str],
    ) -> tuple[str, str, int]:
        """Execute Hashcat as an async subprocess and capture output.

        Args:
            cmd: The command and arguments to execute.

        Returns:
            A tuple of ``(stdout, stderr, returncode)``.
        """
        timeout = self.get_option("TIMEOUT") or 0

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        try:
            if timeout and timeout > 0:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    process.communicate(),
                    timeout=float(timeout),
                )
            else:
                stdout_bytes, stderr_bytes = await process.communicate()
        except TimeoutError:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=10.0)
            except TimeoutError:
                process.kill()
            raise

        stdout = stdout_bytes.decode("utf-8", errors="replace") if stdout_bytes else ""
        stderr = stderr_bytes.decode("utf-8", errors="replace") if stderr_bytes else ""
        returncode = process.returncode or 0

        return stdout, stderr, returncode

    async def _get_hashcat_version(self, hashcat_bin: str) -> str:
        """Query hashcat for its version string.

        Args:
            hashcat_bin: Path to the hashcat binary.

        Returns:
            The version string, or an empty string on failure.
        """
        try:
            process = await asyncio.create_subprocess_exec(
                hashcat_bin, "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(
                process.communicate(), timeout=10.0,
            )
            return stdout_bytes.decode("utf-8", errors="replace").strip()
        except Exception:
            return ""

    async def _get_device_info(self, hashcat_bin: str) -> str:
        """Query hashcat for available compute devices.

        Args:
            hashcat_bin: Path to the hashcat binary.

        Returns:
            Multi-line device information string, or empty on failure.
        """
        try:
            process = await asyncio.create_subprocess_exec(
                hashcat_bin, "-I",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(
                process.communicate(), timeout=15.0,
            )
            output = stdout_bytes.decode("utf-8", errors="replace").strip()
            if output:
                return output
            return ""
        except Exception:
            return ""

    async def _show_cracked(
        self,
        hashcat_bin: str,
        hash_file: str,
        hash_mode: int,
    ) -> str:
        """Run ``hashcat --show`` to display all cracked hashes.

        Args:
            hashcat_bin: Path to the hashcat binary.
            hash_file:   Path to the input hash file.
            hash_mode:   Numeric hash mode for ``-m``.

        Returns:
            The ``--show`` output, or empty on failure.
        """
        try:
            potfile = self.get_option("POTFILE") or DEFAULT_POTFILE
            process = await asyncio.create_subprocess_exec(
                hashcat_bin,
                "--show",
                "--potfile-path", potfile,
                "-m", str(hash_mode),
                hash_file,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(
                process.communicate(), timeout=30.0,
            )
            return stdout_bytes.decode("utf-8", errors="replace").strip()
        except Exception:
            return ""

    # -- Private helpers: hash detection -------------------------------------

    def _auto_detect_hash_type(
        self,
        hash_file: Path,
    ) -> tuple[int, str] | None:
        """Attempt to detect the hash type from the first non-empty line.

        Reads the first few lines from the hash file and matches them
        against known patterns.

        Args:
            hash_file: Path to the hash file.

        Returns:
            A tuple of ``(hashcat_mode, friendly_name)`` or ``None``.
        """
        try:
            with open(hash_file, encoding="utf-8", errors="replace") as fh:
                for _ in range(10):
                    line = fh.readline()
                    if not line:
                        break
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue

                    for pattern, name, mode in HASH_PATTERNS:
                        if re.search(pattern, line):
                            return (mode, name)

                    # Fall-through: check bare 32-char hex (likely NTLM or MD5)
                    if re.match(r"^[0-9a-fA-F]{32}$", line):
                        return (1000, "NTLM (bare 32-char hex)")

            return None
        except OSError:
            return None

    # -- Private helpers: potfile parsing ------------------------------------

    def _parse_potfile(
        self,
        potfile_path: str,
        hash_file: Path,
    ) -> list[dict[str, str]]:
        """Parse the Hashcat potfile and match entries to the input hashes.

        The potfile format is ``hash:password`` where the hash may contain
        colons (e.g. NTLMv2 format), so we match against known input
        hashes rather than naively splitting on ``:``.

        Args:
            potfile_path: Path to the Hashcat potfile.
            hash_file:    Path to the original input hash file.

        Returns:
            A list of dictionaries with ``hash``, ``password``, and
            optionally ``username`` and ``domain`` keys.
        """
        # Load the input hashes for matching
        input_hashes: set[str] = set()
        try:
            with open(hash_file, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        input_hashes.add(stripped)
        except OSError:
            return []

        if not input_hashes:
            return []

        # Parse potfile
        cracked: list[dict[str, str]] = []
        potfile = Path(potfile_path)
        if not potfile.exists():
            return []

        try:
            with open(potfile, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue

                    # Try to match against our input hashes
                    for input_hash in input_hashes:
                        if line.startswith(input_hash + ":"):
                            password = line[len(input_hash) + 1:]
                            entry = self._parse_hash_identity(input_hash)
                            entry["hash"] = input_hash
                            entry["password"] = password
                            cracked.append(entry)
                            break
        except OSError:
            pass

        return cracked

    def _parse_hash_identity(self, hash_str: str) -> dict[str, str]:
        """Extract username and domain from a hash string where possible.

        Supports formats like:
        - ``user:rid:lmhash:nthash:::``   (pwdump)
        - ``user::DOMAIN:...``            (NTLMv2)
        - ``$krb5tgs$23$*user$DOMAIN$...``(Kerberoast)
        - ``$krb5asrep$23$user@DOMAIN:...``(AS-REP)
        - ``$DCC2$10240#user#hash``       (DCC2)

        Args:
            hash_str: The hash line to parse.

        Returns:
            A dictionary with ``username`` and ``domain`` keys.
        """
        result: dict[str, str] = {"username": "unknown", "domain": "."}

        # Kerberoast: $krb5tgs$23$*user$domain$spn*$...
        m = re.match(r"^\$krb5tgs\$\d+\$\*([^$]+)\$([^$]+)\$", hash_str)
        if m:
            result["username"] = m.group(1)
            result["domain"] = m.group(2)
            return result

        # AS-REP: $krb5asrep$23$user@domain:...
        m = re.match(r"^\$krb5asrep\$\d+\$([^@]+)@([^:]+)", hash_str)
        if m:
            result["username"] = m.group(1)
            result["domain"] = m.group(2)
            return result

        # DCC2: $DCC2$10240#user#hash
        m = re.match(r"^\$DCC2\$\d+#([^#]+)#", hash_str)
        if m:
            result["username"] = m.group(1)
            return result

        # NTLMv2: user::DOMAIN:challenge:response:blob
        m = re.match(r"^([^:]+)::([^:]+):", hash_str)
        if m:
            result["username"] = m.group(1)
            result["domain"] = m.group(2)
            return result

        # pwdump: user:rid:lmhash:nthash:::
        m = re.match(r"^([^:]+):\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", hash_str)
        if m:
            result["username"] = m.group(1)
            return result

        return result

    # -- Private helpers: output writing -------------------------------------

    def _write_results(
        self,
        output_file: str,
        cracked: list[dict[str, str]],
    ) -> None:
        """Write cracked results to the specified output file.

        Format: ``username:domain:hash:password``

        Args:
            output_file: Path to the output file.
            cracked:     List of cracked entry dictionaries.
        """
        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write("# Winxploit Hashcat Cracked Results\n")
            fh.write(f"# Generated: {datetime.now(UTC).isoformat()}\n")
            fh.write("# Format: username:domain:hash:password\n")
            fh.write("#\n")
            for entry in cracked:
                username = entry.get("username", "unknown")
                domain = entry.get("domain", ".")
                hash_val = entry.get("hash", "")
                password = entry.get("password", "")
                fh.write(f"{username}:{domain}:{hash_val}:{password}\n")

    # -- Private helpers: utility --------------------------------------------

    @staticmethod
    def _count_lines(path: Path) -> int:
        """Count non-empty, non-comment lines in a file.

        Args:
            path: File to count lines in.

        Returns:
            The number of meaningful lines.
        """
        count = 0
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        count += 1
        except OSError:
            pass
        return count

    @staticmethod
    def _human_size(size_bytes: int) -> str:
        """Convert a byte count into a human-readable string.

        Args:
            size_bytes: Size in bytes.

        Returns:
            A formatted string like ``"14.3 MB"``.
        """
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if abs(size_bytes) < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0  # type: ignore[assignment]
        return f"{size_bytes:.1f} PB"
