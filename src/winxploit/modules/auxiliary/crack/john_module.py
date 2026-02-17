"""
winxploit.modules.auxiliary.crack.john_module - John the Ripper Integration
===========================================================================

Provides integration with John the Ripper (JtR), the venerable open-source
password security auditing and cracking tool.  Supports dictionary attacks,
rule-based mangling, incremental mode, and session management for long-running
cracking jobs.

John the Ripper excels at CPU-based cracking and supports a massive range
of hash formats through its community-enhanced "jumbo" build.  It is
especially useful as a complement to Hashcat when GPU acceleration is
unavailable or when certain niche hash formats are needed.

The module handles:

* Automatic format detection from hash patterns.
* Building and executing John command lines with wordlists and rules.
* Session management for pause/resume of long cracking runs.
* Extracting cracked results via ``john --show`` and pot-file parsing.

This is a **local-only** module: it does not interact with any remote
target.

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

#: Mapping from friendly hash-format names to John format strings.
HASH_FORMAT_MAP: dict[str, str] = {
    "auto": "",
    "nt": "nt",
    "ntlm": "nt",
    "lm": "lm",
    "netlmv2": "netlmv2",
    "ntlmv2": "netlmv2",
    "netntlmv2": "netlmv2",
    "netntlmv1": "netlmv1",
    "krb5tgs": "krb5tgs",
    "kerberoast": "krb5tgs",
    "krb5asrep": "krb5asrep",
    "asrep": "krb5asrep",
    "mscash2": "mscash2",
    "dcc2": "mscash2",
    "dcc": "mscash",
    "md5": "raw-md5",
    "sha1": "raw-sha1",
    "sha256": "raw-sha256",
    "sha512": "raw-sha512",
    "sha256crypt": "sha256crypt",
    "sha512crypt": "sha512crypt",
    "bcrypt": "bcrypt",
    "md5crypt": "md5crypt",
    "descrypt": "descrypt",
    "phpass": "phpass",
    "mysql": "mysql-sha1",
    "mssql05": "mssql05",
    "mssql12": "mssql12",
    "oracle11": "oracle11",
    "postgres": "dynamic_1034",
    "dpapi": "dpapimk",
    "wpapsk": "wpapsk",
}

#: Common John rule set names.
COMMON_RULES: list[str] = [
    "Single",
    "Wordlist",
    "Extra",
    "Jumbo",
    "KoreLogic",
    "All",
    "NT",
    "best64",
    "d3ad0ne",
    "dive",
    "hashcat",
    "InsidePro",
    "T0XlC",
    "rockyou-30000",
    "OneRuleToRuleThemAll",
]

#: Regular expressions for automatic John format detection.
JOHN_FORMAT_PATTERNS: list[tuple[str, str, str]] = [
    # (pattern, friendly_name, john_format)
    (r"^\$krb5tgs\$23\$", "Kerberos 5 TGS-REP (etype 23)", "krb5tgs"),
    (r"^\$krb5tgs\$17\$", "Kerberos 5 TGS-REP (etype 17)", "krb5tgs-etype17"),
    (r"^\$krb5tgs\$18\$", "Kerberos 5 TGS-REP (etype 18)", "krb5tgs-etype18"),
    (r"^\$krb5asrep\$23\$", "Kerberos 5 AS-REP (etype 23)", "krb5asrep"),
    (r"^\$DCC2\$", "MS Cache v2 (DCC2/mscash2)", "mscash2"),
    (r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$", "NTLM (pwdump format)", "nt"),
    (r"^[0-9a-fA-F]{32}$", "NT Hash (bare)", "nt"),
    (r"^.+::\S+:\S+:\S+:[0-9a-fA-F]+$", "NTLMv2 (NetNTLMv2)", "netlmv2"),
    (r"^[0-9a-fA-F]{40}$", "SHA-1", "raw-sha1"),
    (r"^[0-9a-fA-F]{64}$", "SHA-256", "raw-sha256"),
    (r"^[0-9a-fA-F]{128}$", "SHA-512", "raw-sha512"),
    (r"^\$2[ayb]\$\d+\$", "bcrypt", "bcrypt"),
    (r"^\$6\$", "SHA-512 crypt", "sha512crypt"),
    (r"^\$5\$", "SHA-256 crypt", "sha256crypt"),
    (r"^\$1\$", "MD5 crypt", "md5crypt"),
    (r"^\$P\$", "phpass", "phpass"),
]

#: Default John pot file location.
DEFAULT_JOHN_POT = os.path.expanduser("~/.john/john.pot")

#: Default wordlist.
DEFAULT_WORDLIST = "/usr/share/wordlists/rockyou.txt"


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class JohnModule(BaseModule):
    """John the Ripper offline password cracking integration.

    Executes John the Ripper on the local operator machine to crack password
    hashes extracted from target systems.  Supports all major hash types
    found in Active Directory environments as well as many common *nix and
    application hash formats.

    John excels in CPU-based cracking and is particularly useful for:

    * Environments without GPU hardware.
    * Hash formats not well-supported by Hashcat.
    * Long-running jobs that benefit from session resume (``--restore``).
    * Rule-based password mangling with its extensive rule engine.

    **Prerequisites**:

    * John the Ripper (preferably the "jumbo" build) installed and available
      on ``$PATH`` (or specify ``JOHN_PATH``).
    * For optimal performance, compile with OpenMP support for multi-core
      parallelism.

    **Session management**:

    John supports named sessions that can be paused (Ctrl+C / SIGINT) and
    resumed later with ``--restore=SESSION_NAME``.  Use the ``SESSION_NAME``
    option to enable this feature.
    """

    # -- Module metadata ----------------------------------------------------

    name = "auxiliary/crack/john"
    description = (
        "John the Ripper integration for offline CPU-based password cracking "
        "with format auto-detection, rules, and session resume"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://www.openwall.com/john/",
        "https://github.com/openwall/john",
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
        """Register all configurable options for John the Ripper integration."""
        self.register_option(
            name="HASH_FILE",
            description="Path to the file containing hashes to crack",
            option_type=OptionType.PATH,
            required=True,
        )
        self.register_option(
            name="HASH_FORMAT",
            description="John hash format (use 'auto' for automatic detection)",
            option_type=OptionType.ENUM,
            required=False,
            default="auto",
            choices=list(HASH_FORMAT_MAP.keys()),
        )
        self.register_option(
            name="WORDLIST",
            description="Path to wordlist file for dictionary attacks",
            option_type=OptionType.PATH,
            required=False,
            default=DEFAULT_WORDLIST,
        )
        self.register_option(
            name="RULES",
            description="John rules name (e.g. Wordlist, best64, KoreLogic, All)",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="JOHN_PATH",
            description="Path to the john binary",
            option_type=OptionType.PATH,
            required=False,
            default="john",
        )
        self.register_option(
            name="OUTPUT_FILE",
            description="Path to write cracked user:password pairs",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="SESSION_NAME",
            description="Name for the John session (enables pause/resume)",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="FORK",
            description="Number of parallel processes (0 = auto-detect CPU count)",
            option_type=OptionType.INTEGER,
            required=False,
            default=0,
        )
        self.register_option(
            name="POT_FILE",
            description="Path to the John pot file",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="RESTORE",
            description="Restore a previously interrupted session instead of starting new",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )
        self.register_option(
            name="SHOW_ONLY",
            description="Only show previously cracked passwords (do not run cracking)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )
        self.register_option(
            name="INCREMENTAL",
            description="Use John's incremental (brute-force) mode instead of wordlist",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )
        self.register_option(
            name="INCREMENTAL_MODE",
            description="Incremental mode name (e.g. ASCII, Alnum, Digits, Alpha)",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="MIN_LENGTH",
            description="Minimum password length to try",
            option_type=OptionType.INTEGER,
            required=False,
        )
        self.register_option(
            name="MAX_LENGTH",
            description="Maximum password length to try",
            option_type=OptionType.INTEGER,
            required=False,
        )
        self.register_option(
            name="EXTRA_ARGS",
            description="Additional raw arguments to pass to john",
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
        """Verify that John the Ripper is installed and operational.

        Checks:

        1. The john binary exists and is executable.
        2. The john build type (core vs. jumbo).
        3. The specified hash file exists and is readable.
        4. The specified wordlist exists (for dictionary-based attacks).

        Args:
            session: Not used (local operation).

        Returns:
            A :class:`CheckResult` indicating readiness.
        """
        issues: list[str] = []
        details_parts: list[str] = []

        # -- 1. Check john binary --------------------------------------------
        john_path = self.get_option("JOHN_PATH") or "john"
        john_bin = shutil.which(john_path)

        if john_bin is None:
            issues.append(
                f"John the Ripper binary not found: '{john_path}'. "
                "Install john or set JOHN_PATH."
            )
        else:
            details_parts.append(f"John binary found: {john_bin}")

            # Get version and build info
            version_info = await self._get_john_version(john_bin)
            if version_info:
                details_parts.append(f"John version: {version_info}")

                # Check for jumbo build
                if "jumbo" in version_info.lower():
                    details_parts.append("Build type: Jumbo (full format support)")
                else:
                    details_parts.append(
                        "Build type: Core (limited format support; "
                        "jumbo build recommended)"
                    )

        # -- 2. Check supported formats (if john found) ----------------------
        if john_bin:
            format_count = await self._count_supported_formats(john_bin)
            if format_count > 0:
                details_parts.append(
                    f"Supported formats: {format_count}"
                )

        # -- 3. Check hash file ----------------------------------------------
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

        # -- 4. Check wordlist -----------------------------------------------
        if not self.get_option("INCREMENTAL"):
            wordlist = self.get_option("WORDLIST") or DEFAULT_WORDLIST
            wl_path = Path(wordlist)
            if not wl_path.exists():
                issues.append(f"Wordlist not found: {wordlist}")
            else:
                wl_size = wl_path.stat().st_size
                details_parts.append(
                    f"Wordlist: {wordlist} ({self._human_size(wl_size)})"
                )

        # -- 5. Check session (if restoring) ---------------------------------
        restore = self.get_option("RESTORE")
        session_name = self.get_option("SESSION_NAME")
        if restore and session_name:
            # John stores session files in ~/.john/ by default
            john_home = Path.home() / ".john"
            session_file = john_home / f"{session_name}.rec"
            if not session_file.exists():
                issues.append(
                    f"Session file not found for restore: {session_file}"
                )
            else:
                details_parts.append(f"Session file found: {session_file}")

        # -- Build result ----------------------------------------------------
        details = "\n".join(details_parts)
        if issues:
            details += "\n\nIssues:\n" + "\n".join(f"  - {i}" for i in issues)

        if not john_bin or any("Hash file" in i for i in issues):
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
        """Execute John the Ripper against the provided hash file.

        The execution flow is:

        1. Validate all options and resolve file paths.
        2. Auto-detect hash format if ``HASH_FORMAT`` is ``auto``.
        3. Build the John command line.
        4. Execute John as an async subprocess.
        5. Run ``john --show`` to extract cracked results.
        6. Parse and return structured results with cracked credentials.

        Args:
            session: Not used (local operation).

        Returns:
            A :class:`ModuleResult` with cracked credentials and statistics.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []

        # -- Validate prerequisites ------------------------------------------
        john_path = self.get_option("JOHN_PATH") or "john"
        john_bin = shutil.which(john_path)
        if not john_bin:
            return ModuleResult.failure(
                error=f"John the Ripper binary not found: '{john_path}'",
                output="Install john or configure the JOHN_PATH option.",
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

        # -- Detect hash format ----------------------------------------------
        hash_format_name = self.get_option("HASH_FORMAT") or "auto"
        john_format: str = ""

        if hash_format_name == "auto":
            detected = self._auto_detect_format(Path(hash_file))
            if detected:
                john_format = detected[0]
                friendly_name = detected[1]
                output_lines.append(
                    f"[*] Auto-detected hash format: {friendly_name} "
                    f"(--format={john_format})"
                )
            else:
                output_lines.append(
                    "[!] Could not auto-detect hash format. "
                    "Letting John attempt auto-detection."
                )
        else:
            john_format = HASH_FORMAT_MAP.get(hash_format_name.lower(), "")
            if john_format:
                output_lines.append(
                    f"[*] Using hash format: {hash_format_name} "
                    f"(--format={john_format})"
                )
            else:
                output_lines.append(
                    f"[*] Using hash format name directly: {hash_format_name}"
                )
                john_format = hash_format_name

        # -- Count input hashes ----------------------------------------------
        hash_count = self._count_lines(Path(hash_file))
        output_lines.append(f"[*] Loaded {hash_count} hashes from {hash_file}")

        # -- Handle show-only mode -------------------------------------------
        show_only = self.get_option("SHOW_ONLY")
        if show_only:
            show_output = await self._john_show(john_bin, hash_file, john_format)
            cracked = self._parse_show_output(show_output)
            output_lines.append("\n[*] Previously cracked passwords:")
            output_lines.append(show_output if show_output else "(none)")

            return self._build_result(
                output_lines, cracked, hash_count, john_format,
                start_time, hash_file,
            )

        # -- Handle session restore ------------------------------------------
        restore = self.get_option("RESTORE")
        session_name = self.get_option("SESSION_NAME")
        if restore and session_name:
            output_lines.append(f"[*] Restoring session: {session_name}")
            cmd = [john_bin, f"--restore={session_name}"]
        else:
            # -- Build command -----------------------------------------------
            cmd = self._build_command(john_bin, hash_file, john_format)

        output_lines.append(f"[*] Command: {' '.join(cmd)}")
        output_lines.append("")
        output_lines.append("[*] Starting John the Ripper...")
        output_lines.append("")

        # -- Execute ---------------------------------------------------------
        try:
            stdout, stderr, returncode = await self._execute_john(cmd)
        except TimeoutError:
            return ModuleResult.failure(
                error="John the Ripper execution timed out",
                output="\n".join(output_lines),
            )
        except Exception as exc:
            return ModuleResult.failure(
                error=f"John the Ripper execution failed: {exc}",
                output="\n".join(output_lines),
            )

        # John outputs cracking results to stdout
        if stdout:
            output_lines.append(stdout)
        if stderr and stderr.strip():
            output_lines.append(f"\n[*] John messages:\n{stderr}")

        # -- Retrieve cracked passwords via --show ---------------------------
        show_output = await self._john_show(john_bin, hash_file, john_format)
        cracked = self._parse_show_output(show_output)

        if show_output:
            output_lines.append("\n[*] Cracked passwords (john --show):")
            output_lines.append(show_output)

        # -- Write output file -----------------------------------------------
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
                    description="John the Ripper cracked results output file",
                ))
            except OSError as exc:
                output_lines.append(f"\n[!] Failed to write output file: {exc}")

        return self._build_result(
            output_lines, cracked, hash_count, john_format,
            start_time, hash_file, returncode, artifacts,
        )

    # -- Private helpers: result building ------------------------------------

    def _build_result(
        self,
        output_lines: list[str],
        cracked: list[dict[str, str]],
        hash_count: int,
        john_format: str,
        start_time: datetime,
        hash_file: str,
        returncode: int | None = None,
        artifacts: list[Artifact] | None = None,
    ) -> ModuleResult:
        """Build the final :class:`ModuleResult` with statistics.

        Args:
            output_lines: Accumulated output text lines.
            cracked:      List of cracked credential dictionaries.
            hash_count:   Total number of input hashes.
            john_format:  The John format string used.
            start_time:   When execution began.
            hash_file:    Path to the input hash file.
            returncode:   John process return code, if applicable.
            artifacts:    Filesystem artifacts created.

        Returns:
            A :class:`ModuleResult`.
        """
        end_time = datetime.now(UTC)
        cracked_count = len(cracked)
        crack_rate = (
            f"{(cracked_count / hash_count * 100):.1f}%"
            if hash_count > 0
            else "N/A"
        )

        output_lines.append("")
        output_lines.append("=" * 60)
        output_lines.append("[+] Cracking complete")
        output_lines.append(f"    Total hashes:   {hash_count}")
        output_lines.append(f"    Cracked:        {cracked_count}")
        output_lines.append(f"    Crack rate:     {crack_rate}")
        output_lines.append(f"    Format:         {john_format or 'auto'}")
        output_lines.append("=" * 60)

        credentials: list[CredentialInfo] = []
        for entry in cracked:
            credentials.append(CredentialInfo(
                cred_type="plaintext",
                domain=entry.get("domain", "."),
                username=entry.get("username", "unknown"),
                value=entry.get("password", ""),
                source=f"john (format={john_format or 'auto'})",
            ))

        structured = {
            "hash_file": hash_file,
            "john_format": john_format or "auto",
            "total_hashes": hash_count,
            "cracked_count": cracked_count,
            "crack_rate_pct": round(
                cracked_count / hash_count * 100, 2
            ) if hash_count > 0 else 0.0,
            "cracked_entries": cracked,
            "john_returncode": returncode,
        }

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            credentials_found=credentials,
            artifacts_created=artifacts or [],
            mitre_techniques_used=["T1110.002"],
            start_time=start_time,
            end_time=end_time,
        )

    # -- Private helpers: command building ------------------------------------

    def _build_command(
        self,
        john_bin: str,
        hash_file: str,
        john_format: str,
    ) -> list[str]:
        """Construct the full John command-line argument list.

        Args:
            john_bin:    Resolved path to the john binary.
            hash_file:   Path to the input hash file.
            john_format: John format string (empty for auto-detect).

        Returns:
            A list of strings suitable for ``asyncio.create_subprocess_exec``.
        """
        cmd: list[str] = [john_bin]

        # Format
        if john_format:
            cmd.append(f"--format={john_format}")

        # Session name
        session_name = self.get_option("SESSION_NAME")
        if session_name:
            cmd.append(f"--session={session_name}")

        # Pot file
        pot_file = self.get_option("POT_FILE")
        if pot_file:
            cmd.append(f"--pot={pot_file}")

        # Incremental mode vs wordlist mode
        incremental = self.get_option("INCREMENTAL")
        if incremental:
            inc_mode = self.get_option("INCREMENTAL_MODE")
            if inc_mode:
                cmd.append(f"--incremental={inc_mode}")
            else:
                cmd.append("--incremental")
        else:
            wordlist = self.get_option("WORDLIST") or DEFAULT_WORDLIST
            cmd.append(f"--wordlist={wordlist}")

        # Rules
        rules = self.get_option("RULES")
        if rules:
            cmd.append(f"--rules={rules}")

        # Fork (multi-process)
        fork = self.get_option("FORK")
        if fork and fork > 0:
            cmd.append(f"--fork={fork}")
        elif fork == 0:
            # Auto-detect: use CPU count
            cpu_count = os.cpu_count() or 1
            if cpu_count > 1:
                cmd.append(f"--fork={cpu_count}")

        # Password length constraints
        min_length = self.get_option("MIN_LENGTH")
        if min_length is not None:
            cmd.append(f"--min-length={min_length}")

        max_length = self.get_option("MAX_LENGTH")
        if max_length is not None:
            cmd.append(f"--max-length={max_length}")

        # Extra arguments (sanitize each token to prevent injection)
        extra_args = self.get_option("EXTRA_ARGS")
        if extra_args:
            for arg in extra_args.split():
                try:
                    sanitize_command_arg(arg)
                except ValueError:
                    continue  # Skip dangerous arguments silently
                cmd.append(arg)

        # Positional: hash file
        cmd.append(hash_file)

        return cmd

    # -- Private helpers: execution ------------------------------------------

    async def _execute_john(
        self,
        cmd: list[str],
    ) -> tuple[str, str, int]:
        """Execute John as an async subprocess and capture output.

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

    async def _get_john_version(self, john_bin: str) -> str:
        """Query John for its version string.

        Args:
            john_bin: Path to the john binary.

        Returns:
            The version string, or an empty string on failure.
        """
        try:
            process = await asyncio.create_subprocess_exec(
                john_bin, "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                process.communicate(), timeout=10.0,
            )
            # John may output version to either stdout or stderr
            out = stdout_bytes.decode("utf-8", errors="replace").strip()
            if not out:
                out = stderr_bytes.decode("utf-8", errors="replace").strip()
            return out
        except Exception:
            return ""

    async def _count_supported_formats(self, john_bin: str) -> int:
        """Count the number of hash formats John supports.

        Args:
            john_bin: Path to the john binary.

        Returns:
            The number of supported formats, or 0 on failure.
        """
        try:
            process = await asyncio.create_subprocess_exec(
                john_bin, "--list=formats",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(
                process.communicate(), timeout=10.0,
            )
            output = stdout_bytes.decode("utf-8", errors="replace").strip()
            if output:
                # Formats are typically comma-separated on one or more lines
                formats = [
                    f.strip()
                    for line in output.splitlines()
                    for f in line.split(",")
                    if f.strip()
                ]
                return len(formats)
            return 0
        except Exception:
            return 0

    async def _john_show(
        self,
        john_bin: str,
        hash_file: str,
        john_format: str,
    ) -> str:
        """Run ``john --show`` to display cracked hashes.

        Args:
            john_bin:    Path to the john binary.
            hash_file:   Path to the input hash file.
            john_format: John format string.

        Returns:
            The ``--show`` output, or empty on failure.
        """
        try:
            cmd: list[str] = [john_bin, "--show"]

            if john_format:
                cmd.append(f"--format={john_format}")

            pot_file = self.get_option("POT_FILE")
            if pot_file:
                cmd.append(f"--pot={pot_file}")

            cmd.append(hash_file)

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(
                process.communicate(), timeout=30.0,
            )
            return stdout_bytes.decode("utf-8", errors="replace").strip()
        except Exception:
            return ""

    # -- Private helpers: format detection ------------------------------------

    def _auto_detect_format(
        self,
        hash_file: Path,
    ) -> tuple[str, str] | None:
        """Attempt to detect the John format from the first non-empty line.

        Args:
            hash_file: Path to the hash file.

        Returns:
            A tuple of ``(john_format, friendly_name)`` or ``None``.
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

                    for pattern, name, fmt in JOHN_FORMAT_PATTERNS:
                        if re.search(pattern, line):
                            return (fmt, name)

            return None
        except OSError:
            return None

    # -- Private helpers: output parsing --------------------------------------

    def _parse_show_output(self, show_output: str) -> list[dict[str, str]]:
        """Parse the output of ``john --show`` into structured entries.

        John's ``--show`` output format depends on the hash type, but
        commonly follows ``user:password:...`` with additional fields.
        The last line typically contains a count like
        ``N password hashes cracked, M left``.

        Args:
            show_output: Raw output from ``john --show``.

        Returns:
            A list of dictionaries with ``username``, ``password``,
            and ``domain`` keys.
        """
        cracked: list[dict[str, str]] = []

        if not show_output:
            return cracked

        for line in show_output.splitlines():
            line = line.strip()
            if not line:
                continue

            # Skip the summary line
            if re.match(r"^\d+ password hash(es)? cracked", line):
                continue
            if line.startswith("No password hashes"):
                continue

            # Parse user:password[:...] lines
            parts = line.split(":")
            if len(parts) >= 2:
                username = parts[0]
                password = parts[1]

                # Try to extract domain from username
                domain = "."
                if "\\" in username:
                    domain, username = username.split("\\", 1)
                elif "@" in username:
                    username, domain = username.rsplit("@", 1)

                cracked.append({
                    "username": username,
                    "password": password,
                    "domain": domain,
                    "raw_line": line,
                })

        return cracked

    # -- Private helpers: output writing -------------------------------------

    def _write_results(
        self,
        output_file: str,
        cracked: list[dict[str, str]],
    ) -> None:
        """Write cracked results to the specified output file.

        Args:
            output_file: Path to the output file.
            cracked:     List of cracked entry dictionaries.
        """
        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write("# Winxploit John the Ripper Cracked Results\n")
            fh.write(f"# Generated: {datetime.now(UTC).isoformat()}\n")
            fh.write("# Format: username:domain:password\n")
            fh.write("#\n")
            for entry in cracked:
                username = entry.get("username", "unknown")
                domain = entry.get("domain", ".")
                password = entry.get("password", "")
                fh.write(f"{username}:{domain}:{password}\n")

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
