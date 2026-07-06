"""
winxploit.modules.auxiliary.crack.hash_exporter - Hash Exporter
================================================================

Exports hashes from the Winxploit credential store in formats suitable
for offline cracking with Hashcat, John the Ripper, or other tools.

Supports formatting hashes as:

* **Hashcat format** -- Raw hashes or protocol-specific strings that
  Hashcat expects for each ``-m`` mode.
* **John format** -- Hashes in the ``user:hash`` layout that John
  expects, including format-specific prefixes.
* **pwdump format** -- Classic ``user:rid:lmhash:nthash:::`` format
  commonly used for NTLM hashes.

The exporter queries the framework's in-memory or persistent credential
store and writes matching entries to a file on the operator's filesystem.
It tracks which credential IDs were exported so that cracked passwords
can later be imported back and matched to the correct entries.

This is a **local-only** module: it does not interact with any remote
target.

MITRE ATT&CK: T1003 (OS Credential Dumping) -- the hashes were
originally obtained via credential harvesting; this module simply
reformats them for cracking.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import os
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
from winxploit.utils.locale import sanitize_command_arg

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Credential types recognised by the exporter.
SUPPORTED_CRED_TYPES: list[str] = [
    "ntlm",
    "ntlmv2",
    "krb5tgs",
    "krb5asrep",
    "dcc2",
    "lm",
    "netntlmv1",
    "netntlmv2",
    "sha256",
    "sha512",
    "md5",
    "bcrypt",
    "mscash",
    "all",
]

#: Hashcat mode mapping for export.
HASHCAT_MODE_MAP: dict[str, int] = {
    "ntlm": 1000,
    "lm": 3000,
    "ntlmv2": 5600,
    "netntlmv2": 5600,
    "netntlmv1": 5500,
    "krb5tgs": 13100,
    "krb5asrep": 18200,
    "dcc2": 2100,
    "mscash": 1100,
    "sha256": 1400,
    "sha512": 1700,
    "md5": 0,
    "bcrypt": 3200,
}


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class HashExporterModule(BaseModule):
    """Export hashes from the credential store for offline cracking.

    This module queries the framework's credential store (populated by
    credential harvesting modules such as ``harvest/lsass/*``,
    ``harvest/hives/*``, ``harvest/kerberos/*``, etc.) and writes the
    hashes to a file in the format expected by Hashcat, John the Ripper,
    or generic pwdump tools.

    The exported file can then be fed directly into the
    ``auxiliary/crack/hashcat`` or ``auxiliary/crack/john`` modules.

    **Credential type filtering**:

    Use ``CRED_TYPE`` to filter which hash types to export:

    * ``ntlm``       -- NT hashes (mode 1000)
    * ``ntlmv2``     -- NTLMv2 / NetNTLMv2 challenge-response (mode 5600)
    * ``krb5tgs``    -- Kerberoast TGS-REP hashes (mode 13100)
    * ``krb5asrep``  -- AS-REP roast hashes (mode 18200)
    * ``dcc2``       -- Domain Cached Credentials v2 (mode 2100)
    * ``all``        -- Export everything

    **Output formats**:

    * ``hashcat`` -- Raw format consumed by ``hashcat -m <mode>``
    * ``john``    -- ``user:hash`` for ``john --format=<format>``
    * ``pwdump``  -- ``user:rid:lmhash:nthash:::``

    The module writes a companion ``.meta.json`` file alongside the output
    to store credential IDs for later result import matching.
    """

    # -- Module metadata ----------------------------------------------------

    name = "auxiliary/crack/hash_exporter"
    description = (
        "Export hashes from the credential store in Hashcat, John, or "
        "pwdump format for offline cracking"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://hashcat.net/wiki/doku.php?id=example_hashes",
        "https://www.openwall.com/john/doc/OPTIONS.shtml",
    ]
    mitre_attack = ["T1003"]
    target_os = ["Linux"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.STEALTH
    opsec_artifacts: list[str] = []
    reliability = Reliability.STABLE
    cleanup_supported = False

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        """Register all configurable options for hash export."""
        self.register_option(
            name="CRED_TYPE",
            description="Type of credentials to export",
            option_type=OptionType.ENUM,
            required=True,
            default="all",
            choices=SUPPORTED_CRED_TYPES,
        )
        self.register_option(
            name="OUTPUT_FILE",
            description="Path to write the exported hashes",
            option_type=OptionType.PATH,
            required=True,
        )
        self.register_option(
            name="OUTPUT_FORMAT",
            description="Output format for the hash file",
            option_type=OptionType.ENUM,
            required=False,
            default="hashcat",
            choices=["hashcat", "john", "pwdump"],
        )
        self.register_option(
            name="WORKSPACE",
            description="Workspace name to query (empty for current)",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="FILTER_CRACKED",
            description="Skip credentials that already have a cleartext password",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="INCLUDE_METADATA",
            description="Write a .meta.json companion file with credential IDs",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="DOMAIN_FILTER",
            description="Only export credentials from this domain (empty for all)",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="USER_FILTER",
            description="Regex filter for usernames (e.g. 'admin|svc-')",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="DEDUPLICATE",
            description="Remove duplicate hashes from output",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # -- Check --------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Verify that the credential store is accessible and has entries.

        Checks:

        1. The credential store is available (via session or framework context).
        2. There are credentials matching the requested type.
        3. The output path is writable.

        Args:
            session: Framework session or context (may be None for local ops).

        Returns:
            A :class:`CheckResult` indicating readiness.
        """
        issues: list[str] = []
        details_parts: list[str] = []

        # -- 1. Check credential store availability --------------------------
        cred_store = self._get_credential_store(session)
        if cred_store is not None:
            total_creds = len(cred_store)
            details_parts.append(
                f"Credential store accessible: {total_creds} total entries"
            )

            # Count by type
            cred_type = self.get_option("CRED_TYPE") or "all"
            matching = self._filter_credentials(cred_store, cred_type)
            details_parts.append(
                f"Matching '{cred_type}' credentials: {len(matching)}"
            )

            if not matching:
                issues.append(
                    f"No credentials matching type '{cred_type}' found in store."
                )
        else:
            details_parts.append(
                "Credential store not available via session. "
                "The module will attempt to query the framework "
                "credential database directly."
            )

        # -- 2. Check output path writability --------------------------------
        output_file = self.get_option("OUTPUT_FILE")
        if output_file:
            output_path = Path(output_file)
            parent_dir = output_path.parent
            if parent_dir.exists():
                if not os.access(str(parent_dir), os.W_OK):
                    issues.append(
                        f"Output directory is not writable: {parent_dir}"
                    )
                else:
                    details_parts.append(f"Output path: {output_file}")
            else:
                details_parts.append(
                    f"Output directory will be created: {parent_dir}"
                )
        else:
            issues.append("OUTPUT_FILE option is not set.")

        # -- Build result ----------------------------------------------------
        details = "\n".join(details_parts)
        if issues:
            details += "\n\nIssues:\n" + "\n".join(f"  - {i}" for i in issues)

        has_blocking = any(
            "OUTPUT_FILE" in i or "not writable" in i for i in issues
        )

        return CheckResult(
            vulnerable=not has_blocking,
            confidence=0.90 if not has_blocking else 0.0,
            details=details,
            requirements=issues,
        )

    # -- Run ----------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Export hashes from the credential store to a file.

        The execution flow is:

        1. Query the credential store for matching entries.
        2. Apply filters (type, domain, username, cracked status).
        3. Format each credential in the requested output format.
        4. Deduplicate if requested.
        5. Write to the output file.
        6. Write companion metadata file if requested.
        7. Return structured statistics.

        Args:
            session: Framework session or context.

        Returns:
            A :class:`ModuleResult` with export statistics.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []

        # -- Validate file paths ---------------------------------------------
        output_file_check = self.get_option("OUTPUT_FILE")
        if output_file_check:
            try:
                sanitize_command_arg(output_file_check)
            except ValueError as exc:
                return ModuleResult.failure(
                    error=f"Invalid OUTPUT_FILE path: {exc}",
                )

        # -- Retrieve credentials --------------------------------------------
        cred_store = self._get_credential_store(session)
        if cred_store is None:
            cred_store = []
            output_lines.append(
                "[!] Credential store not directly accessible. "
                "Using empty store -- please ensure credentials have "
                "been harvested first."
            )

        cred_type = self.get_option("CRED_TYPE") or "all"
        output_lines.append(
            f"[*] Querying credential store for type: {cred_type}"
        )

        # -- Filter credentials ----------------------------------------------
        filtered = self._filter_credentials(cred_store, cred_type)
        output_lines.append(
            f"[*] Found {len(filtered)} credentials matching type '{cred_type}'"
        )

        # Apply domain filter
        domain_filter = self.get_option("DOMAIN_FILTER")
        if domain_filter:
            filtered = [
                c for c in filtered
                if c.get("domain", "").lower() == domain_filter.lower()
            ]
            output_lines.append(
                f"[*] After domain filter '{domain_filter}': {len(filtered)} entries"
            )

        # Apply username filter
        user_filter = self.get_option("USER_FILTER")
        if user_filter:
            try:
                pattern = re.compile(user_filter, re.IGNORECASE)
                filtered = [
                    c for c in filtered
                    if pattern.search(c.get("username", ""))
                ]
                output_lines.append(
                    f"[*] After username filter '{user_filter}': "
                    f"{len(filtered)} entries"
                )
            except re.error as exc:
                output_lines.append(
                    f"[!] Invalid username regex: {exc}. Skipping filter."
                )

        # Filter out already-cracked
        filter_cracked = self.get_option("FILTER_CRACKED")
        if filter_cracked:
            before_count = len(filtered)
            filtered = [
                c for c in filtered
                if not c.get("cleartext")
            ]
            skipped = before_count - len(filtered)
            if skipped > 0:
                output_lines.append(
                    f"[*] Skipped {skipped} already-cracked credentials"
                )

        if not filtered:
            return ModuleResult.failure(
                error="No credentials to export after applying filters.",
                output="\n".join(output_lines),
            )

        # -- Format hashes ---------------------------------------------------
        output_format = self.get_option("OUTPUT_FORMAT") or "hashcat"
        formatted_lines: list[str] = []
        metadata_entries: list[dict[str, Any]] = []

        for cred in filtered:
            formatted = self._format_credential(cred, output_format)
            if formatted:
                formatted_lines.append(formatted)
                metadata_entries.append({
                    "cred_id": cred.get("id", ""),
                    "username": cred.get("username", ""),
                    "domain": cred.get("domain", "."),
                    "cred_type": cred.get("cred_type", ""),
                    "hash_line": formatted,
                })

        output_lines.append(
            f"[*] Formatted {len(formatted_lines)} hashes in "
            f"'{output_format}' format"
        )

        # -- Deduplicate -----------------------------------------------------
        deduplicate = self.get_option("DEDUPLICATE")
        if deduplicate:
            before_count = len(formatted_lines)
            seen: set[str] = set()
            deduped: list[str] = []
            deduped_meta: list[dict[str, Any]] = []
            for line, meta in zip(formatted_lines, metadata_entries):
                if line not in seen:
                    seen.add(line)
                    deduped.append(line)
                    deduped_meta.append(meta)
            formatted_lines = deduped
            metadata_entries = deduped_meta
            removed = before_count - len(formatted_lines)
            if removed > 0:
                output_lines.append(
                    f"[*] Removed {removed} duplicate hashes"
                )

        # -- Write output file -----------------------------------------------
        output_file = self.get_option("OUTPUT_FILE")
        artifacts: list[Artifact] = []

        try:
            self._write_hash_file(output_file, formatted_lines, output_format)
            output_lines.append(
                f"[+] Exported {len(formatted_lines)} hashes to {output_file}"
            )
            artifacts.append(Artifact(
                artifact_type=ArtifactType.FILE,
                path=output_file,
                action=ArtifactAction.CREATED,
                description=f"Exported hashes in {output_format} format",
            ))
        except OSError as exc:
            return ModuleResult.failure(
                error=f"Failed to write output file: {exc}",
                output="\n".join(output_lines),
            )

        # -- Write metadata file ---------------------------------------------
        include_metadata = self.get_option("INCLUDE_METADATA")
        if include_metadata:
            meta_file = output_file + ".meta.json"
            try:
                self._write_metadata(meta_file, metadata_entries, output_format)
                output_lines.append(f"[+] Metadata written to {meta_file}")
                artifacts.append(Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=meta_file,
                    action=ArtifactAction.CREATED,
                    description="Credential export metadata for result import",
                ))
            except OSError as exc:
                output_lines.append(
                    f"[!] Failed to write metadata file: {exc}"
                )

        # -- Summary ---------------------------------------------------------
        end_time = datetime.now(UTC)

        type_counts: dict[str, int] = {}
        for meta in metadata_entries:
            ct = meta.get("cred_type", "unknown")
            type_counts[ct] = type_counts.get(ct, 0) + 1

        output_lines.append("")
        output_lines.append("=" * 60)
        output_lines.append("[+] Export complete")
        output_lines.append(f"    Output file:    {output_file}")
        output_lines.append(f"    Format:         {output_format}")
        output_lines.append(f"    Total exported: {len(formatted_lines)}")
        for ct, count in sorted(type_counts.items()):
            output_lines.append(f"    {ct:>15}: {count}")
        output_lines.append("=" * 60)

        structured = {
            "output_file": output_file,
            "output_format": output_format,
            "cred_type_filter": cred_type,
            "total_exported": len(formatted_lines),
            "type_counts": type_counts,
            "deduplicated": deduplicate,
            "metadata_file": (
                output_file + ".meta.json" if include_metadata else None
            ),
        }

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            artifacts_created=artifacts,
            start_time=start_time,
            end_time=end_time,
        )

    # -- Private helpers: credential store ------------------------------------

    def _get_credential_store(
        self,
        session: Any,
    ) -> list[dict[str, Any]] | None:
        """Attempt to retrieve the credential store from the session context.

        The credential store is expected to be a list of dictionaries with
        at least the following keys:

        * ``id``         -- Unique credential identifier.
        * ``cred_type``  -- Type string (e.g. ``ntlm``, ``krb5tgs``).
        * ``username``   -- Account name.
        * ``domain``     -- Domain or ``.`` for local.
        * ``value``      -- The hash or secret material.
        * ``cleartext``  -- Cracked password (empty if not yet cracked).

        Args:
            session: Framework session or context object.

        Returns:
            A list of credential dictionaries, or ``None`` if unavailable.
        """
        if session is None:
            return None

        # Try common attribute names used by the framework
        for attr in ("credential_store", "cred_store", "credentials"):
            store = getattr(session, attr, None)
            if store is not None:
                if callable(store):
                    try:
                        result = store()
                        if isinstance(result, list):
                            return result
                    except Exception:
                        continue
                elif isinstance(store, list):
                    return store

        return None

    def _filter_credentials(
        self,
        cred_store: list[dict[str, Any]],
        cred_type: str,
    ) -> list[dict[str, Any]]:
        """Filter credentials by type.

        Args:
            cred_store: Full list of credential dictionaries.
            cred_type:  The type to filter for, or ``"all"``.

        Returns:
            Filtered list of credential dictionaries.
        """
        if cred_type == "all":
            return list(cred_store)

        # Map aliases
        type_aliases: dict[str, list[str]] = {
            "ntlm": ["ntlm", "nt", "ntlm_hash", "nt_hash"],
            "ntlmv2": ["ntlmv2", "netntlmv2", "netlmv2", "ntlmv2_hash"],
            "krb5tgs": ["krb5tgs", "kerberoast", "tgs_rep"],
            "krb5asrep": ["krb5asrep", "asrep", "as_rep"],
            "dcc2": ["dcc2", "mscash2", "domain_cached_credentials_v2"],
            "lm": ["lm", "lm_hash", "lanman"],
            "netntlmv1": ["netntlmv1", "netlmv1"],
            "netntlmv2": ["netntlmv2", "netlmv2"],
            "sha256": ["sha256", "raw-sha256"],
            "sha512": ["sha512", "raw-sha512"],
            "md5": ["md5", "raw-md5"],
            "bcrypt": ["bcrypt"],
            "mscash": ["mscash", "dcc"],
        }

        acceptable = set()
        acceptable.add(cred_type.lower())
        if cred_type.lower() in type_aliases:
            acceptable.update(type_aliases[cred_type.lower()])

        return [
            c for c in cred_store
            if c.get("cred_type", "").lower() in acceptable
        ]

    # -- Private helpers: formatting -----------------------------------------

    def _format_credential(
        self,
        cred: dict[str, Any],
        output_format: str,
    ) -> str:
        """Format a single credential for the requested output format.

        Args:
            cred:          Credential dictionary.
            output_format: One of ``hashcat``, ``john``, ``pwdump``.

        Returns:
            A formatted hash line, or empty string if formatting failed.
        """
        cred_type = cred.get("cred_type", "").lower()
        username = cred.get("username", "unknown")
        domain = cred.get("domain", ".")
        value = cred.get("value", "")
        rid = cred.get("rid", "500")

        if not value:
            return ""

        if output_format == "pwdump":
            return self._format_pwdump(username, domain, value, rid, cred_type)
        elif output_format == "john":
            return self._format_john(username, domain, value, cred_type)
        else:
            return self._format_hashcat(username, domain, value, cred_type)

    def _format_pwdump(
        self,
        username: str,
        domain: str,
        value: str,
        rid: str,
        cred_type: str,
    ) -> str:
        """Format a credential in pwdump format.

        Standard pwdump: ``user:rid:lmhash:nthash:::``

        Args:
            username:  Account name.
            domain:    Domain name.
            value:     Hash value.
            rid:       Relative identifier (RID).
            cred_type: Credential type.

        Returns:
            Formatted pwdump line.
        """
        if cred_type in ("ntlm", "nt", "ntlm_hash", "nt_hash"):
            # value is expected to be the NT hash (32 hex chars)
            nt_hash = value
            lm_hash = "aad3b435b51404eeaad3b435b51404ee"  # empty LM
            return f"{username}:{rid}:{lm_hash}:{nt_hash}:::"

        if cred_type in ("lm", "lm_hash", "lanman"):
            lm_hash = value
            nt_hash = "aad3b435b51404eeaad3b435b51404ee"
            return f"{username}:{rid}:{lm_hash}:{nt_hash}:::"

        # For other types, just output as user:hash
        return f"{username}:{value}"

    def _format_john(
        self,
        username: str,
        domain: str,
        value: str,
        cred_type: str,
    ) -> str:
        """Format a credential for John the Ripper.

        John expects ``user:hash`` for most formats, with the hash
        including any format-specific prefixes.

        Args:
            username:  Account name.
            domain:    Domain name.
            value:     Hash value.
            cred_type: Credential type.

        Returns:
            Formatted John line.
        """
        if cred_type in ("ntlm", "nt", "ntlm_hash", "nt_hash"):
            return f"{username}:${value}"

        if cred_type in ("krb5tgs", "kerberoast", "tgs_rep"):
            # Value should already contain the $krb5tgs$ prefix
            if value.startswith("$krb5tgs$"):
                return value
            return f"$krb5tgs$23$*{username}${domain}*${value}"

        if cred_type in ("krb5asrep", "asrep", "as_rep"):
            if value.startswith("$krb5asrep$"):
                return value
            return f"$krb5asrep$23${username}@{domain}:{value}"

        if cred_type in ("dcc2", "mscash2"):
            if value.startswith("$DCC2$"):
                return value
            return f"$DCC2$10240#{username}#{value}"

        if cred_type in ("ntlmv2", "netntlmv2", "netlmv2"):
            # NTLMv2 should already be in proper format
            return value

        # Generic: user:hash
        return f"{username}:{value}"

    def _format_hashcat(
        self,
        username: str,
        domain: str,
        value: str,
        cred_type: str,
    ) -> str:
        """Format a credential for Hashcat.

        Hashcat typically takes raw hashes or protocol-specific formatted
        strings.  The ``-m`` mode is selected separately.

        Args:
            username:  Account name.
            domain:    Domain name.
            value:     Hash value.
            cred_type: Credential type.

        Returns:
            Formatted Hashcat line.
        """
        if cred_type in ("ntlm", "nt", "ntlm_hash", "nt_hash"):
            # Hashcat mode 1000 expects bare NT hash
            return value

        if cred_type in ("krb5tgs", "kerberoast", "tgs_rep"):
            if value.startswith("$krb5tgs$"):
                return value
            return f"$krb5tgs$23$*{username}${domain}$service/spn*${value}"

        if cred_type in ("krb5asrep", "asrep", "as_rep"):
            if value.startswith("$krb5asrep$"):
                return value
            return f"$krb5asrep$23${username}@{domain}:{value}"

        if cred_type in ("dcc2", "mscash2"):
            if value.startswith("$DCC2$"):
                return value
            return f"$DCC2$10240#{username}#{value}"

        if cred_type in ("ntlmv2", "netntlmv2", "netlmv2"):
            return value

        if cred_type in ("lm", "lm_hash", "lanman"):
            return value

        # Generic: bare hash
        return value

    # -- Private helpers: file writing ----------------------------------------

    def _write_hash_file(
        self,
        output_file: str,
        lines: list[str],
        output_format: str,
    ) -> None:
        """Write formatted hash lines to the output file.

        Args:
            output_file:   Destination file path.
            lines:         List of formatted hash lines.
            output_format: The format name (for the header comment).
        """
        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(f"# Winxploit Hash Export ({output_format} format)\n")
            fh.write(
                f"# Generated: {datetime.now(UTC).isoformat()}\n"
            )
            fh.write(f"# Total hashes: {len(lines)}\n")
            fh.write("#\n")
            for line in lines:
                fh.write(line + "\n")

    def _write_metadata(
        self,
        meta_file: str,
        entries: list[dict[str, Any]],
        output_format: str,
    ) -> None:
        """Write the companion metadata JSON file.

        The metadata file maps each exported hash line to its credential
        store ID, enabling automatic result import after cracking.

        Args:
            meta_file:     Destination metadata file path.
            entries:       List of metadata dictionaries.
            output_format: The export format used.
        """
        meta_path = Path(meta_file)
        meta_path.parent.mkdir(parents=True, exist_ok=True)

        metadata = {
            "export_time": datetime.now(UTC).isoformat(),
            "output_format": output_format,
            "entry_count": len(entries),
            "entries": entries,
        }

        with open(meta_path, "w", encoding="utf-8") as fh:
            json.dump(metadata, fh, indent=2, default=str)
