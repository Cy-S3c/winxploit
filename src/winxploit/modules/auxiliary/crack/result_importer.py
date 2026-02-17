"""
winxploit.modules.auxiliary.crack.result_importer - Cracked Result Importer
============================================================================

Imports cracked passwords from Hashcat potfiles or John pot files back
into the Winxploit credential store, matching each cracked hash to the
original credential entry and updating it with the recovered cleartext
password.

The importer supports two source formats:

* **Hashcat potfile** -- ``hash:password`` format, where the hash portion
  may itself contain colons (e.g. NTLMv2 challenge-response strings).
* **John pot file** -- ``hash:password`` format, similar to Hashcat but
  with John-specific hash representations.

When the companion ``.meta.json`` file produced by the
``auxiliary/crack/hash_exporter`` module is available, the importer uses
it for precise credential-ID matching.  Otherwise, it falls back to
fuzzy hash matching against the credential store.

This is a **local-only** module: it does not interact with any remote
target.

MITRE ATT&CK: T1110.002 (Brute Force: Password Cracking) -- represents
the final step of the cracking workflow where recovered passwords are
fed back into the framework.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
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
    CheckResult,
    CredentialInfo,
    ModuleResult,
)
from winxploit.utils.locale import sanitize_command_arg

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Known Hashcat potfile line patterns.  The hash portion can contain
#: colons, so we need the original hashes for matching.
HASHCAT_HASH_PREFIXES: list[str] = [
    "$krb5tgs$",
    "$krb5asrep$",
    "$DCC2$",
    "$2a$",
    "$2b$",
    "$2y$",
    "$6$",
    "$5$",
    "$1$",
    "$P$",
    "$H$",
]


# ---------------------------------------------------------------------------
# Module
# ---------------------------------------------------------------------------


class ResultImporterModule(BaseModule):
    """Import cracked passwords from potfiles into the credential store.

    This module reads a Hashcat potfile (``hashcat.potfile``) or John pot
    file (``john.pot``), parses each ``hash:password`` entry, and attempts
    to match it against existing credentials in the framework's store.

    **Matching strategies**:

    1. **Metadata-based** (preferred): If the companion ``.meta.json`` file
       from ``auxiliary/crack/hash_exporter`` is available, each potfile
       hash is matched to the original credential ID stored in the metadata.
    2. **Direct hash match**: The hash portion from the potfile is compared
       directly against the ``value`` field of each credential in the store.
    3. **Normalised match**: Hashes are normalised (lowercased, stripped of
       format prefixes) before comparison.

    Successfully matched entries are updated with the recovered cleartext
    password.  Unmatched entries are reported separately for manual review.

    **Usage workflow**::

        # Step 1: Export hashes
        use auxiliary/crack/hash_exporter
        set CRED_TYPE ntlm
        set OUTPUT_FILE /tmp/hashes.txt
        run

        # Step 2: Crack with hashcat
        use auxiliary/crack/hashcat
        set HASH_FILE /tmp/hashes.txt
        set HASH_TYPE ntlm
        run

        # Step 3: Import results
        use auxiliary/crack/result_importer
        set POTFILE ~/.hashcat/hashcat.potfile
        set SOURCE hashcat
        run
    """

    # -- Module metadata ----------------------------------------------------

    name = "auxiliary/crack/result_importer"
    description = (
        "Import cracked passwords from Hashcat/John potfiles into the "
        "credential store with automatic hash matching"
    )
    authors = ["Hackchive Labs"]
    references = [
        "https://hashcat.net/wiki/doku.php?id=frequently_asked_questions#what_is_a_potfile",
        "https://www.openwall.com/john/doc/OPTIONS.shtml",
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
        """Register all configurable options for result import."""
        self.register_option(
            name="POTFILE",
            description="Path to the potfile (hashcat.potfile or john.pot)",
            option_type=OptionType.PATH,
            required=True,
        )
        self.register_option(
            name="SOURCE",
            description="Potfile source tool (auto tries both parsers)",
            option_type=OptionType.ENUM,
            required=False,
            default="auto",
            choices=["hashcat", "john", "auto"],
        )
        self.register_option(
            name="MARK_CRACKED",
            description="Update credential store entries with cracked passwords",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="AUTO_MATCH",
            description="Automatically match hashes to credential store entries",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="METADATA_FILE",
            description="Path to the .meta.json companion file from hash_exporter",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="HASH_FILE",
            description="Original hash file (for matching potfile entries)",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="OUTPUT_FILE",
            description="Path to write matched user:password pairs",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="REPORT_UNMATCHED",
            description="Include unmatched potfile entries in the output",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )

    # -- Check --------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Verify that the potfile exists and is parseable.

        Checks:

        1. The potfile exists and is readable.
        2. The potfile contains at least one entry.
        3. The credential store is accessible (for matching).
        4. The metadata file exists (if specified).

        Args:
            session: Framework session or context.

        Returns:
            A :class:`CheckResult` indicating readiness.
        """
        issues: list[str] = []
        details_parts: list[str] = []

        # -- 1. Check potfile ------------------------------------------------
        potfile = self.get_option("POTFILE")
        if potfile:
            pot_path = Path(potfile)
            if not pot_path.exists():
                issues.append(f"Potfile not found: {potfile}")
            elif not pot_path.is_file():
                issues.append(f"Potfile is not a regular file: {potfile}")
            elif pot_path.stat().st_size == 0:
                issues.append(f"Potfile is empty: {potfile}")
            else:
                line_count = self._count_lines(pot_path)
                size = pot_path.stat().st_size
                details_parts.append(
                    f"Potfile: {potfile} ({line_count} entries, "
                    f"{self._human_size(size)})"
                )
        else:
            issues.append("POTFILE option is not set.")

        # -- 2. Check source detection ---------------------------------------
        source = self.get_option("SOURCE") or "auto"
        if source == "auto":
            details_parts.append(
                "Source: auto (will try hashcat and john parsers)"
            )
        else:
            details_parts.append(f"Source: {source}")

        # -- 3. Check credential store ---------------------------------------
        cred_store = self._get_credential_store(session)
        if cred_store is not None:
            details_parts.append(
                f"Credential store accessible: {len(cred_store)} entries"
            )
        else:
            details_parts.append(
                "Credential store not directly accessible. "
                "Matching will be limited to metadata-based matching."
            )

        # -- 4. Check metadata file ------------------------------------------
        meta_file = self.get_option("METADATA_FILE")
        if meta_file:
            meta_path = Path(meta_file)
            if meta_path.exists():
                details_parts.append(f"Metadata file found: {meta_file}")
            else:
                issues.append(f"Metadata file not found: {meta_file}")
        else:
            # Try auto-detecting from hash file
            hash_file = self.get_option("HASH_FILE")
            if hash_file:
                auto_meta = hash_file + ".meta.json"
                if Path(auto_meta).exists():
                    details_parts.append(
                        f"Auto-detected metadata file: {auto_meta}"
                    )

        # -- Build result ----------------------------------------------------
        details = "\n".join(details_parts)
        if issues:
            details += "\n\nIssues:\n" + "\n".join(f"  - {i}" for i in issues)

        has_blocking = any("Potfile" in i and "not found" in i for i in issues)

        return CheckResult(
            vulnerable=not has_blocking,
            confidence=0.90 if not has_blocking else 0.0,
            details=details,
            requirements=issues,
        )

    # -- Run ----------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Import cracked passwords from the potfile.

        The execution flow is:

        1. Parse the potfile into hash:password pairs.
        2. Load metadata (if available) for ID-based matching.
        3. Load original hashes (if available) for precise matching.
        4. Match each potfile entry to credential store entries.
        5. Update matched credentials with cleartext passwords.
        6. Report statistics.

        Args:
            session: Framework session or context.

        Returns:
            A :class:`ModuleResult` with import statistics and matched
            credentials.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []

        # -- Parse potfile ---------------------------------------------------
        potfile = self.get_option("POTFILE")
        if not potfile or not Path(potfile).exists():
            return ModuleResult.failure(
                error=f"Potfile not found: {potfile}",
            )

        # Sanitize file paths to prevent injection
        try:
            sanitize_command_arg(potfile)
        except ValueError as exc:
            return ModuleResult.failure(
                error=f"Invalid POTFILE path: {exc}",
            )

        source = self.get_option("SOURCE") or "auto"
        output_lines.append(f"[*] Parsing potfile: {potfile}")
        output_lines.append(f"[*] Source format: {source}")

        pot_entries = self._parse_potfile(potfile, source)
        output_lines.append(
            f"[*] Parsed {len(pot_entries)} entries from potfile"
        )

        if not pot_entries:
            return ModuleResult.failure(
                error="No entries found in potfile.",
                output="\n".join(output_lines),
            )

        # -- Load metadata ---------------------------------------------------
        metadata: list[dict[str, Any]] | None = None
        meta_file = self.get_option("METADATA_FILE")

        if not meta_file:
            # Auto-detect from hash file
            hash_file = self.get_option("HASH_FILE")
            if hash_file:
                auto_meta = hash_file + ".meta.json"
                if Path(auto_meta).exists():
                    meta_file = auto_meta

        if meta_file and Path(meta_file).exists():
            metadata = self._load_metadata(meta_file)
            if metadata:
                output_lines.append(
                    f"[*] Loaded metadata: {len(metadata)} entries "
                    f"from {meta_file}"
                )

        # -- Load original hashes (for matching) -----------------------------
        original_hashes: set[str] = set()
        hash_file = self.get_option("HASH_FILE")
        if hash_file and Path(hash_file).exists():
            original_hashes = self._load_original_hashes(hash_file)
            output_lines.append(
                f"[*] Loaded {len(original_hashes)} original hashes "
                f"from {hash_file}"
            )

        # -- Match entries ---------------------------------------------------
        auto_match = self.get_option("AUTO_MATCH")
        cred_store = self._get_credential_store(session)

        matched: list[dict[str, Any]] = []
        unmatched: list[dict[str, Any]] = []

        if auto_match and (metadata or cred_store):
            matched, unmatched = self._match_entries(
                pot_entries, metadata, cred_store, original_hashes,
            )
            output_lines.append(
                f"[*] Matched: {len(matched)}, Unmatched: {len(unmatched)}"
            )
        else:
            # No matching possible, treat all as unmatched
            unmatched = pot_entries
            output_lines.append(
                "[!] Auto-matching disabled or no store/metadata available. "
                "All entries treated as unmatched."
            )

        # -- Update credential store -----------------------------------------
        mark_cracked = self.get_option("MARK_CRACKED")
        updated_count = 0

        if mark_cracked and matched and cred_store is not None:
            updated_count = self._update_credential_store(
                session, cred_store, matched,
            )
            output_lines.append(
                f"[+] Updated {updated_count} credential store entries "
                "with cleartext passwords"
            )

        # -- Build credentials list ------------------------------------------
        credentials: list[CredentialInfo] = []
        for entry in matched:
            credentials.append(CredentialInfo(
                cred_type="plaintext",
                domain=entry.get("domain", "."),
                username=entry.get("username", "unknown"),
                value=entry.get("password", ""),
                source="potfile_import",
            ))

        # -- Report unmatched ------------------------------------------------
        report_unmatched = self.get_option("REPORT_UNMATCHED")
        if report_unmatched and unmatched:
            output_lines.append(
                f"\n[*] Unmatched entries ({len(unmatched)}):"
            )
            for i, entry in enumerate(unmatched[:50]):  # cap display
                hash_preview = entry.get("hash", "")[:60]
                password = entry.get("password", "")
                output_lines.append(f"    {hash_preview}:{password}")
            if len(unmatched) > 50:
                output_lines.append(
                    f"    ... and {len(unmatched) - 50} more"
                )

        # -- Write output file -----------------------------------------------
        output_file = self.get_option("OUTPUT_FILE")
        if output_file:
            try:
                self._write_results(output_file, matched, unmatched)
                output_lines.append(
                    f"\n[+] Results written to {output_file}"
                )
            except OSError as exc:
                output_lines.append(
                    f"\n[!] Failed to write output file: {exc}"
                )

        # -- Display matched credentials -------------------------------------
        if matched:
            output_lines.append(
                f"\n[+] Successfully matched credentials ({len(matched)}):"
            )
            for entry in matched[:100]:
                username = entry.get("username", "?")
                domain = entry.get("domain", ".")
                password = entry.get("password", "")
                output_lines.append(
                    f"    {domain}\\{username} : {password}"
                )
            if len(matched) > 100:
                output_lines.append(
                    f"    ... and {len(matched) - 100} more"
                )

        # -- Summary ---------------------------------------------------------
        end_time = datetime.now(UTC)

        output_lines.append("")
        output_lines.append("=" * 60)
        output_lines.append("[+] Import complete")
        output_lines.append(f"    Potfile entries:     {len(pot_entries)}")
        output_lines.append(f"    Matched:             {len(matched)}")
        output_lines.append(f"    Unmatched:           {len(unmatched)}")
        output_lines.append(f"    Store updated:       {updated_count}")
        output_lines.append("=" * 60)

        structured = {
            "potfile": potfile,
            "source": source,
            "total_entries": len(pot_entries),
            "matched_count": len(matched),
            "unmatched_count": len(unmatched),
            "store_updated": updated_count,
            "matched_entries": [
                {
                    "username": e.get("username", ""),
                    "domain": e.get("domain", "."),
                    "password": e.get("password", ""),
                    "cred_id": e.get("cred_id", ""),
                }
                for e in matched
            ],
        }

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            credentials_found=credentials,
            mitre_techniques_used=["T1110.002"],
            start_time=start_time,
            end_time=end_time,
        )

    # -- Private helpers: potfile parsing ------------------------------------

    def _parse_potfile(
        self,
        potfile: str,
        source: str,
    ) -> list[dict[str, Any]]:
        """Parse a potfile into a list of hash:password entries.

        Both Hashcat and John use a similar ``hash:password`` format, but
        the hash portion may contain colons.  We use heuristics to find
        the correct split point.

        Args:
            potfile: Path to the potfile.
            source:  ``"hashcat"``, ``"john"``, or ``"auto"``.

        Returns:
            A list of dictionaries with ``hash`` and ``password`` keys.
        """
        entries: list[dict[str, Any]] = []

        try:
            with open(potfile, encoding="utf-8", errors="replace") as fh:
                for line_num, line in enumerate(fh, 1):
                    line = line.rstrip("\n\r")
                    if not line or line.startswith("#"):
                        continue

                    parsed = None
                    if source == "hashcat":
                        parsed = self._parse_hashcat_line(line)
                    elif source == "john":
                        parsed = self._parse_john_line(line)
                    else:
                        # Auto: try hashcat first, then john
                        parsed = self._parse_hashcat_line(line)
                        if not parsed:
                            parsed = self._parse_john_line(line)

                    if parsed:
                        parsed["line_num"] = line_num
                        parsed["raw_line"] = line
                        entries.append(parsed)

        except OSError:
            pass

        return entries

    def _parse_hashcat_line(self, line: str) -> dict[str, str] | None:
        """Parse a single Hashcat potfile line.

        Hashcat format: ``hash:password``

        The challenge is that many hash formats themselves contain colons.
        We handle this by checking for known hash prefixes to determine
        where the hash ends and the password begins.

        Args:
            line: A single line from the potfile.

        Returns:
            A dictionary with ``hash`` and ``password`` keys, or ``None``.
        """
        if ":" not in line:
            return None

        # Check for known structured hash prefixes
        for prefix in HASHCAT_HASH_PREFIXES:
            if line.startswith(prefix):
                return self._split_known_hash(line, prefix)

        # NTLMv2: user::domain:challenge:response:blob:password
        # These have many colons; the password is the last field after
        # the blob portion.
        ntlmv2_match = re.match(
            r"^([^:]+::(?:[^:]*:){4}[0-9a-fA-F]+):(.+)$",
            line,
        )
        if ntlmv2_match:
            return {
                "hash": ntlmv2_match.group(1),
                "password": ntlmv2_match.group(2),
            }

        # Simple case: 32-char hex hash (NTLM, MD5) followed by password
        simple_match = re.match(r"^([0-9a-fA-F]{32}):(.+)$", line)
        if simple_match:
            return {
                "hash": simple_match.group(1),
                "password": simple_match.group(2),
            }

        # 40-char hex hash (SHA-1)
        sha1_match = re.match(r"^([0-9a-fA-F]{40}):(.+)$", line)
        if sha1_match:
            return {
                "hash": sha1_match.group(1),
                "password": sha1_match.group(2),
            }

        # 64-char hex hash (SHA-256)
        sha256_match = re.match(r"^([0-9a-fA-F]{64}):(.+)$", line)
        if sha256_match:
            return {
                "hash": sha256_match.group(1),
                "password": sha256_match.group(2),
            }

        # Fallback: split on last colon
        last_colon = line.rfind(":")
        if last_colon > 0:
            return {
                "hash": line[:last_colon],
                "password": line[last_colon + 1:],
            }

        return None

    def _split_known_hash(
        self,
        line: str,
        prefix: str,
    ) -> dict[str, str] | None:
        """Split a potfile line for a known hash format prefix.

        For structured hashes (e.g. ``$krb5tgs$``, ``$DCC2$``), the end
        of the hash is determined by format-specific rules, and the
        password follows after the final ``:``.

        Args:
            line:   The full potfile line.
            prefix: The hash format prefix.

        Returns:
            A dictionary with ``hash`` and ``password`` keys, or ``None``.
        """
        # For Kerberos hashes, the hash part ends with a hex string
        # before the final : that precedes the password.
        if prefix in ("$krb5tgs$", "$krb5asrep$"):
            # Find the last colon that separates hash from password.
            # The password cannot contain $ at the start, but the hash
            # contains many $ and :.
            # Heuristic: the password is after the last ':' that follows
            # a long hex sequence.
            match = re.match(
                r"^(\$krb5(?:tgs|asrep)\$\d+\$.+?[0-9a-fA-F]{16,}):(.+)$",
                line,
            )
            if match:
                return {
                    "hash": match.group(1),
                    "password": match.group(2),
                }

        # DCC2: $DCC2$iterations#user#hash:password
        if prefix == "$DCC2$":
            match = re.match(
                r"^(\$DCC2\$\d+#[^#]+#[0-9a-fA-F]+):(.+)$",
                line,
            )
            if match:
                return {
                    "hash": match.group(1),
                    "password": match.group(2),
                }

        # bcrypt: $2a$cost$salt+hash:password (hash is 53 chars after $)
        if prefix in ("$2a$", "$2b$", "$2y$"):
            match = re.match(r"^(\$2[aby]\$\d+\$[./A-Za-z0-9]{53}):(.+)$", line)
            if match:
                return {
                    "hash": match.group(1),
                    "password": match.group(2),
                }

        # SHA-512 crypt: $6$salt$hash:password
        if prefix == "$6$":
            match = re.match(r"^(\$6\$[^:$]+\$[./A-Za-z0-9]+):(.+)$", line)
            if match:
                return {
                    "hash": match.group(1),
                    "password": match.group(2),
                }

        # SHA-256 crypt: $5$salt$hash:password
        if prefix == "$5$":
            match = re.match(r"^(\$5\$[^:$]+\$[./A-Za-z0-9]+):(.+)$", line)
            if match:
                return {
                    "hash": match.group(1),
                    "password": match.group(2),
                }

        # MD5 crypt: $1$salt$hash:password
        if prefix == "$1$":
            match = re.match(r"^(\$1\$[^:$]+\$[./A-Za-z0-9]+):(.+)$", line)
            if match:
                return {
                    "hash": match.group(1),
                    "password": match.group(2),
                }

        # phpass: $P$...:password or $H$...:password
        if prefix in ("$P$", "$H$"):
            match = re.match(r"^(\$[PH]\$[./A-Za-z0-9]+):(.+)$", line)
            if match:
                return {
                    "hash": match.group(1),
                    "password": match.group(2),
                }

        # Fallback: split on last colon
        last_colon = line.rfind(":")
        if last_colon > 0:
            return {
                "hash": line[:last_colon],
                "password": line[last_colon + 1:],
            }

        return None

    def _parse_john_line(self, line: str) -> dict[str, str] | None:
        """Parse a single John pot file line.

        John's pot file format is identical in concept to Hashcat's
        (hash:password), with the same colon-splitting challenges.

        Args:
            line: A single line from the pot file.

        Returns:
            A dictionary with ``hash`` and ``password`` keys, or ``None``.
        """
        # John format is effectively the same as hashcat for potfile lines.
        # Reuse the hashcat parser.
        return self._parse_hashcat_line(line)

    # -- Private helpers: matching -------------------------------------------

    def _match_entries(
        self,
        pot_entries: list[dict[str, Any]],
        metadata: list[dict[str, Any]] | None,
        cred_store: list[dict[str, Any]] | None,
        original_hashes: set[str],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Match potfile entries to credential store entries.

        Uses a multi-strategy approach:

        1. Metadata-based matching (by hash line to cred_id).
        2. Direct value matching against credential store.
        3. Normalised hash matching.

        Args:
            pot_entries:     Parsed potfile entries.
            metadata:        Metadata from the export companion file.
            cred_store:      The credential store entries.
            original_hashes: Set of original hash lines for validation.

        Returns:
            A tuple of (matched, unmatched) entry lists.  Matched entries
            are enriched with ``username``, ``domain``, and ``cred_id``.
        """
        matched: list[dict[str, Any]] = []
        unmatched: list[dict[str, Any]] = []

        # Build lookup indexes
        meta_by_hash: dict[str, dict[str, Any]] = {}
        if metadata:
            for meta in metadata:
                hash_line = meta.get("hash_line", "")
                if hash_line:
                    meta_by_hash[hash_line] = meta
                    meta_by_hash[hash_line.lower()] = meta

        store_by_value: dict[str, dict[str, Any]] = {}
        if cred_store:
            for cred in cred_store:
                value = cred.get("value", "")
                if value:
                    store_by_value[value] = cred
                    store_by_value[value.lower()] = cred

        for entry in pot_entries:
            pot_hash = entry.get("hash", "")
            password = entry.get("password", "")
            entry_matched = False

            # Strategy 1: Metadata match
            meta_match = meta_by_hash.get(pot_hash) or meta_by_hash.get(
                pot_hash.lower()
            )
            if meta_match:
                matched.append({
                    "hash": pot_hash,
                    "password": password,
                    "username": meta_match.get("username", "unknown"),
                    "domain": meta_match.get("domain", "."),
                    "cred_id": meta_match.get("cred_id", ""),
                    "cred_type": meta_match.get("cred_type", ""),
                    "match_method": "metadata",
                })
                entry_matched = True
                continue

            # Strategy 2: Direct store value match
            store_match = store_by_value.get(pot_hash) or store_by_value.get(
                pot_hash.lower()
            )
            if store_match:
                matched.append({
                    "hash": pot_hash,
                    "password": password,
                    "username": store_match.get("username", "unknown"),
                    "domain": store_match.get("domain", "."),
                    "cred_id": store_match.get("id", ""),
                    "cred_type": store_match.get("cred_type", ""),
                    "match_method": "direct_value",
                })
                entry_matched = True
                continue

            # Strategy 3: Extract identity from hash format
            identity = self._extract_identity_from_hash(pot_hash)
            if identity.get("username") != "unknown":
                matched.append({
                    "hash": pot_hash,
                    "password": password,
                    "username": identity.get("username", "unknown"),
                    "domain": identity.get("domain", "."),
                    "cred_id": "",
                    "cred_type": identity.get("cred_type", ""),
                    "match_method": "hash_identity",
                })
                entry_matched = True
                continue

            if not entry_matched:
                unmatched.append(entry)

        return matched, unmatched

    def _extract_identity_from_hash(
        self,
        hash_str: str,
    ) -> dict[str, str]:
        """Extract username and domain from a hash string.

        Args:
            hash_str: The hash portion from the potfile.

        Returns:
            A dictionary with ``username``, ``domain``, and ``cred_type`` keys.
        """
        result: dict[str, str] = {
            "username": "unknown",
            "domain": ".",
            "cred_type": "",
        }

        # Kerberoast: $krb5tgs$23$*user$domain$spn*$...
        m = re.match(r"^\$krb5tgs\$\d+\$\*([^$]+)\$([^$]+)\$", hash_str)
        if m:
            result["username"] = m.group(1)
            result["domain"] = m.group(2)
            result["cred_type"] = "krb5tgs"
            return result

        # AS-REP: $krb5asrep$23$user@domain:...
        m = re.match(r"^\$krb5asrep\$\d+\$([^@]+)@([^:]+)", hash_str)
        if m:
            result["username"] = m.group(1)
            result["domain"] = m.group(2)
            result["cred_type"] = "krb5asrep"
            return result

        # DCC2: $DCC2$10240#user#hash
        m = re.match(r"^\$DCC2\$\d+#([^#]+)#", hash_str)
        if m:
            result["username"] = m.group(1)
            result["cred_type"] = "dcc2"
            return result

        # NTLMv2: user::DOMAIN:challenge:response:blob
        m = re.match(r"^([^:]+)::([^:]+):", hash_str)
        if m:
            result["username"] = m.group(1)
            result["domain"] = m.group(2)
            result["cred_type"] = "ntlmv2"
            return result

        return result

    # -- Private helpers: credential store ------------------------------------

    def _get_credential_store(
        self,
        session: Any,
    ) -> list[dict[str, Any]] | None:
        """Attempt to retrieve the credential store from the session context.

        Args:
            session: Framework session or context object.

        Returns:
            A list of credential dictionaries, or ``None`` if unavailable.
        """
        if session is None:
            return None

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

    def _update_credential_store(
        self,
        session: Any,
        cred_store: list[dict[str, Any]],
        matched: list[dict[str, Any]],
    ) -> int:
        """Update credential store entries with cracked passwords.

        Args:
            session:    Framework session or context.
            cred_store: The credential store.
            matched:    List of matched entries with passwords.

        Returns:
            The number of entries successfully updated.
        """
        updated = 0

        # Build a lookup by cred_id for fast access
        store_by_id: dict[str, dict[str, Any]] = {}
        for cred in cred_store:
            cred_id = cred.get("id", "")
            if cred_id:
                store_by_id[str(cred_id)] = cred

        for entry in matched:
            cred_id = str(entry.get("cred_id", ""))
            password = entry.get("password", "")

            if not password:
                continue

            if cred_id and cred_id in store_by_id:
                store_by_id[cred_id]["cleartext"] = password
                store_by_id[cred_id]["cracked"] = True
                updated += 1
            else:
                # Try to find by username + domain + value match
                for cred in cred_store:
                    if (
                        cred.get("username", "") == entry.get("username", "")
                        and cred.get("domain", "") == entry.get("domain", "")
                        and not cred.get("cleartext")
                    ):
                        cred["cleartext"] = password
                        cred["cracked"] = True
                        updated += 1
                        break

        return updated

    # -- Private helpers: file loading ----------------------------------------

    def _load_metadata(
        self,
        meta_file: str,
    ) -> list[dict[str, Any]] | None:
        """Load the companion metadata JSON file.

        Args:
            meta_file: Path to the .meta.json file.

        Returns:
            List of metadata entry dictionaries, or ``None`` on failure.
        """
        try:
            with open(meta_file, encoding="utf-8") as fh:
                data = json.load(fh)
                return data.get("entries", [])
        except (OSError, json.JSONDecodeError):
            return None

    def _load_original_hashes(self, hash_file: str) -> set[str]:
        """Load original hash lines from the input hash file.

        Args:
            hash_file: Path to the original hash file.

        Returns:
            A set of hash line strings.
        """
        hashes: set[str] = set()
        try:
            with open(hash_file, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        hashes.add(stripped)
        except OSError:
            pass
        return hashes

    # -- Private helpers: output writing -------------------------------------

    def _write_results(
        self,
        output_file: str,
        matched: list[dict[str, Any]],
        unmatched: list[dict[str, Any]],
    ) -> None:
        """Write import results to the output file.

        Args:
            output_file: Destination file path.
            matched:     Matched entry list.
            unmatched:   Unmatched entry list.
        """
        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write("# Winxploit Potfile Import Results\n")
            fh.write(
                f"# Generated: {datetime.now(UTC).isoformat()}\n"
            )
            fh.write("#\n")
            fh.write(f"# Matched: {len(matched)}\n")
            fh.write(f"# Unmatched: {len(unmatched)}\n")
            fh.write("#\n")
            fh.write("# --- Matched Credentials ---\n")
            fh.write("# Format: domain\\username:password\n")
            fh.write("#\n")
            for entry in matched:
                domain = entry.get("domain", ".")
                username = entry.get("username", "unknown")
                password = entry.get("password", "")
                fh.write(f"{domain}\\{username}:{password}\n")

            if unmatched:
                fh.write("#\n")
                fh.write("# --- Unmatched Entries ---\n")
                fh.write("# Format: hash:password\n")
                fh.write("#\n")
                for entry in unmatched:
                    fh.write(f"{entry.get('raw_line', '')}\n")

    # -- Private helpers: utility --------------------------------------------

    @staticmethod
    def _count_lines(path: Path) -> int:
        """Count non-empty, non-comment lines in a file."""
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
        """Convert a byte count into a human-readable string."""
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if abs(size_bytes) < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0  # type: ignore[assignment]
        return f"{size_bytes:.1f} PB"
