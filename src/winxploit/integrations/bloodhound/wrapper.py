"""
winxploit.integrations.bloodhound.wrapper - BloodHound.py Data Collection Wrapper
===================================================================================

Provides a Python wrapper around the BloodHound.py data collection tool
for automated Active Directory enumeration and data ingestion.

The :class:`BloodHoundWrapper` class manages the full lifecycle of
BloodHound data collection:

1. Configure and execute BloodHound.py with the specified collection
   methods (All, DCOnly, Session, Group, LocalAdmin, etc.).
2. Parse the resulting JSON output files.
3. Export structured data for import into the BloodHound UI / Neo4j
   database.

**Supported Collection Methods**:

- ``All`` -- All collection methods (default).
- ``DCOnly`` -- Only methods that query the DC (LDAP-based).
- ``Session`` -- NetSession enumeration.
- ``Group`` -- Group membership enumeration.
- ``LocalAdmin`` -- Local admin enumeration via SAM-R.
- ``RDP`` -- Remote Desktop Users enumeration.
- ``DCOM`` -- DCOM Users enumeration.
- ``PSRemote`` -- PS Remote Management Users.
- ``ObjectProps`` -- Object properties collection.
- ``ACL`` -- ACL enumeration.
- ``Trusts`` -- Domain trust enumeration.
- ``Container`` -- OU and Container enumeration.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Valid BloodHound.py collection methods
VALID_COLLECTION_METHODS = frozenset({
    "All",
    "DCOnly",
    "Session",
    "Group",
    "LocalAdmin",
    "RDP",
    "DCOM",
    "PSRemote",
    "ObjectProps",
    "ACL",
    "Trusts",
    "Container",
    "LoggedOn",
    "Default",
})

# BloodHound JSON file types
_BH_FILE_TYPES = frozenset({
    "computers",
    "users",
    "groups",
    "domains",
    "gpos",
    "ous",
    "containers",
})

# Default output directory
_DEFAULT_OUTPUT_DIR = "/tmp/wxp_bloodhound"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class CollectionConfig:
    """Configuration for a BloodHound data collection run.

    Attributes:
        domain:       Target Active Directory domain.
        username:     Domain username for authentication.
        password:     Password for authentication (optional).
        ntlm_hash:   NTLM hash for authentication (optional).
        dc_ip:        Domain Controller IP address.
        methods:      Collection methods to use.
        output_dir:   Directory for output JSON files.
        zip_output:   Whether to create a ZIP archive of results.
        name_server:  Custom DNS name server (optional).
        exclude_dcs:  Exclude Domain Controllers from enumeration.
        stealth:      Enable stealth collection (single-host queries).
    """

    domain: str = ""
    username: str = ""
    password: str | None = None
    ntlm_hash: str | None = None
    dc_ip: str = ""
    methods: list[str] = field(default_factory=lambda: ["All"])
    output_dir: str = _DEFAULT_OUTPUT_DIR
    zip_output: bool = True
    name_server: str | None = None
    exclude_dcs: bool = False
    stealth: bool = False


@dataclass
class CollectionResult:
    """Result of a BloodHound data collection run.

    Attributes:
        success:     Whether collection succeeded.
        output_dir:  Directory containing output files.
        output_files: List of generated JSON file paths.
        zip_path:    Path to ZIP archive (if created).
        duration:    Collection duration in seconds.
        statistics:  Counts of collected objects by type.
        raw_output:  Raw stdout from BloodHound.py.
        error:       Error message if collection failed.
    """

    success: bool = False
    output_dir: str = ""
    output_files: list[str] = field(default_factory=list)
    zip_path: str = ""
    duration: float = 0.0
    statistics: dict[str, int] = field(default_factory=dict)
    raw_output: str = ""
    error: str = ""


@dataclass
class BloodHoundData:
    """Parsed BloodHound data from JSON files.

    Attributes:
        computers:  List of computer objects.
        users:      List of user objects.
        groups:     List of group objects.
        domains:    List of domain objects.
        gpos:       List of GPO objects.
        ous:        List of OU objects.
        containers: List of container objects.
        meta:       Collection metadata.
    """

    computers: list[dict[str, Any]] = field(default_factory=list)
    users: list[dict[str, Any]] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)
    domains: list[dict[str, Any]] = field(default_factory=list)
    gpos: list[dict[str, Any]] = field(default_factory=list)
    ous: list[dict[str, Any]] = field(default_factory=list)
    containers: list[dict[str, Any]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def total_objects(self) -> int:
        """Total number of objects across all categories."""
        return (
            len(self.computers)
            + len(self.users)
            + len(self.groups)
            + len(self.domains)
            + len(self.gpos)
            + len(self.ous)
            + len(self.containers)
        )

    def get_statistics(self) -> dict[str, int]:
        """Return object count statistics."""
        return {
            "computers": len(self.computers),
            "users": len(self.users),
            "groups": len(self.groups),
            "domains": len(self.domains),
            "gpos": len(self.gpos),
            "ous": len(self.ous),
            "containers": len(self.containers),
            "total": self.total_objects,
        }


# ---------------------------------------------------------------------------
# BloodHoundWrapper
# ---------------------------------------------------------------------------


class BloodHoundWrapper:
    """Wrapper for BloodHound.py data collection and parsing.

    This class manages the lifecycle of BloodHound data collection runs,
    including command construction, execution, output parsing, and JSON
    export.

    Example::

        wrapper = BloodHoundWrapper()
        result = await wrapper.collect(
            domain="corp.local",
            username="jdoe",
            password="Summer2024!",
            dc_ip="10.0.0.1",
            methods=["All"],
        )
        if result.success:
            data = wrapper.parse_output(result.output_dir)
            stats = data.get_statistics()
    """

    def __init__(self, output_dir: str = _DEFAULT_OUTPUT_DIR) -> None:
        self._output_dir = output_dir
        self._last_result: CollectionResult | None = None
        self._parsed_data: BloodHoundData | None = None

    # -- Properties ----------------------------------------------------------

    @property
    def last_result(self) -> CollectionResult | None:
        """The result of the most recent collection run."""
        return self._last_result

    @property
    def parsed_data(self) -> BloodHoundData | None:
        """Parsed BloodHound data from the most recent collection."""
        return self._parsed_data

    # -- Collection ----------------------------------------------------------

    async def collect(
        self,
        domain: str,
        username: str,
        password: str | None = None,
        ntlm_hash: str | None = None,
        dc_ip: str = "",
        methods: list[str] | None = None,
        output_dir: str | None = None,
        session: Any = None,
        **kwargs: Any,
    ) -> CollectionResult:
        """Run BloodHound.py data collection.

        Args:
            domain:     Target Active Directory domain.
            username:   Domain username for authentication.
            password:   Password for authentication.
            ntlm_hash:  NTLM hash for pass-the-hash.
            dc_ip:      Domain Controller IP address.
            methods:    Collection methods (default: ["All"]).
            output_dir: Output directory (default: /tmp/wxp_bloodhound).
            session:    Session object for command execution.
            **kwargs:   Additional configuration options.

        Returns:
            A :class:`CollectionResult` with the outcome.
        """
        config = CollectionConfig(
            domain=domain,
            username=username,
            password=password,
            ntlm_hash=ntlm_hash,
            dc_ip=dc_ip,
            methods=methods or ["All"],
            output_dir=output_dir or self._output_dir,
            zip_output=kwargs.get("zip_output", True),
            name_server=kwargs.get("name_server"),
            exclude_dcs=kwargs.get("exclude_dcs", False),
            stealth=kwargs.get("stealth", False),
        )

        # Validate methods
        for method in config.methods:
            if method not in VALID_COLLECTION_METHODS:
                return CollectionResult(
                    success=False,
                    error=f"Invalid collection method: {method}",
                )

        # Validate credentials
        if not config.password and not config.ntlm_hash:
            return CollectionResult(
                success=False,
                error="Either password or NTLM hash must be provided",
            )

        # Build command
        cmd = self._build_command(config)
        logger.info("BloodHound collection command: %s", self._redact_command(cmd))

        start_time = datetime.now(UTC)

        # Execute
        if session:
            result = await self._execute_via_session(session, cmd, config)
        else:
            result = await self._execute_local(cmd, config)

        end_time = datetime.now(UTC)
        result.duration = (end_time - start_time).total_seconds()

        # Parse output files to get statistics
        if result.success:
            result.output_files = self._find_output_files(result.output_dir)
            result.statistics = self._count_objects(result.output_files)

        self._last_result = result
        return result

    def parse_output(self, output_dir: str | None = None) -> BloodHoundData:
        """Parse BloodHound JSON output files into structured data.

        Args:
            output_dir: Directory containing BloodHound JSON files.
                        Defaults to the last collection's output directory.

        Returns:
            A :class:`BloodHoundData` containing all parsed objects.
        """
        target_dir = output_dir or (
            self._last_result.output_dir if self._last_result else self._output_dir
        )

        data = BloodHoundData()
        json_files = self._find_output_files(target_dir)

        for filepath in json_files:
            filename = os.path.basename(filepath).lower()
            try:
                with open(filepath, encoding="utf-8") as fh:
                    content = json.load(fh)

                # BloodHound JSON format: {"data": [...], "meta": {...}}
                objects = content.get("data", content) if isinstance(content, dict) else content
                meta = content.get("meta", {}) if isinstance(content, dict) else {}

                if isinstance(objects, list):
                    if "computers" in filename:
                        data.computers.extend(objects)
                    elif "users" in filename:
                        data.users.extend(objects)
                    elif "groups" in filename:
                        data.groups.extend(objects)
                    elif "domains" in filename:
                        data.domains.extend(objects)
                    elif "gpos" in filename:
                        data.gpos.extend(objects)
                    elif "ous" in filename:
                        data.ous.extend(objects)
                    elif "containers" in filename:
                        data.containers.extend(objects)

                if meta:
                    data.meta.update(meta)

            except (json.JSONDecodeError, OSError) as exc:
                logger.warning("Failed to parse %s: %s", filepath, exc)

        self._parsed_data = data
        logger.info(
            "Parsed BloodHound data: %d total objects",
            data.total_objects,
        )
        return data

    def export_json(
        self,
        output_path: str,
        data: BloodHoundData | None = None,
    ) -> bool:
        """Export parsed BloodHound data to a single JSON file.

        Args:
            output_path: Path for the output JSON file.
            data:        Data to export (defaults to most recent parse).

        Returns:
            ``True`` if export succeeded.
        """
        target_data = data or self._parsed_data
        if target_data is None:
            logger.error("No parsed data available for export")
            return False

        export = {
            "computers": target_data.computers,
            "users": target_data.users,
            "groups": target_data.groups,
            "domains": target_data.domains,
            "gpos": target_data.gpos,
            "ous": target_data.ous,
            "containers": target_data.containers,
            "meta": target_data.meta,
            "statistics": target_data.get_statistics(),
            "exported_at": datetime.now(UTC).isoformat(),
        }

        try:
            with open(output_path, "w", encoding="utf-8") as fh:
                json.dump(export, fh, indent=2, default=str)
            logger.info("Exported BloodHound data to %s", output_path)
            return True
        except OSError as exc:
            logger.error("Export failed: %s", exc)
            return False

    # -- Query helpers -------------------------------------------------------

    def get_domain_admins(self, data: BloodHoundData | None = None) -> list[dict[str, Any]]:
        """Extract Domain Admin group members from parsed data."""
        target_data = data or self._parsed_data
        if not target_data:
            return []

        da_members: list[dict[str, Any]] = []
        for group in target_data.groups:
            props = group.get("Properties", group.get("properties", {}))
            name = props.get("name", "").upper()
            if "DOMAIN ADMINS" in name:
                members = group.get("Members", group.get("members", []))
                da_members.extend(members)
                break

        return da_members

    def get_kerberoastable_users(
        self, data: BloodHoundData | None = None,
    ) -> list[dict[str, Any]]:
        """Extract users with SPNs set (Kerberoastable) from parsed data."""
        target_data = data or self._parsed_data
        if not target_data:
            return []

        kerberoastable: list[dict[str, Any]] = []
        for user in target_data.users:
            props = user.get("Properties", user.get("properties", {}))
            if props.get("hasspn", False):
                kerberoastable.append(user)

        return kerberoastable

    def get_unconstrained_delegation(
        self, data: BloodHoundData | None = None,
    ) -> list[dict[str, Any]]:
        """Extract computers with unconstrained delegation."""
        target_data = data or self._parsed_data
        if not target_data:
            return []

        unconstrained: list[dict[str, Any]] = []
        for computer in target_data.computers:
            props = computer.get("Properties", computer.get("properties", {}))
            if props.get("unconstraineddelegation", False):
                unconstrained.append(computer)

        return unconstrained

    def get_asrep_roastable(
        self, data: BloodHoundData | None = None,
    ) -> list[dict[str, Any]]:
        """Extract users that don't require pre-authentication (AS-REP roastable)."""
        target_data = data or self._parsed_data
        if not target_data:
            return []

        asrep: list[dict[str, Any]] = []
        for user in target_data.users:
            props = user.get("Properties", user.get("properties", {}))
            if props.get("dontreqpreauth", False):
                asrep.append(user)

        return asrep

    # -- Internal: command building ------------------------------------------

    def _build_command(self, config: CollectionConfig) -> str:
        """Build the BloodHound.py command string."""
        parts = ["bloodhound-python"]

        # Authentication
        parts.extend(["-u", config.username])
        if config.password:
            parts.extend(["-p", config.password])
        if config.ntlm_hash:
            parts.extend(["--hashes", self._normalize_ntlm_hash(config.ntlm_hash)])

        # Domain
        parts.extend(["-d", config.domain])

        # DC IP
        if config.dc_ip:
            parts.extend(["-dc", config.dc_ip, "-ns", config.dc_ip])

        # Name server
        if config.name_server:
            parts.extend(["-ns", config.name_server])

        # Collection methods
        methods_str = ",".join(config.methods)
        parts.extend(["-c", methods_str])

        # Output directory
        parts.extend(["-o", config.output_dir])

        # Optional flags
        if config.zip_output:
            parts.append("--zip")
        if config.stealth:
            parts.append("--stealth")
        if config.exclude_dcs:
            parts.append("--exclude-dcs")

        return " ".join(parts)

    @staticmethod
    def _redact_command(cmd: str) -> str:
        """Redact credentials from the command string for logging."""
        return re.sub(r'-p\s+\S+', '-p ***', cmd)

    # -- Internal: execution -------------------------------------------------

    async def _execute_via_session(
        self,
        session: Any,
        cmd: str,
        config: CollectionConfig,
    ) -> CollectionResult:
        """Execute BloodHound.py via a session object."""
        # Ensure output directory exists
        mkdir_cmd = f"mkdir -p '{config.output_dir}'"
        await session.execute(mkdir_cmd)

        try:
            result = await session.execute(cmd)

            if hasattr(result, "stdout"):
                stdout = result.stdout or ""
                stderr = getattr(result, "stderr", "") or ""
                rc = getattr(result, "return_code", 0)
            else:
                stdout = str(result) if result else ""
                stderr = ""
                rc = 0

            success = rc == 0 or "done" in stdout.lower()

            return CollectionResult(
                success=success,
                output_dir=config.output_dir,
                raw_output=stdout,
                error=stderr if not success else "",
            )

        except Exception as exc:
            return CollectionResult(
                success=False,
                error=f"Execution failed: {exc}",
            )

    async def _execute_local(
        self,
        cmd: str,
        config: CollectionConfig,
    ) -> CollectionResult:
        """Execute BloodHound.py locally (for operator-side collection)."""
        import asyncio

        os.makedirs(config.output_dir, exist_ok=True)

        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await proc.communicate()
            stdout = stdout_bytes.decode("utf-8", errors="replace")
            stderr = stderr_bytes.decode("utf-8", errors="replace")
            rc = proc.returncode or 0

            success = rc == 0 or "done" in stdout.lower()

            return CollectionResult(
                success=success,
                output_dir=config.output_dir,
                raw_output=stdout,
                error=stderr if not success else "",
            )

        except Exception as exc:
            return CollectionResult(
                success=False,
                error=f"Local execution failed: {exc}",
            )

    # -- Internal: file handling ---------------------------------------------

    @staticmethod
    def _find_output_files(output_dir: str) -> list[str]:
        """Find all BloodHound JSON files in the output directory."""
        if not os.path.isdir(output_dir):
            return []

        json_files: list[str] = []
        for filename in os.listdir(output_dir):
            if filename.endswith(".json"):
                json_files.append(os.path.join(output_dir, filename))

        return sorted(json_files)

    @staticmethod
    def _count_objects(json_files: list[str]) -> dict[str, int]:
        """Count objects in BloodHound JSON files."""
        counts: dict[str, int] = {}
        for filepath in json_files:
            filename = os.path.basename(filepath).lower()
            try:
                with open(filepath, encoding="utf-8") as fh:
                    content = json.load(fh)
                    data = content.get("data", []) if isinstance(content, dict) else content
                    if isinstance(data, list):
                        # Determine type from filename
                        for ftype in _BH_FILE_TYPES:
                            if ftype in filename:
                                counts[ftype] = counts.get(ftype, 0) + len(data)
                                break
            except (json.JSONDecodeError, OSError):
                pass

        counts["total"] = sum(counts.values())
        return counts

    @staticmethod
    def _normalize_ntlm_hash(ntlm_hash: str) -> str:
        """Ensure the NTLM hash is in ``LM:NT`` format."""
        if ":" in ntlm_hash:
            return ntlm_hash
        if len(ntlm_hash) == 32:
            return f"aad3b435b51404eeaad3b435b51404ee:{ntlm_hash}"
        return ntlm_hash
