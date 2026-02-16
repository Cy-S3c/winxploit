"""
winxploit.integrations.bloodhound.collector - BloodHound Collection Module
===========================================================================

A :class:`BaseModule` wrapper for the BloodHound data collection
workflow.  Provides the standard Winxploit module interface (``check``,
``run``, ``cleanup``) around the :class:`BloodHoundWrapper` so that
BloodHound enumeration can be launched from the module console.

**Mechanism**:

1. Authenticate to the target domain via LDAP/Kerberos.
2. Run BloodHound.py with the configured collection methods.
3. Parse the output JSON files.
4. Store structured data in the module result for downstream
   consumption by the query engine and path importer.

**OPSEC Considerations**:

- ``All`` collection generates significant LDAP/SAM-R/WMI traffic.
- ``DCOnly`` is quieter (LDAP only) but misses session/local admin data.
- ``Session`` enumeration touches each computer via NetSessionEnum.
- ``LocalAdmin`` enumeration queries SAM-R on each computer.
- Using ``--stealth`` mode limits enumeration to one host at a time.

**Prerequisites**:

- Valid domain credentials.
- Network access to the Domain Controller (LDAP port 389/636).
- For session/localadmin collection: network access to member computers.

MITRE ATT&CK:
    - T1087.002 (Account Discovery: Domain Account)
    - T1069.002 (Permission Groups Discovery: Domain Groups)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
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
    ArtifactAction,
    ArtifactType,
    CheckResult,
    ModuleResult,
)
from winxploit.integrations.bloodhound.wrapper import (
    VALID_COLLECTION_METHODS,
    BloodHoundWrapper,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_OUTPUT_DIR = "/tmp/wxp_bloodhound"


class BloodHoundCollector(BaseModule):
    """Module wrapper for BloodHound.py data collection.

    Provides the standard Winxploit module interface for running
    BloodHound enumeration against an Active Directory domain.

    Typical usage::

        use ad/bloodhound/collect
        set RHOST 10.0.0.1
        set DOMAIN corp.local
        set USERNAME jdoe
        set PASSWORD Summer2024!
        set COLLECTION_METHOD All
        run
    """

    # -- Module metadata ----------------------------------------------------

    name = "ad/bloodhound/collect"
    description = (
        "BloodHound data collection -- enumerate Active Directory objects, "
        "relationships, sessions, and ACLs via BloodHound.py"
    )
    authors = [
        "@_wald0 (BloodHound)",
        "@CptJesus (BloodHound)",
        "@harmj0y (BloodHound)",
        "Dirk-jan Mollema (BloodHound.py)",
        "Hackchive Labs",
    ]
    references = [
        "https://attack.mitre.org/techniques/T1087/002/",
        "https://attack.mitre.org/techniques/T1069/002/",
        "https://github.com/dirkjanm/BloodHound.py",
        "https://bloodhound.readthedocs.io/",
    ]
    mitre_attack = ["T1087.002", "T1069.002"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.MEDIUM
    opsec_artifacts = [
        "LDAP queries for AD objects and attributes",
        "NetSessionEnum (SMB) for session collection",
        "SAM-R queries for local admin collection",
        "Multiple connections to domain computers (non-DCOnly modes)",
    ]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # -- Internal state -----------------------------------------------------

    _wrapper: BloodHoundWrapper | None = None

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        self.register_option(
            name="RHOST",
            description="Target Domain Controller IP or hostname",
            option_type=OptionType.ADDRESS,
            required=True,
        )
        self.register_option(
            name="DOMAIN",
            description="Target Active Directory domain (e.g. corp.local)",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="USERNAME",
            description="Domain username for authentication",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="PASSWORD",
            description="Password for authentication",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="NTLM_HASH",
            description="NTLM hash for pass-the-hash (LM:NT or NT only)",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="COLLECTION_METHOD",
            description=(
                "BloodHound collection method(s), comma-separated "
                "(All, DCOnly, Session, Group, LocalAdmin, etc.)"
            ),
            option_type=OptionType.STRING,
            required=True,
            default="All",
        )
        self.register_option(
            name="OUTPUT_DIR",
            description="Directory for BloodHound output files",
            option_type=OptionType.PATH,
            required=True,
            default=_DEFAULT_OUTPUT_DIR,
        )
        self.register_option(
            name="STEALTH",
            description="Enable stealth collection (single-host queries)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )
        self.register_option(
            name="ZIP_OUTPUT",
            description="Create a ZIP archive of the output",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="NAME_SERVER",
            description="Custom DNS name server (optional)",
            option_type=OptionType.ADDRESS,
            required=False,
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify connectivity to the Domain Controller and credentials."""
        rhost = self.get_option("RHOST")
        domain = self.get_option("DOMAIN")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        ntlm_hash = self.get_option("NTLM_HASH")

        if not password and not ntlm_hash:
            return CheckResult(
                vulnerable=False,
                confidence=0.0,
                details="Either PASSWORD or NTLM_HASH must be set",
                requirements=["PASSWORD or NTLM_HASH"],
            )

        # Check LDAP port
        ldap_ok = await self._check_port(session, rhost, 389)
        if not ldap_ok:
            return CheckResult.not_vulnerable(
                details=f"LDAP port 389 not reachable on {rhost}",
            )

        # Check if BloodHound.py is available
        bh_available = await self._check_tool_available(session)
        if not bh_available:
            return CheckResult(
                vulnerable=True,
                confidence=0.5,
                details=(
                    f"LDAP is reachable on {rhost} but bloodhound-python "
                    "may not be installed (pip install bloodhound)"
                ),
                requirements=["bloodhound-python package"],
            )

        # Test LDAP bind
        bind_ok = await self._test_ldap_bind(
            session, rhost, domain, username, password, ntlm_hash,
        )

        if bind_ok:
            return CheckResult.likely_vulnerable(
                confidence=0.95,
                details=(
                    f"LDAP connectivity and authentication verified on {rhost}. "
                    f"BloodHound.py is available. Ready for collection."
                ),
            )

        return CheckResult(
            vulnerable=True,
            confidence=0.6,
            details=(
                f"LDAP port is open on {rhost} but bind test was inconclusive. "
                f"Collection may still work."
            ),
        )

    async def run(self, session: Any) -> ModuleResult:
        """Execute BloodHound data collection."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        artifacts: list[Artifact] = []

        rhost = self.get_option("RHOST")
        domain = self.get_option("DOMAIN")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        ntlm_hash = self.get_option("NTLM_HASH")
        collection_method = self.get_option("COLLECTION_METHOD")
        output_dir = self.get_option("OUTPUT_DIR")
        stealth = self.get_option("STEALTH")
        zip_output = self.get_option("ZIP_OUTPUT")
        name_server = self.get_option("NAME_SERVER")

        # Parse collection methods
        methods = [m.strip() for m in collection_method.split(",")]

        output_lines.append("=" * 72)
        output_lines.append("  BloodHound Data Collection")
        output_lines.append("=" * 72)
        output_lines.append("")
        output_lines.append(f"  Target DC:    {rhost}")
        output_lines.append(f"  Domain:       {domain}")
        output_lines.append(f"  Auth user:    {domain}\\{username}")
        output_lines.append(f"  Methods:      {', '.join(methods)}")
        output_lines.append(f"  Output dir:   {output_dir}")
        output_lines.append(f"  Stealth:      {'Yes' if stealth else 'No'}")
        output_lines.append("")

        if not password and not ntlm_hash:
            return ModuleResult.failure(
                error="Either PASSWORD or NTLM_HASH must be set",
                output="\n".join(output_lines),
            )

        # Validate methods
        for method in methods:
            if method not in VALID_COLLECTION_METHODS:
                return ModuleResult.failure(
                    error=(
                        f"Invalid collection method: {method}. "
                        f"Valid methods: {', '.join(sorted(VALID_COLLECTION_METHODS))}"
                    ),
                    output="\n".join(output_lines),
                )

        try:
            # ------------------------------------------------------------------
            # Step 1: Initialize wrapper and run collection
            # ------------------------------------------------------------------
            output_lines.append("[*] Step 1: Initializing BloodHound.py collection ...")

            wrapper = BloodHoundWrapper(output_dir=output_dir)
            self._wrapper = wrapper

            output_lines.append(f"[*] Running BloodHound.py with methods: {', '.join(methods)}")
            output_lines.append("[*] This may take several minutes depending on domain size ...")
            output_lines.append("")

            result = await wrapper.collect(
                domain=domain,
                username=username,
                password=password,
                ntlm_hash=ntlm_hash,
                dc_ip=rhost,
                methods=methods,
                output_dir=output_dir,
                session=session,
                zip_output=zip_output,
                name_server=name_server,
                stealth=stealth,
            )

            if not result.success:
                output_lines.append(f"[-] Collection failed: {result.error}")
                return ModuleResult.failure(
                    error=f"BloodHound collection failed: {result.error}",
                    output="\n".join(output_lines),
                )

            output_lines.append(
                f"[+] Collection completed in {result.duration:.1f} seconds"
            )
            output_lines.append(
                f"[+] Output files: {len(result.output_files)}"
            )
            output_lines.append("")

            # Record output files as artifacts
            for filepath in result.output_files:
                artifacts.append(Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=filepath,
                    action=ArtifactAction.CREATED,
                    description="BloodHound JSON data file",
                ))

            if result.zip_path:
                artifacts.append(Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=result.zip_path,
                    action=ArtifactAction.CREATED,
                    description="BloodHound ZIP archive",
                ))

            # ------------------------------------------------------------------
            # Step 2: Parse collected data
            # ------------------------------------------------------------------
            output_lines.append("[*] Step 2: Parsing collected data ...")

            data = wrapper.parse_output(output_dir)
            stats = data.get_statistics()

            output_lines.append("[+] Collection statistics:")
            output_lines.append(f"    Computers:  {stats.get('computers', 0)}")
            output_lines.append(f"    Users:      {stats.get('users', 0)}")
            output_lines.append(f"    Groups:     {stats.get('groups', 0)}")
            output_lines.append(f"    Domains:    {stats.get('domains', 0)}")
            output_lines.append(f"    GPOs:       {stats.get('gpos', 0)}")
            output_lines.append(f"    OUs:        {stats.get('ous', 0)}")
            output_lines.append(f"    Containers: {stats.get('containers', 0)}")
            output_lines.append(f"    Total:      {stats.get('total', 0)}")
            output_lines.append("")

            # ------------------------------------------------------------------
            # Step 3: Quick analysis
            # ------------------------------------------------------------------
            output_lines.append("[*] Step 3: Quick analysis ...")

            da_members = wrapper.get_domain_admins(data)
            kerberoastable = wrapper.get_kerberoastable_users(data)
            unconstrained = wrapper.get_unconstrained_delegation(data)
            asrep = wrapper.get_asrep_roastable(data)

            output_lines.append(f"    Domain Admins:          {len(da_members)}")
            output_lines.append(f"    Kerberoastable users:   {len(kerberoastable)}")
            output_lines.append(f"    Unconstrained deleg.:   {len(unconstrained)}")
            output_lines.append(f"    AS-REP roastable:       {len(asrep)}")
            output_lines.append("")

            # ------------------------------------------------------------------
            # Summary
            # ------------------------------------------------------------------
            output_lines.append("=" * 72)
            output_lines.append("  BLOODHOUND COLLECTION RESULTS")
            output_lines.append("=" * 72)
            output_lines.append(f"  Domain:       {domain}")
            output_lines.append(f"  Duration:     {result.duration:.1f}s")
            output_lines.append(f"  Total objects: {stats.get('total', 0)}")
            output_lines.append(f"  Output:        {output_dir}")
            output_lines.append("")
            output_lines.append("  Next steps:")
            output_lines.append(
                "    - Import into BloodHound UI for visual analysis"
            )
            output_lines.append(
                "    - Use query engine for automated path finding"
            )
            output_lines.append(
                "    - Import attack paths into Winxploit attack graph"
            )
            output_lines.append("=" * 72)

        except Exception as exc:
            return ModuleResult.failure(
                error=f"BloodHound collection failed: {exc}",
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data={
                "domain": domain,
                "dc": rhost,
                "collection_methods": methods,
                "duration_seconds": result.duration,
                "statistics": stats,
                "output_dir": output_dir,
                "output_files": result.output_files,
                "domain_admins": len(da_members),
                "kerberoastable": len(kerberoastable),
                "unconstrained_delegation": len(unconstrained),
                "asrep_roastable": len(asrep),
            },
            artifacts_created=artifacts,
            mitre_techniques_used=["T1087.002", "T1069.002"],
            next_recommended=[
                "credential/kerberos/kerberoast",
                "credential/kerberos/asreproast",
                "ad/delegation",
                "ad/acl_abuse",
            ],
            start_time=start_time,
            end_time=end_time,
        )

    # ======================================================================
    # Internal helpers
    # ======================================================================

    async def _exec(self, session: Any, command: str) -> tuple[str, str, int]:
        """Execute a command and return ``(stdout, stderr, return_code)``."""
        result = await session.execute(command)
        if hasattr(result, "stdout"):
            return (
                result.stdout or "",
                getattr(result, "stderr", "") or "",
                getattr(result, "return_code", 0),
            )
        return (str(result) if result else "", "", 0)

    async def _check_port(self, session: Any, host: str, port: int) -> bool:
        """Return ``True`` if *host*:*port* is reachable."""
        try:
            stdout, _, rc = await self._exec(
                session,
                f"powershell -NoProfile -Command "
                f"\"(Test-NetConnection -ComputerName {host} -Port {port} "
                f"-WarningAction SilentlyContinue).TcpTestSucceeded\"",
            )
            return rc == 0 and stdout.strip().lower() == "true"
        except Exception:
            return False

    async def _check_tool_available(self, session: Any) -> bool:
        """Check if bloodhound-python is installed."""
        try:
            stdout, _, rc = await self._exec(
                session, "bloodhound-python --help 2>/dev/null || python3 -m bloodhound --help 2>/dev/null",
            )
            return rc == 0 or "usage" in stdout.lower()
        except Exception:
            return False

    async def _test_ldap_bind(
        self,
        session: Any,
        rhost: str,
        domain: str,
        username: str,
        password: str | None,
        ntlm_hash: str | None,
    ) -> bool:
        """Test LDAP bind to verify credentials."""
        if not password:
            return True  # Skip bind test for hash-based auth

        cmd = (
            f"python3 -c \""
            f"import ldap3; "
            f"s = ldap3.Server('{rhost}', port=389, get_info=ldap3.ALL); "
            f"c = ldap3.Connection(s, user='{domain}\\\\{username}', "
            f"password='{password}', auto_bind=True); "
            f"print('BIND_OK'); c.unbind()\""
        )
        try:
            stdout, _, rc = await self._exec(session, cmd)
            return "BIND_OK" in stdout
        except Exception:
            return False
