"""
winxploit.modules.ad.sccm.enumerator - SCCM Infrastructure Enumeration
========================================================================

Enumerates SCCM/MECM infrastructure: site servers, management points,
distribution points, site codes, and client configuration.

Discovery methods:
    1. LDAP: Query CN=System Management,CN=System,DC=... for site servers
    2. LDAP: Query mSSMSSiteCode, mSSMSManagementPoint attributes
    3. DNS: SRV records _mssms_mp_<sitecode>._tcp.<domain>
    4. WMI: root\\ccm namespace on local machine (if SCCM client installed)
    5. Registry: HKLM\\SOFTWARE\\Microsoft\\SMS for client configuration

MITRE ATT&CK: T1018 (Remote System Discovery)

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
from winxploit.core.module_result import CheckResult, ModuleResult
from winxploit.utils.locale import sanitize_command_arg

_logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# LDAP filter constants
# ---------------------------------------------------------------------------

# Container where SCCM publishes site information in AD.
_SYSTEM_MANAGEMENT_DN = "CN=System Management,CN=System"

# Object class for SCCM site servers published in AD.
_SCCM_SITE_CLASS = "mSSMSSite"

# Object class for management points.
_SCCM_MP_CLASS = "mSSMSManagementPoint"

# Object class for roaming boundary groups.
_SCCM_ROAMING_CLASS = "mSSMSRoamingBoundaryRange"

# LDAP attributes to query for SCCM site objects.
_SITE_ATTRIBUTES = [
    "cn",
    "dNSHostName",
    "mSSMSSiteCode",
    "mSSMSVersion",
    "mSSMSDefaultMP",
    "mSSMSDeviceManagementPoint",
    "mSSMSCapabilities",
    "whenCreated",
    "whenChanged",
]

# LDAP attributes to query for management point objects.
_MP_ATTRIBUTES = [
    "cn",
    "dNSHostName",
    "mSSMSMPName",
    "mSSMSSiteCode",
    "mSSMSMPAddress",
    "mSSMSVersion",
]

# WMI namespace for SCCM client configuration.
_CCM_WMI_NAMESPACE = "root\\ccm"

# Registry paths for SCCM client.
_SMS_REG_PATH = r"HKLM\SOFTWARE\Microsoft\SMS"
_SMS_CLIENT_REG = r"HKLM\SOFTWARE\Microsoft\SMS\Client\Configuration\Client Properties"
_CCM_REG_PATH = r"HKLM\SOFTWARE\Microsoft\CCM"
_CCMSETUP_REG = r"HKLM\SOFTWARE\Microsoft\CCMSetup"


class SCCMEnumerator(BaseModule):
    """Enumerate SCCM/MECM infrastructure from Active Directory, DNS,
    WMI, and registry sources.

    Discovers site servers, management points, distribution points,
    site codes, client push status, and SMS provider locations to
    map the SCCM attack surface.

    Typical usage::

        use ad/sccm/enumerator
        set DOMAIN corp.local
        set USERNAME lowpriv
        set PASSWORD Summer2024!
        set DC_HOST 10.0.0.1
        set METHOD all
        run
    """

    # -- Module metadata ----------------------------------------------------

    name = "ad/sccm/enumerator"
    description = (
        "Enumerate SCCM/MECM infrastructure -- site servers, management "
        "points, distribution points, site codes, and client configuration"
    )
    authors = [
        "Chris Thompson (@_Mayyhem)",
        "Garrett Foster (@garrfoster)",
        "Hackchive Labs",
    ]
    references = [
        "https://github.com/garrettfoster13/sccmhunter",
        "https://posts.specterops.io/sccm-site-takeover-via-automatic-client-push-installation-f567ec80c5b1",
        "https://attack.mitre.org/techniques/T1018/",
    ]
    mitre_attack = ["T1018"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = [
        "LDAP queries to CN=System Management container",
        "DNS SRV record lookups for _mssms_mp_ records",
        "WMI queries to root\\ccm namespace (if local method used)",
        "Registry reads of HKLM\\SOFTWARE\\Microsoft\\SMS",
    ]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # -- Options ------------------------------------------------------------

    def _register_options(self) -> None:
        self.register_option(
            name="DOMAIN",
            description="Target Active Directory domain (e.g. corp.local)",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="USERNAME",
            description="Domain username for LDAP authentication",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="PASSWORD",
            description="Password for LDAP authentication",
            option_type=OptionType.STRING,
            required=False,
        )
        self.register_option(
            name="DC_HOST",
            description="Domain Controller IP or hostname",
            option_type=OptionType.ADDRESS,
            required=True,
        )
        self.register_option(
            name="METHOD",
            description="Discovery method: ldap, dns, wmi, or all",
            option_type=OptionType.ENUM,
            required=True,
            default="all",
            choices=["ldap", "dns", "wmi", "all"],
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify LDAP connectivity and domain membership.

        Performs a lightweight LDAP bind to the target DC to confirm
        that credentials are valid and the domain is reachable.
        """
        domain = sanitize_command_arg(self.get_option("DOMAIN"))
        dc_host = sanitize_command_arg(self.get_option("DC_HOST"))
        username = sanitize_command_arg(self.get_option("USERNAME"))
        password = self.get_option("PASSWORD")
        if password:
            sanitize_command_arg(password)

        # Build a PowerShell LDAP bind test command.
        domain_dn = _domain_to_dn(domain)
        ps_cmd = (
            f"$dc = '{dc_host}'; "
            f"$cred = New-Object System.Management.Automation.PSCredential("
            f"'{domain}\\{username}', "
            f"(ConvertTo-SecureString '{password}' -AsPlainText -Force)); "
            f"$ldap = New-Object System.DirectoryServices.DirectoryEntry("
            f"'LDAP://$dc/{domain_dn}', $cred.UserName, $cred.GetNetworkCredential().Password); "
            f"if ($ldap.distinguishedName) {{ Write-Output 'LDAP_BIND_OK' }} "
            f"else {{ Write-Output 'LDAP_BIND_FAIL' }}"
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_cmd}"'
            )
            output = result if isinstance(result, str) else result.stdout

            if "LDAP_BIND_OK" in output:
                return CheckResult.likely_vulnerable(
                    confidence=0.9,
                    details=(
                        f"LDAP bind to {dc_host} succeeded for {domain}\\{username}. "
                        "SCCM enumeration can proceed."
                    ),
                )

            return CheckResult(
                vulnerable=False,
                confidence=0.5,
                details=f"LDAP bind to {dc_host} failed or returned no data",
                requirements=["Valid domain credentials", "Network access to DC"],
            )

        except Exception as exc:
            return CheckResult(
                vulnerable=False,
                confidence=0.0,
                details=f"LDAP connectivity check failed: {exc}",
                requirements=[
                    "Active session to domain-joined host or direct LDAP access"
                ],
            )

    async def run(self, session: Any) -> ModuleResult:
        """Enumerate SCCM/MECM infrastructure using the selected method."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []

        domain = sanitize_command_arg(self.get_option("DOMAIN"))
        dc_host = sanitize_command_arg(self.get_option("DC_HOST"))
        username = sanitize_command_arg(self.get_option("USERNAME"))
        password = self.get_option("PASSWORD")
        if password:
            password = sanitize_command_arg(password)
        method = self.get_option("METHOD")

        output_lines.append("=" * 72)
        output_lines.append("  SCCM/MECM Infrastructure Enumeration")
        output_lines.append("=" * 72)
        output_lines.append("")
        output_lines.append(f"  Domain:     {domain}")
        output_lines.append(f"  DC:         {dc_host}")
        output_lines.append(f"  Username:   {domain}\\{username}")
        output_lines.append(f"  Method:     {method}")
        output_lines.append("")

        structured: dict[str, Any] = {
            "domain": domain,
            "dc_host": dc_host,
            "method": method,
            "site_servers": [],
            "management_points": [],
            "distribution_points": [],
            "site_codes": [],
            "client_push_enabled": None,
            "sms_providers": [],
            "client_info": {},
        }

        try:
            # ---------------------------------------------------------------
            # LDAP enumeration
            # ---------------------------------------------------------------
            if method in ("ldap", "all"):
                output_lines.append("[*] Phase 1: LDAP enumeration ...")
                output_lines.append("")
                await self._enumerate_ldap(
                    session, domain, dc_host, username, password or "",
                    output_lines, structured,
                )

            # ---------------------------------------------------------------
            # DNS enumeration
            # ---------------------------------------------------------------
            if method in ("dns", "all"):
                output_lines.append("[*] Phase 2: DNS enumeration ...")
                output_lines.append("")
                await self._enumerate_dns(
                    session, domain, output_lines, structured,
                )

            # ---------------------------------------------------------------
            # WMI / Registry enumeration (local SCCM client)
            # ---------------------------------------------------------------
            if method in ("wmi", "all"):
                output_lines.append("[*] Phase 3: WMI / Registry enumeration (local client) ...")
                output_lines.append("")
                await self._enumerate_wmi_registry(
                    session, output_lines, structured,
                )

            # ---------------------------------------------------------------
            # Summary
            # ---------------------------------------------------------------
            output_lines.append("")
            output_lines.append("=" * 72)
            output_lines.append("  SCCM ENUMERATION RESULTS")
            output_lines.append("=" * 72)
            output_lines.append(
                f"  Site servers found:       {len(structured['site_servers'])}"
            )
            output_lines.append(
                f"  Management points found:  {len(structured['management_points'])}"
            )
            output_lines.append(
                f"  Distribution points found:{len(structured['distribution_points'])}"
            )
            output_lines.append(
                f"  Site codes found:         {len(structured['site_codes'])}"
            )
            output_lines.append(
                f"  SMS providers found:      {len(structured['sms_providers'])}"
            )

            push_status = structured.get("client_push_enabled")
            if push_status is True:
                output_lines.append("  Client push:              ENABLED (attack surface!)")
            elif push_status is False:
                output_lines.append("  Client push:              Disabled")
            else:
                output_lines.append("  Client push:              Unknown")

            output_lines.append("")
            output_lines.append("  Next steps:")
            output_lines.append("    - ad/sccm/credential_extraction -- Extract NAA / task seq creds")
            output_lines.append("    - ad/sccm/client_push           -- Abuse client push for lateral movement")
            output_lines.append("    - ad/sccm/admin_abuse           -- Abuse admin access for code execution")
            output_lines.append("    - ad/sccm/site_takeover         -- Full hierarchy takeover")
            output_lines.append("=" * 72)

        except Exception as exc:
            _logger.error("SCCM enumeration failed: %s", exc)
            return ModuleResult.failure(
                error=f"SCCM enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1018"],
            next_recommended=[
                "ad/sccm/credential_extraction",
                "ad/sccm/client_push",
                "ad/sccm/admin_abuse",
                "ad/sccm/site_takeover",
            ],
            start_time=start_time,
            end_time=end_time,
        )

    # ======================================================================
    # LDAP enumeration
    # ======================================================================

    async def _enumerate_ldap(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Query Active Directory for SCCM site objects.

        Searches the ``CN=System Management`` container for objects with
        ``mSSMSSite`` and ``mSSMSManagementPoint`` object classes.
        """
        domain_dn = _domain_to_dn(domain)
        search_base = f"{_SYSTEM_MANAGEMENT_DN},{domain_dn}"

        # --- Query site servers ------------------------------------------------
        output_lines.append("  [*] Querying CN=System Management for SCCM site objects ...")

        site_filter = "(objectClass=mSSMSSite)"
        site_attrs = "cn,dNSHostName,mSSMSSiteCode,mSSMSVersion,mSSMSDefaultMP,whenCreated"
        ps_site = _build_ldap_search_ps(
            dc_host, domain, username, password,
            search_base, site_filter, site_attrs,
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_site}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            sites = _parse_ldap_results(raw)

            for site in sites:
                site_code = site.get("mSSMSSiteCode", "UNKNOWN")
                hostname = site.get("dNSHostName", site.get("cn", "unknown"))
                version = site.get("mSSMSVersion", "")
                default_mp = site.get("mSSMSDefaultMP", "")

                structured["site_servers"].append({
                    "hostname": hostname,
                    "site_code": site_code,
                    "version": version,
                    "default_mp": default_mp,
                })
                if site_code and site_code not in structured["site_codes"]:
                    structured["site_codes"].append(site_code)

                output_lines.append(
                    f"  [+] Site server: {hostname} (code={site_code}, ver={version})"
                )

            if not sites:
                output_lines.append(
                    "  [-] No SCCM site objects found in CN=System Management"
                )
        except Exception as exc:
            output_lines.append(f"  [!] LDAP site query error: {exc}")
            _logger.debug("LDAP site query failed: %s", exc, exc_info=True)

        # --- Query management points -------------------------------------------
        output_lines.append("  [*] Querying for SCCM management points ...")

        mp_filter = "(objectClass=mSSMSManagementPoint)"
        mp_attrs = "cn,dNSHostName,mSSMSMPName,mSSMSSiteCode,mSSMSMPAddress,mSSMSVersion"
        ps_mp = _build_ldap_search_ps(
            dc_host, domain, username, password,
            search_base, mp_filter, mp_attrs,
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_mp}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            mps = _parse_ldap_results(raw)

            for mp in mps:
                mp_name = mp.get("mSSMSMPName", mp.get("dNSHostName", mp.get("cn", "unknown")))
                mp_address = mp.get("mSSMSMPAddress", "")
                mp_site = mp.get("mSSMSSiteCode", "")

                # Determine protocol from address.
                protocol = "HTTPS" if "https" in mp_address.lower() else "HTTP"

                structured["management_points"].append({
                    "name": mp_name,
                    "address": mp_address,
                    "site_code": mp_site,
                    "protocol": protocol,
                })

                output_lines.append(
                    f"  [+] Management point: {mp_name} ({protocol}) site={mp_site}"
                )

            if not mps:
                output_lines.append("  [-] No management points found via LDAP")
        except Exception as exc:
            output_lines.append(f"  [!] LDAP MP query error: {exc}")
            _logger.debug("LDAP MP query failed: %s", exc, exc_info=True)

        # --- Query SMS provider ------------------------------------------------
        output_lines.append("  [*] Querying for SMS Provider locations ...")

        provider_filter = "(objectClass=mSSMSProviderLocation)"
        provider_attrs = "cn,dNSHostName,mSSMSSiteCode,mSSMSProviderName"
        ps_prov = _build_ldap_search_ps(
            dc_host, domain, username, password,
            search_base, provider_filter, provider_attrs,
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_prov}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            providers = _parse_ldap_results(raw)

            for prov in providers:
                prov_name = prov.get("dNSHostName", prov.get("cn", "unknown"))
                prov_site = prov.get("mSSMSSiteCode", "")

                structured["sms_providers"].append({
                    "hostname": prov_name,
                    "site_code": prov_site,
                })
                output_lines.append(
                    f"  [+] SMS Provider: {prov_name} (site={prov_site})"
                )

            if not providers:
                output_lines.append("  [-] No SMS Provider locations found via LDAP")
        except Exception as exc:
            output_lines.append(f"  [!] LDAP Provider query error: {exc}")
            _logger.debug("LDAP provider query failed: %s", exc, exc_info=True)

        # --- Check client push installation status -----------------------------
        output_lines.append("  [*] Checking client push installation status ...")
        await self._check_client_push_ldap(
            session, domain, dc_host, username, password,
            output_lines, structured,
        )

        output_lines.append("")

    async def _check_client_push_ldap(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Check if automatic site-wide client push is enabled via LDAP.

        Queries the ``SMS_SCI_Component`` class for the
        ``SMS_CLIENT_CONFIG_MANAGER`` component which indicates whether
        client push is enabled.
        """
        domain_dn = _domain_to_dn(domain)

        # Look for the client push settings in the SCCM site configuration.
        # This is typically stored as a property in AD or requires WMI to
        # the site server.  As an LDAP fallback, we check for the push
        # installation account registration.
        push_filter = "(objectClass=mSSMSClientPushInstallation)"
        ps_push = _build_ldap_search_ps(
            dc_host, domain, username, password,
            f"{_SYSTEM_MANAGEMENT_DN},{domain_dn}",
            push_filter,
            "cn,mSSMSFlags",
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_push}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            entries = _parse_ldap_results(raw)

            if entries:
                structured["client_push_enabled"] = True
                output_lines.append(
                    "  [+] Client push installation: ENABLED -- potential attack vector!"
                )
                output_lines.append(
                    "  [!] The site server may authenticate to targets via SMB (relayable)"
                )
            else:
                output_lines.append(
                    "  [-] Client push installation: not detected via LDAP"
                )
        except Exception as exc:
            output_lines.append(f"  [!] Client push check error: {exc}")
            _logger.debug("Client push check failed: %s", exc, exc_info=True)

    # ======================================================================
    # DNS enumeration
    # ======================================================================

    async def _enumerate_dns(
        self,
        session: Any,
        domain: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Discover SCCM management points via DNS SRV records.

        SCCM publishes SRV records in the format:
            ``_mssms_mp_<sitecode>._tcp.<domain>``

        Also queries for distribution point entries.
        """
        site_codes = structured.get("site_codes", [])

        # If no site codes from LDAP, try common default codes.
        if not site_codes:
            site_codes = ["SMS", "S01", "P01", "CAS"]
            output_lines.append(
                "  [*] No site codes from LDAP; trying common defaults: "
                f"{', '.join(site_codes)}"
            )

        for code in site_codes:
            safe_code = sanitize_command_arg(code)
            srv_name = f"_mssms_mp_{safe_code.lower()}._tcp.{domain}"

            output_lines.append(f"  [*] Querying SRV: {srv_name}")

            try:
                dns_cmd = f"nslookup -type=SRV {srv_name}"
                result = await session.execute(dns_cmd)
                raw = result if isinstance(result, str) else result.stdout

                # Also try Resolve-DnsName for more reliable parsing.
                ps_dns = (
                    f"Resolve-DnsName -Name '{srv_name}' -Type SRV "
                    f"-ErrorAction SilentlyContinue | "
                    f"ForEach-Object {{ Write-Output \"SRV:$($_.NameTarget):$($_.Port)\" }}"
                )
                result2 = await session.execute(
                    f'powershell.exe -NoProfile -NonInteractive -Command "{ps_dns}"'
                )
                raw2 = result2 if isinstance(result2, str) else result2.stdout

                dns_combined = raw + "\n" + raw2

                found_mp = False
                for line in dns_combined.splitlines():
                    line = line.strip()
                    if line.startswith("SRV:"):
                        parts = line.split(":")
                        if len(parts) >= 2:
                            target_host = parts[1]
                            port = parts[2] if len(parts) > 2 else "443"
                            structured["management_points"].append({
                                "name": target_host,
                                "address": f"https://{target_host}:{port}",
                                "site_code": code,
                                "protocol": "HTTPS" if port == "443" else "HTTP",
                                "source": "DNS",
                            })
                            output_lines.append(
                                f"  [+] DNS MP: {target_host}:{port} (site={code})"
                            )
                            found_mp = True
                    elif "svr hostname" in line.lower() or "target" in line.lower():
                        # nslookup format: "svr hostname = ..."
                        if "=" in line:
                            target_host = line.split("=")[-1].strip().rstrip(".")
                            if target_host:
                                structured["management_points"].append({
                                    "name": target_host,
                                    "address": f"https://{target_host}",
                                    "site_code": code,
                                    "protocol": "HTTPS",
                                    "source": "DNS",
                                })
                                output_lines.append(
                                    f"  [+] DNS MP: {target_host} (site={code})"
                                )
                                found_mp = True

                if not found_mp:
                    output_lines.append(
                        f"  [-] No SRV records found for site code {code}"
                    )

            except Exception as exc:
                output_lines.append(f"  [!] DNS query error for {code}: {exc}")
                _logger.debug("DNS query for %s failed: %s", code, exc, exc_info=True)

        # --- Query for distribution points via DNS ---
        output_lines.append("  [*] Querying for distribution point DNS entries ...")
        dp_srv = f"_mssms_dp._tcp.{domain}"
        try:
            ps_dp = (
                f"Resolve-DnsName -Name '{dp_srv}' -Type SRV "
                f"-ErrorAction SilentlyContinue | "
                f"ForEach-Object {{ Write-Output \"DP:$($_.NameTarget):$($_.Port)\" }}"
            )
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_dp}"'
            )
            raw = result if isinstance(result, str) else result.stdout

            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("DP:"):
                    parts = line.split(":")
                    if len(parts) >= 2:
                        dp_host = parts[1]
                        structured["distribution_points"].append({
                            "hostname": dp_host,
                            "source": "DNS",
                        })
                        output_lines.append(f"  [+] DNS DP: {dp_host}")

        except Exception as exc:
            output_lines.append(f"  [!] DNS DP query error: {exc}")
            _logger.debug("DNS DP query failed: %s", exc, exc_info=True)

        output_lines.append("")

    # ======================================================================
    # WMI / Registry enumeration (local client)
    # ======================================================================

    async def _enumerate_wmi_registry(
        self,
        session: Any,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Enumerate SCCM client configuration from local WMI and registry.

        Requires that the session target has the SCCM client installed.
        """
        client_info: dict[str, Any] = {}

        # --- Check if SCCM client is installed (WMI) ---------------------------
        output_lines.append("  [*] Checking for SCCM client via WMI namespace ...")

        try:
            ps_wmi_check = (
                "Get-WmiObject -Namespace 'root\\ccm' -Class SMS_Client "
                "-ErrorAction SilentlyContinue | "
                "ForEach-Object { Write-Output \"ClientVersion:$($_.ClientVersion)\" }"
            )
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_wmi_check}"'
            )
            raw = result if isinstance(result, str) else result.stdout

            if "ClientVersion:" in raw:
                version = raw.split("ClientVersion:")[-1].strip().split()[0]
                client_info["client_version"] = version
                output_lines.append(f"  [+] SCCM client installed: version {version}")
            else:
                output_lines.append("  [-] SCCM client not detected via WMI")
                # Try wmic fallback.
                wmic_cmd = (
                    'wmic /namespace:\\\\root\\ccm class SMS_Client get ClientVersion /value'
                )
                result = await session.execute(wmic_cmd)
                raw = result if isinstance(result, str) else result.stdout
                if "ClientVersion=" in raw:
                    version = raw.split("ClientVersion=")[-1].strip()
                    client_info["client_version"] = version
                    output_lines.append(
                        f"  [+] SCCM client installed (wmic): version {version}"
                    )

        except Exception as exc:
            output_lines.append(f"  [!] WMI client check error: {exc}")
            _logger.debug("WMI client check failed: %s", exc, exc_info=True)

        # --- Query assigned site code and MP from WMI --------------------------
        output_lines.append("  [*] Querying assigned site code and management point ...")

        try:
            ps_site_code = (
                "Get-WmiObject -Namespace 'root\\ccm' -Class SMS_Authority "
                "-ErrorAction SilentlyContinue | "
                "ForEach-Object { "
                "Write-Output \"Authority:$($_.Name)\"; "
                "Write-Output \"CurrentMP:$($_.CurrentManagementPoint)\" }"
            )
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_site_code}"'
            )
            raw = result if isinstance(result, str) else result.stdout

            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("Authority:"):
                    authority = line.split(":", 1)[1].strip()
                    # Authority format: SMS:<sitecode>
                    if authority.startswith("SMS:"):
                        sc = authority[4:]
                        client_info["assigned_site_code"] = sc
                        if sc not in structured["site_codes"]:
                            structured["site_codes"].append(sc)
                        output_lines.append(f"  [+] Assigned site code: {sc}")
                elif line.startswith("CurrentMP:"):
                    mp = line.split(":", 1)[1].strip()
                    client_info["current_mp"] = mp
                    output_lines.append(f"  [+] Current management point: {mp}")

        except Exception as exc:
            output_lines.append(f"  [!] WMI site code query error: {exc}")
            _logger.debug("WMI site code query failed: %s", exc, exc_info=True)

        # --- Query management point list from WMI ----------------------------
        output_lines.append("  [*] Querying cached management point list ...")

        try:
            ps_mp_list = (
                "Get-WmiObject -Namespace 'root\\ccm' "
                "-Class SMS_ActiveMPCandidate "
                "-ErrorAction SilentlyContinue | "
                "ForEach-Object { Write-Output \"MP:$($_.MP):$($_.Protocol)\" }"
            )
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_mp_list}"'
            )
            raw = result if isinstance(result, str) else result.stdout

            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("MP:"):
                    parts = line.split(":")
                    if len(parts) >= 2:
                        mp_host = parts[1]
                        mp_proto = parts[2] if len(parts) > 2 else "HTTPS"
                        output_lines.append(
                            f"  [+] Cached MP: {mp_host} ({mp_proto})"
                        )

        except Exception as exc:
            output_lines.append(f"  [!] WMI MP list query error: {exc}")

        # --- Registry enumeration ----------------------------------------------
        output_lines.append("  [*] Querying SCCM client registry keys ...")

        try:
            reg_cmd = f'reg query "{_SMS_REG_PATH}" /s 2>nul'
            result = await session.execute(reg_cmd)
            raw = result if isinstance(result, str) else result.stdout

            if raw.strip():
                output_lines.append("  [+] SCCM registry entries found")
                client_info["registry_present"] = True
            else:
                output_lines.append("  [-] No SCCM registry entries found")
                client_info["registry_present"] = False

        except Exception as exc:
            output_lines.append(f"  [!] Registry query error: {exc}")
            client_info["registry_present"] = False

        # --- Query CCMSetup registry for install path and log info ----
        try:
            reg_cmd2 = f'reg query "{_CCMSETUP_REG}" /v LastValidMP 2>nul'
            result = await session.execute(reg_cmd2)
            raw = result if isinstance(result, str) else result.stdout

            for line in raw.splitlines():
                line = line.strip()
                if "LastValidMP" in line and "REG_SZ" in line:
                    parts = line.split("REG_SZ")
                    if len(parts) > 1:
                        last_mp = parts[1].strip()
                        client_info["last_valid_mp"] = last_mp
                        output_lines.append(
                            f"  [+] Last valid MP (registry): {last_mp}"
                        )

        except Exception as exc:
            output_lines.append(f"  [!] CCMSetup registry error: {exc}")

        structured["client_info"] = client_info
        output_lines.append("")


# ---------------------------------------------------------------------------
# Module-level helper functions
# ---------------------------------------------------------------------------


def _domain_to_dn(domain: str) -> str:
    """Convert a dotted domain name to an LDAP distinguished name.

    Example: ``corp.local`` -> ``DC=corp,DC=local``
    """
    return ",".join(f"DC={part}" for part in domain.split("."))


def _build_ldap_search_ps(
    dc: str,
    domain: str,
    username: str,
    password: str,
    search_base: str,
    ldap_filter: str,
    attributes: str,
) -> str:
    """Build a PowerShell one-liner for LDAP search.

    Returns a command string that searches AD using
    ``System.DirectoryServices.DirectorySearcher`` and outputs results
    in a parseable ``KEY=VALUE`` format.
    """
    attr_list = ", ".join(f"'{a.strip()}'" for a in attributes.split(","))

    ps = (
        f"$entry = New-Object System.DirectoryServices.DirectoryEntry("
        f"'LDAP://{dc}/{search_base}', "
        f"'{domain}\\\\{username}', '{password}'); "
        f"$searcher = New-Object System.DirectoryServices.DirectorySearcher($entry); "
        f"$searcher.Filter = '{ldap_filter}'; "
        f"$searcher.SearchScope = 'Subtree'; "
        f"@({attr_list}) | ForEach-Object {{ $searcher.PropertiesToLoad.Add($_) | Out-Null }}; "
        f"$results = $searcher.FindAll(); "
        f"foreach ($r in $results) {{ "
        f"Write-Output '---ENTRY---'; "
        f"foreach ($p in $r.Properties.PropertyNames) {{ "
        f"Write-Output \"$p=$($r.Properties[$p][0])\" "
        f"}} }} "
    )
    return ps


def _parse_ldap_results(raw: str) -> list[dict[str, str]]:
    """Parse the ``---ENTRY---`` delimited output from our PS LDAP search.

    Returns a list of dictionaries, one per LDAP entry.
    """
    entries: list[dict[str, str]] = []
    current: dict[str, str] = {}

    for line in raw.splitlines():
        line = line.strip()
        if line == "---ENTRY---":
            if current:
                entries.append(current)
            current = {}
        elif "=" in line:
            key, _, value = line.partition("=")
            current[key.strip()] = value.strip()

    if current:
        entries.append(current)

    return entries
