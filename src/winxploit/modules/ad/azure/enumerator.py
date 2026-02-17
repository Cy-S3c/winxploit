"""
winxploit.modules.ad.azure.enumerator - Azure AD Enumeration
==============================================================

Enumerates Azure AD / Entra ID configuration in hybrid environments:

1. Azure AD Connect: Detect sync server, extract config
2. Seamless SSO: Find AZUREADSSOACC$ computer account
3. PRT status: Check if machine has Primary Refresh Tokens
4. Tenant info: Extract tenant ID, domain info from public endpoints
5. Conditional Access: Enumerate policies (requires Graph API access)

MITRE ATT&CK: T1087.004 (Account Discovery: Cloud Account)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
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

# Service connection point for Azure AD Connect.
_AADC_SCP_FILTER = (
    "(objectClass=serviceConnectionPoint)"
    "(keywords=azureADName)"
)

# Azure AD Connect description patterns.
_AADC_DESCRIPTION_FILTER = "(description=*Azure AD Connect*)"

# AZUREADSSOACC$ computer account (Seamless SSO).
_SEAMLESS_SSO_FILTER = "(samAccountName=AZUREADSSOACC$)"

# MSOL_ sync account pattern.
_MSOL_ACCOUNT_FILTER = "(samAccountName=MSOL_*)"

# LDAP attributes for AAD Connect SCP.
_SCP_ATTRIBUTES = [
    "cn",
    "keywords",
    "serviceBindingInformation",
    "distinguishedName",
    "whenCreated",
]

# LDAP attributes for AZUREADSSOACC$.
_SSO_ATTRIBUTES = [
    "cn",
    "samAccountName",
    "dNSHostName",
    "operatingSystem",
    "whenCreated",
    "whenChanged",
    "pwdLastSet",
    "servicePrincipalName",
]

# LDAP attributes for sync account.
_SYNC_ACCOUNT_ATTRIBUTES = [
    "cn",
    "samAccountName",
    "description",
    "whenCreated",
    "memberOf",
    "userAccountControl",
]

# OpenID configuration URL template.
_OIDC_CONFIG_URL = (
    "https://login.microsoftonline.com/{domain}/"
    ".well-known/openid-configuration"
)

# Tenant discovery URL template.
_TENANT_DISCOVERY_URL = (
    "https://login.microsoftonline.com/{domain}/v2.0/"
    ".well-known/openid-configuration"
)

# Azure AD Connect services to check.
_AADC_SERVICES = [
    "ADSync",
    "AzureADConnectHealthSyncMonitor",
    "AzureADConnectAgentUpdater",
]

# dsregcmd fields of interest.
_DSREGCMD_FIELDS = [
    "AzureAdJoined",
    "DomainJoined",
    "WorkplaceJoined",
    "TenantName",
    "TenantId",
    "DeviceId",
    "AzureAdPrt",
    "AzureAdPrtUpdateTime",
    "AzureAdPrtAuthority",
]


class AzureADEnumerator(BaseModule):
    """Enumerate Azure AD / Entra ID configuration in hybrid AD environments.

    Discovers Azure AD Connect servers, Seamless SSO accounts, sync
    accounts, tenant information, PRT status, and authentication
    method (PHS / PTA / Federation).

    Typical usage::

        use ad/azure/enumerator
        set DOMAIN corp.local
        set SESSION 1
        run
    """

    # -- Module metadata ----------------------------------------------------

    name = "ad/azure/enumerator"
    description = (
        "Enumerate Azure AD / Entra ID hybrid configuration -- "
        "AAD Connect, Seamless SSO, PRT status, tenant info, sync method"
    )
    authors = [
        "Dr. Nestori Syynimaa (@DrAzureAD)",
        "Dirk-jan Mollema (@_dirkjan)",
        "Hackchive Labs",
    ]
    references = [
        "https://aadinternals.com/",
        "https://dirkjanm.io/abusing-azure-ad-sso-with-the-primary-refresh-token/",
        "https://attack.mitre.org/techniques/T1087/004/",
        "https://learn.microsoft.com/en-us/entra/identity/hybrid/",
    ]
    mitre_attack = ["T1087.004"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = [
        "LDAP queries for Azure AD Connect objects",
        "LDAP queries for AZUREADSSOACC$ and MSOL_ accounts",
        "HTTPS requests to login.microsoftonline.com (public API)",
        "dsregcmd /status execution on target host",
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
            name="SESSION",
            description="Session ID for on-prem checks (dsregcmd, registry)",
            option_type=OptionType.INTEGER,
            required=False,
        )
        self.register_option(
            name="TENANT_ID",
            description="Azure AD tenant ID (auto-detected if omitted)",
            option_type=OptionType.STRING,
            required=False,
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

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify hybrid AD environment by checking for Azure AD Connect
        objects and the AZUREADSSOACC$ computer account.
        """
        domain = sanitize_command_arg(self.get_option("DOMAIN"))
        dc_host = sanitize_command_arg(self.get_option("DC_HOST"))
        username = sanitize_command_arg(self.get_option("USERNAME"))
        password = self.get_option("PASSWORD")
        if password:
            sanitize_command_arg(password)

        domain_dn = _domain_to_dn(domain)
        indicators: list[str] = []

        # Check for AZUREADSSOACC$ (Seamless SSO indicator).
        ps_sso = _build_ldap_search_ps(
            dc_host, domain, username, password or "",
            domain_dn, _SEAMLESS_SSO_FILTER,
            "cn,samAccountName",
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_sso}"'
            )
            output = result if isinstance(result, str) else result.stdout
            if "AZUREADSSOACC" in output.upper():
                indicators.append("AZUREADSSOACC$ account found (Seamless SSO)")
        except Exception as exc:
            _logger.debug("SSO check failed: %s", exc)

        # Check for Azure AD Connect SCP.
        scp_base = f"CN=62a0ff2e-97b9-4513-943f-0d221bd30080,CN=Device Registration Configuration,CN=Services,CN=Configuration,{domain_dn}"
        ps_scp = _build_ldap_search_ps(
            dc_host, domain, username, password or "",
            scp_base, "(objectClass=serviceConnectionPoint)",
            "cn,keywords",
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_scp}"'
            )
            output = result if isinstance(result, str) else result.stdout
            if "azureADName" in output.lower() or "azureadid" in output.lower():
                indicators.append("Azure AD Connect SCP found")
        except Exception as exc:
            _logger.debug("SCP check failed: %s", exc)

        # Check for MSOL_ sync accounts.
        ps_msol = _build_ldap_search_ps(
            dc_host, domain, username, password or "",
            domain_dn, _MSOL_ACCOUNT_FILTER,
            "cn,samAccountName",
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_msol}"'
            )
            output = result if isinstance(result, str) else result.stdout
            entries = _parse_ldap_results(output)
            if entries:
                indicators.append(
                    f"MSOL_ sync account(s) found: "
                    f"{', '.join(e.get('samAccountName', '?') for e in entries)}"
                )
        except Exception as exc:
            _logger.debug("MSOL check failed: %s", exc)

        if indicators:
            return CheckResult.likely_vulnerable(
                confidence=0.9,
                details=(
                    "Hybrid Azure AD environment detected:\n  - "
                    + "\n  - ".join(indicators)
                ),
            )

        return CheckResult(
            vulnerable=False,
            confidence=0.3,
            details="No Azure AD hybrid indicators found via LDAP",
            requirements=[
                "Hybrid Azure AD environment",
                "Valid domain credentials",
                "Network access to DC",
            ],
        )

    async def run(self, session: Any) -> ModuleResult:
        """Enumerate Azure AD / Entra ID hybrid configuration."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []

        domain = sanitize_command_arg(self.get_option("DOMAIN"))
        dc_host = sanitize_command_arg(self.get_option("DC_HOST"))
        username = sanitize_command_arg(self.get_option("USERNAME"))
        password = self.get_option("PASSWORD")
        if password:
            password = sanitize_command_arg(password)
        tenant_id = self.get_option("TENANT_ID")

        output_lines.append("=" * 72)
        output_lines.append("  Azure AD / Entra ID Hybrid Enumeration")
        output_lines.append("=" * 72)
        output_lines.append("")
        output_lines.append(f"  Domain:     {domain}")
        output_lines.append(f"  DC:         {dc_host}")
        output_lines.append(f"  Username:   {domain}\\{username}")
        if tenant_id:
            output_lines.append(f"  Tenant ID:  {tenant_id}")
        output_lines.append("")

        structured: dict[str, Any] = {
            "domain": domain,
            "dc_host": dc_host,
            "tenant_info": {},
            "aadc_servers": [],
            "seamless_sso": {},
            "sync_accounts": [],
            "prt_status": {},
            "sync_method": "unknown",
        }

        try:
            # ---------------------------------------------------------------
            # Phase 1: Tenant info from public endpoints
            # ---------------------------------------------------------------
            output_lines.append("[*] Phase 1: Tenant information from public endpoints ...")
            output_lines.append("")
            await self._enumerate_tenant_info(
                session, domain, output_lines, structured,
            )

            # ---------------------------------------------------------------
            # Phase 2: Azure AD Connect server detection
            # ---------------------------------------------------------------
            output_lines.append("[*] Phase 2: Azure AD Connect server detection ...")
            output_lines.append("")
            await self._enumerate_aadc(
                session, domain, dc_host, username, password or "",
                output_lines, structured,
            )

            # ---------------------------------------------------------------
            # Phase 3: Seamless SSO (AZUREADSSOACC$)
            # ---------------------------------------------------------------
            output_lines.append("[*] Phase 3: Seamless SSO enumeration ...")
            output_lines.append("")
            await self._enumerate_seamless_sso(
                session, domain, dc_host, username, password or "",
                output_lines, structured,
            )

            # ---------------------------------------------------------------
            # Phase 4: Sync account enumeration
            # ---------------------------------------------------------------
            output_lines.append("[*] Phase 4: Sync account enumeration ...")
            output_lines.append("")
            await self._enumerate_sync_accounts(
                session, domain, dc_host, username, password or "",
                output_lines, structured,
            )

            # ---------------------------------------------------------------
            # Phase 5: PRT status (requires session)
            # ---------------------------------------------------------------
            output_lines.append("[*] Phase 5: PRT status check ...")
            output_lines.append("")
            await self._check_prt_status(
                session, output_lines, structured,
            )

            # ---------------------------------------------------------------
            # Phase 6: Sync method detection
            # ---------------------------------------------------------------
            output_lines.append("[*] Phase 6: Sync method detection ...")
            output_lines.append("")
            await self._detect_sync_method(
                session, domain, dc_host, username, password or "",
                output_lines, structured,
            )

            # ---------------------------------------------------------------
            # Summary
            # ---------------------------------------------------------------
            output_lines.append("")
            output_lines.append("=" * 72)
            output_lines.append("  AZURE AD ENUMERATION RESULTS")
            output_lines.append("=" * 72)

            tenant = structured.get("tenant_info", {})
            if tenant.get("tenant_id"):
                output_lines.append(f"  Tenant ID:            {tenant['tenant_id']}")
            if tenant.get("tenant_region"):
                output_lines.append(f"  Tenant region:        {tenant['tenant_region']}")

            output_lines.append(
                f"  AAD Connect servers:  {len(structured['aadc_servers'])}"
            )

            sso = structured.get("seamless_sso", {})
            if sso.get("enabled"):
                output_lines.append("  Seamless SSO:         ENABLED")
                if sso.get("pwd_last_set"):
                    output_lines.append(
                        f"  AZUREADSSOACC$ pwd:   {sso['pwd_last_set']}"
                    )
            else:
                output_lines.append("  Seamless SSO:         Not detected")

            output_lines.append(
                f"  Sync accounts:        {len(structured['sync_accounts'])}"
            )

            prt = structured.get("prt_status", {})
            if prt.get("azure_ad_joined"):
                output_lines.append("  Azure AD Joined:      YES")
            if prt.get("prt_present"):
                output_lines.append("  PRT present:          YES (theft possible)")
            elif prt.get("azure_ad_joined"):
                output_lines.append("  PRT present:          No")

            output_lines.append(
                f"  Sync method:          {structured['sync_method']}"
            )

            output_lines.append("")
            output_lines.append("  Next steps:")
            output_lines.append("    - ad/azure/aadc_exploit       -- Extract AAD Connect credentials")
            output_lines.append("    - ad/azure/seamless_sso       -- Forge silver ticket via AZUREADSSOACC$")
            output_lines.append("    - ad/azure/prt_theft          -- Extract Primary Refresh Token")
            output_lines.append("    - ad/azure/managed_identity   -- Steal managed identity tokens")
            output_lines.append("=" * 72)

        except Exception as exc:
            _logger.error("Azure AD enumeration failed: %s", exc)
            return ModuleResult.failure(
                error=f"Azure AD enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1087.004"],
            next_recommended=[
                "ad/azure/aadc_exploit",
                "ad/azure/seamless_sso",
                "ad/azure/prt_theft",
                "ad/azure/managed_identity",
            ],
            start_time=start_time,
            end_time=end_time,
        )

    # ======================================================================
    # Phase 1: Tenant info from public endpoints
    # ======================================================================

    async def _enumerate_tenant_info(
        self,
        session: Any,
        domain: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Query public OpenID configuration for tenant information."""
        url = _OIDC_CONFIG_URL.format(domain=domain)
        output_lines.append(f"  [*] Querying {url}")

        try:
            ps_cmd = (
                f"try {{ "
                f"$resp = Invoke-WebRequest -Uri '{url}' -UseBasicParsing "
                f"-TimeoutSec 10 -ErrorAction Stop; "
                f"Write-Output $resp.Content "
                f"}} catch {{ Write-Output \"HTTP_ERROR:$($_.Exception.Message)\" }}"
            )
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_cmd}"'
            )
            raw = result if isinstance(result, str) else result.stdout

            if "HTTP_ERROR:" in raw:
                output_lines.append(f"  [-] Could not reach tenant endpoint: {raw}")
                return

            # Parse JSON response.
            try:
                oidc_data = json.loads(raw.strip())
            except (json.JSONDecodeError, ValueError):
                output_lines.append("  [-] Could not parse OpenID configuration response")
                return

            # Extract tenant ID from issuer or token_endpoint.
            issuer = oidc_data.get("issuer", "")
            token_endpoint = oidc_data.get("token_endpoint", "")
            tenant_id = ""

            for field in (issuer, token_endpoint):
                parts = field.split("/")
                for part in parts:
                    # Tenant IDs are GUIDs.
                    if len(part) == 36 and part.count("-") == 4:
                        tenant_id = part
                        break
                if tenant_id:
                    break

            tenant_info: dict[str, Any] = {
                "tenant_id": tenant_id,
                "issuer": issuer,
                "token_endpoint": token_endpoint,
                "authorization_endpoint": oidc_data.get("authorization_endpoint", ""),
                "tenant_region": oidc_data.get("tenant_region_scope", ""),
            }

            structured["tenant_info"] = tenant_info

            output_lines.append(f"  [+] Tenant ID:       {tenant_id}")
            output_lines.append(f"  [+] Issuer:          {issuer}")
            if tenant_info["tenant_region"]:
                output_lines.append(f"  [+] Tenant region:   {tenant_info['tenant_region']}")

        except Exception as exc:
            output_lines.append(f"  [!] Tenant info query error: {exc}")
            _logger.debug("Tenant info query failed: %s", exc, exc_info=True)

        output_lines.append("")

    # ======================================================================
    # Phase 2: Azure AD Connect server detection
    # ======================================================================

    async def _enumerate_aadc(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Detect Azure AD Connect servers via LDAP queries."""
        domain_dn = _domain_to_dn(domain)

        # --- Check SCP in Configuration partition ---
        output_lines.append("  [*] Querying Configuration partition for AAD Connect SCP ...")

        scp_base = f"CN=62a0ff2e-97b9-4513-943f-0d221bd30080,CN=Device Registration Configuration,CN=Services,CN=Configuration,{domain_dn}"
        ps_scp = _build_ldap_search_ps(
            dc_host, domain, username, password,
            scp_base, "(objectClass=serviceConnectionPoint)",
            ",".join(_SCP_ATTRIBUTES),
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_scp}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            entries = _parse_ldap_results(raw)

            for entry in entries:
                keywords = entry.get("keywords", "")
                binding = entry.get("serviceBindingInformation", "")
                output_lines.append(f"  [+] AAD Connect SCP: keywords={keywords}")
                if binding:
                    output_lines.append(f"      Binding info: {binding}")

        except Exception as exc:
            output_lines.append(f"  [!] SCP query error: {exc}")
            _logger.debug("SCP query failed: %s", exc, exc_info=True)

        # --- Search for AAD Connect server by description ---
        output_lines.append("  [*] Searching for computers with Azure AD Connect description ...")

        ps_desc = _build_ldap_search_ps(
            dc_host, domain, username, password,
            domain_dn, _AADC_DESCRIPTION_FILTER,
            "cn,dNSHostName,description,operatingSystem,whenCreated",
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_desc}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            entries = _parse_ldap_results(raw)

            for entry in entries:
                hostname = entry.get("dNSHostName", entry.get("cn", "unknown"))
                desc = entry.get("description", "")
                os_info = entry.get("operatingSystem", "")

                structured["aadc_servers"].append({
                    "hostname": hostname,
                    "description": desc,
                    "operating_system": os_info,
                })
                output_lines.append(f"  [+] AAD Connect server: {hostname}")
                output_lines.append(f"      Description: {desc}")
                if os_info:
                    output_lines.append(f"      OS: {os_info}")

            if not entries:
                output_lines.append(
                    "  [-] No AAD Connect servers found by description"
                )

        except Exception as exc:
            output_lines.append(f"  [!] AAD Connect description query error: {exc}")
            _logger.debug("AADC description query failed: %s", exc, exc_info=True)

        # --- Check for ADSync service via remote registry / services ---
        output_lines.append("  [*] Checking for ADSync service on known servers ...")

        for server in structured.get("aadc_servers", []):
            hostname = sanitize_command_arg(server.get("hostname", ""))
            if not hostname:
                continue

            ps_svc = (
                f"Get-Service -ComputerName '{hostname}' -Name ADSync "
                f"-ErrorAction SilentlyContinue | "
                f"ForEach-Object {{ Write-Output \"SVC:$($_.Status):$($_.StartType)\" }}"
            )

            try:
                result = await session.execute(
                    f'powershell.exe -NoProfile -NonInteractive -Command "{ps_svc}"'
                )
                raw = result if isinstance(result, str) else result.stdout

                if "SVC:" in raw:
                    parts = raw.strip().split(":")
                    status = parts[1] if len(parts) > 1 else "unknown"
                    start_type = parts[2] if len(parts) > 2 else "unknown"
                    server["service_status"] = status
                    server["service_start_type"] = start_type
                    output_lines.append(
                        f"  [+] ADSync service on {hostname}: "
                        f"status={status}, start={start_type}"
                    )
            except Exception as exc:
                output_lines.append(f"  [!] Service check error on {hostname}: {exc}")

        output_lines.append("")

    # ======================================================================
    # Phase 3: Seamless SSO
    # ======================================================================

    async def _enumerate_seamless_sso(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Detect AZUREADSSOACC$ computer account for Seamless SSO."""
        domain_dn = _domain_to_dn(domain)

        ps_sso = _build_ldap_search_ps(
            dc_host, domain, username, password,
            domain_dn, _SEAMLESS_SSO_FILTER,
            ",".join(_SSO_ATTRIBUTES),
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_sso}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            entries = _parse_ldap_results(raw)

            if entries:
                entry = entries[0]
                sso_info: dict[str, Any] = {
                    "enabled": True,
                    "sam_account_name": entry.get("samAccountName", "AZUREADSSOACC$"),
                    "pwd_last_set": entry.get("pwdLastSet", ""),
                    "when_created": entry.get("whenCreated", ""),
                    "when_changed": entry.get("whenChanged", ""),
                    "spns": entry.get("servicePrincipalName", ""),
                }
                structured["seamless_sso"] = sso_info

                output_lines.append("  [+] AZUREADSSOACC$ account found -- Seamless SSO is ENABLED")
                output_lines.append(f"      Password last set: {sso_info['pwd_last_set']}")
                output_lines.append(f"      Created: {sso_info['when_created']}")

                if sso_info["pwd_last_set"]:
                    output_lines.append(
                        "  [!] AZUREADSSOACC$ password never auto-rotates -- "
                        "silver ticket attack possible"
                    )
            else:
                structured["seamless_sso"] = {"enabled": False}
                output_lines.append("  [-] AZUREADSSOACC$ not found -- Seamless SSO not enabled")

        except Exception as exc:
            output_lines.append(f"  [!] Seamless SSO check error: {exc}")
            _logger.debug("Seamless SSO check failed: %s", exc, exc_info=True)

        output_lines.append("")

    # ======================================================================
    # Phase 4: Sync account enumeration
    # ======================================================================

    async def _enumerate_sync_accounts(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Enumerate MSOL_ sync accounts with replication rights."""
        domain_dn = _domain_to_dn(domain)

        ps_msol = _build_ldap_search_ps(
            dc_host, domain, username, password,
            domain_dn, _MSOL_ACCOUNT_FILTER,
            ",".join(_SYNC_ACCOUNT_ATTRIBUTES),
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_msol}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            entries = _parse_ldap_results(raw)

            for entry in entries:
                account_name = entry.get("samAccountName", "unknown")
                description = entry.get("description", "")
                member_of = entry.get("memberOf", "")

                account_info = {
                    "sam_account_name": account_name,
                    "description": description,
                    "member_of": member_of,
                    "when_created": entry.get("whenCreated", ""),
                }
                structured["sync_accounts"].append(account_info)

                output_lines.append(f"  [+] Sync account: {account_name}")
                if description:
                    output_lines.append(f"      Description: {description}")
                output_lines.append(
                    "  [!] This account likely has DS-Replication-Get-Changes-All rights"
                )
                output_lines.append(
                    "  [!] Compromising AAD Connect server enables DCSync via this account"
                )

            if not entries:
                output_lines.append(
                    "  [-] No MSOL_ sync accounts found (may use custom naming)"
                )

        except Exception as exc:
            output_lines.append(f"  [!] Sync account query error: {exc}")
            _logger.debug("Sync account query failed: %s", exc, exc_info=True)

        output_lines.append("")

    # ======================================================================
    # Phase 5: PRT status
    # ======================================================================

    async def _check_prt_status(
        self,
        session: Any,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Check local machine PRT status via dsregcmd /status."""
        try:
            result = await session.execute("dsregcmd /status")
            raw = result if isinstance(result, str) else result.stdout

            prt_info: dict[str, Any] = {}

            for line in raw.splitlines():
                line = line.strip()
                for field_name in _DSREGCMD_FIELDS:
                    if line.startswith(f"{field_name}"):
                        # Parse "FieldName : Value" format.
                        if ":" in line:
                            value = line.split(":", 1)[1].strip()
                            prt_info[field_name] = value

            # Determine join state.
            azure_joined = prt_info.get("AzureAdJoined", "NO").upper() == "YES"
            domain_joined = prt_info.get("DomainJoined", "NO").upper() == "YES"
            prt_present = prt_info.get("AzureAdPrt", "NO").upper() == "YES"

            prt_status = {
                "azure_ad_joined": azure_joined,
                "domain_joined": domain_joined,
                "prt_present": prt_present,
                "tenant_name": prt_info.get("TenantName", ""),
                "tenant_id": prt_info.get("TenantId", ""),
                "device_id": prt_info.get("DeviceId", ""),
                "prt_update_time": prt_info.get("AzureAdPrtUpdateTime", ""),
                "prt_authority": prt_info.get("AzureAdPrtAuthority", ""),
            }
            structured["prt_status"] = prt_status

            if azure_joined:
                output_lines.append("  [+] Machine is Azure AD Joined")
            if domain_joined:
                output_lines.append("  [+] Machine is Domain Joined")
            if azure_joined and domain_joined:
                output_lines.append("  [+] Hybrid Azure AD Joined configuration detected")

            if prt_present:
                output_lines.append("  [+] PRT is present -- token theft possible!")
                output_lines.append(
                    f"      Tenant: {prt_status['tenant_name']} ({prt_status['tenant_id']})"
                )
            elif azure_joined:
                output_lines.append("  [-] No PRT found (user may not be logged in)")

            if not azure_joined and not domain_joined:
                output_lines.append("  [-] Machine is not Azure AD or domain joined")

        except Exception as exc:
            output_lines.append(f"  [!] PRT status check error: {exc}")
            _logger.debug("PRT status check failed: %s", exc, exc_info=True)

        output_lines.append("")

    # ======================================================================
    # Phase 6: Sync method detection
    # ======================================================================

    async def _detect_sync_method(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        output_lines: list[str],
        structured: dict[str, Any],
    ) -> None:
        """Detect whether PHS, PTA, or Federation is in use."""
        # Check for PTA agents via LDAP.
        domain_dn = _domain_to_dn(domain)
        pta_filter = "(objectClass=serviceConnectionPoint)(keywords=*PassthroughAuthentication*)"
        ps_pta = _build_ldap_search_ps(
            dc_host, domain, username, password,
            f"CN=Services,CN=Configuration,{domain_dn}",
            f"(&{pta_filter})",
            "cn,keywords,serviceBindingInformation",
        )

        methods_detected: list[str] = []

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_pta}"'
            )
            raw = result if isinstance(result, str) else result.stdout
            entries = _parse_ldap_results(raw)

            if entries:
                methods_detected.append("Pass-through Authentication (PTA)")
                output_lines.append("  [+] Pass-through Authentication (PTA) agents detected")
                for entry in entries:
                    binding = entry.get("serviceBindingInformation", "")
                    if binding:
                        output_lines.append(f"      PTA agent: {binding}")
        except Exception as exc:
            _logger.debug("PTA check failed: %s", exc, exc_info=True)

        # Check tenant realm for federation.
        realm_url = f"https://login.microsoftonline.com/getuserrealm.srf?login=user@{domain}&xml=1"
        ps_realm = (
            f"try {{ "
            f"$resp = Invoke-WebRequest -Uri '{realm_url}' -UseBasicParsing "
            f"-TimeoutSec 10 -ErrorAction Stop; "
            f"Write-Output $resp.Content "
            f"}} catch {{ Write-Output 'HTTP_ERROR' }}"
        )

        try:
            result = await session.execute(
                f'powershell.exe -NoProfile -NonInteractive -Command "{ps_realm}"'
            )
            raw = result if isinstance(result, str) else result.stdout

            if "Federated" in raw:
                methods_detected.append("Federation (ADFS)")
                output_lines.append("  [+] Federation (ADFS) detected")

                # Try to extract ADFS URL.
                if "AuthURL" in raw:
                    for line in raw.split("<"):
                        if "AuthURL" in line and ">" in line:
                            auth_url = line.split(">", 1)[-1].strip()
                            if auth_url:
                                output_lines.append(f"      ADFS URL: {auth_url}")
                                structured["adfs_url"] = auth_url
                                break

            elif "Managed" in raw:
                methods_detected.append("Password Hash Sync (PHS)")
                output_lines.append(
                    "  [+] Managed domain detected (likely PHS or PTA)"
                )

        except Exception as exc:
            output_lines.append(f"  [!] Realm check error: {exc}")
            _logger.debug("Realm check failed: %s", exc, exc_info=True)

        if not methods_detected:
            structured["sync_method"] = "unknown"
            output_lines.append("  [-] Could not determine sync method")
        elif len(methods_detected) == 1:
            structured["sync_method"] = methods_detected[0]
        else:
            structured["sync_method"] = " + ".join(methods_detected)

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
