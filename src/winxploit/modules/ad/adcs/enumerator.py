"""
winxploit.modules.ad.adcs.enumerator - ADCS Environment Enumerator
====================================================================

Enumerates the Active Directory Certificate Services (AD CS) environment
in a target domain, including:

* Certificate Authorities (Enterprise CAs and Standalone CAs)
* Certificate templates and their configurations
* Enrollment permissions and who can request certificates
* Dangerous misconfigurations (ESC1 through ESC13)
* Web enrollment endpoints
* CA permissions (ManageCA, ManageCertificates)

The module performs **read-only LDAP queries** against the domain
controller and does not modify any objects.  This makes it safe to run
during reconnaissance without risking disruption.

**OPSEC Considerations**:

- All queries are standard LDAP searches against the ``CN=Public Key
  Services,CN=Services,CN=Configuration`` naming context.
- Any authenticated domain user can read this data -- the queries are
  indistinguishable from normal AD administration tools.
- No certificate requests are made.

**Prerequisites**:

- Valid domain credentials (username + password or NTLM hash).
- Network access to the Domain Controller on LDAP port (389/636).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import re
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
from winxploit.modules.ad.adcs.certipy_wrapper import (
    CertipyWrapper,
)
from winxploit.utils.locale import sanitize_command_arg

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# LDAP paths under Configuration naming context
_PKI_SERVICES_RDN = "CN=Public Key Services,CN=Services"
_ENROLLMENT_SERVICES_RDN = f"CN=Enrollment Services,{_PKI_SERVICES_RDN}"
_CERT_TEMPLATES_RDN = f"CN=Certificate Templates,{_PKI_SERVICES_RDN}"
_NTAuthCertificates_RDN = f"CN=NTAuthCertificates,{_PKI_SERVICES_RDN}"
_OID_CONTAINER_RDN = f"CN=OID,{_PKI_SERVICES_RDN}"

# Template flag constants
_CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
_CT_FLAG_PUBLISH_TO_DS = 0x00000008
_CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000

# EKU OIDs
_EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
_EKU_SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
_EKU_ANY_PURPOSE = "2.5.29.37.0"
_EKU_CERTIFICATE_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
_EKU_PKINIT_CLIENT_AUTH = "1.3.6.1.5.2.3.4"
_EKU_IPSEC_IKE_INTERMEDIATE = "1.3.6.1.5.5.8.2.2"

# Vulnerability classification thresholds
_VULN_ESC_NAMES = {
    1: "ESC1 - Enrollee supplies SAN with client auth EKU",
    2: "ESC2 - Any Purpose or no EKU template",
    3: "ESC3 - Enrollment agent template abuse",
    4: "ESC4 - Writable certificate template ACLs",
    5: "ESC5 - Writable PKI object ACLs",
    6: "ESC6 - EDITF_ATTRIBUTESUBJECTALTNAME2 flag enabled",
    7: "ESC7 - ManageCA/ManageCertificates permissions",
    8: "ESC8 - NTLM relay to HTTP web enrollment",
    9: "ESC9 - CT_FLAG_NO_SECURITY_EXTENSION flag set",
    10: "ESC10 - Weak certificate mapping",
    11: "ESC11 - NTLM relay to RPC enrollment (ICPR)",
    12: "ESC12 - CA PKCS#12 private key access",
    13: "ESC13 - OID group link abuse via issuance policy",
}


class ADCSEnumerator(BaseModule):
    """Enumerate all Certificate Authorities, templates, permissions, and
    vulnerable configurations in the target AD CS environment.

    Performs read-only LDAP queries to discover the complete ADCS attack
    surface.  The output identifies which ESC vulnerabilities are present
    and recommends specific exploitation modules.

    Typical usage::

        use ad/adcs/enumerate
        set RHOST 10.0.0.1
        set DOMAIN corp.local
        set USERNAME lowpriv
        set PASSWORD Summer2024!
        run
    """

    # -- Module metadata ----------------------------------------------------

    name = "ad/adcs/enumerate"
    description = (
        "Enumerate ADCS CAs, templates, permissions, and identify "
        "ESC1-ESC13 vulnerabilities"
    )
    authors = [
        "Will Schroeder (Certified Pre-Owned research)",
        "Lee Christensen (Certified Pre-Owned research)",
        "Oliver Lyak (Certipy)",
        "Hackchive Labs",
    ]
    references = [
        "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
        "https://github.com/ly4k/Certipy",
        "https://attack.mitre.org/techniques/T1649/",
        "https://www.pkisolutions.com/object-identifiers-oid-in-adcs/",
    ]
    mitre_attack = ["T1649"]
    target_os = ["Windows"]
    required_privileges: list[str] = []
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = [
        "LDAP queries to CN=Public Key Services,CN=Services,CN=Configuration",
        "Standard authenticated LDAP search (indistinguishable from AD admin tools)",
    ]
    reliability = Reliability.STABLE
    cleanup_supported = False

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
            name="LDAP_PORT",
            description="LDAP port on the Domain Controller",
            option_type=OptionType.PORT,
            required=True,
            default=389,
        )
        self.register_option(
            name="LDAP_SCHEME",
            description="LDAP scheme to use",
            option_type=OptionType.ENUM,
            required=True,
            default="ldaps",
            choices=["ldap", "ldaps"],
        )
        self.register_option(
            name="OUTPUT_FILE",
            description="Path to write JSON enumeration results",
            option_type=OptionType.PATH,
            required=False,
        )
        self.register_option(
            name="VULN_ONLY",
            description="Only display vulnerable templates and CAs",
            option_type=OptionType.BOOLEAN,
            required=True,
            default=True,
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Verify LDAP connectivity and credentials against the DC."""
        rhost = self.get_option("RHOST")
        self.get_option("DOMAIN")
        self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        ntlm_hash = self.get_option("NTLM_HASH")

        if not password and not ntlm_hash:
            return CheckResult(
                vulnerable=False,
                confidence=0.0,
                details="Either PASSWORD or NTLM_HASH must be set",
                requirements=["PASSWORD or NTLM_HASH"],
            )

        # Test LDAP connectivity
        ldap_port = self.get_option("LDAP_PORT")
        ldap_ok = await self._check_port(session, rhost, ldap_port)
        if not ldap_ok:
            return CheckResult(
                vulnerable=False,
                confidence=0.8,
                details=f"LDAP port {ldap_port} is not reachable on {rhost}",
                requirements=[f"LDAP port {ldap_port} must be accessible"],
            )

        # Use Certipy to do a quick find
        wrapper = self._build_wrapper()
        try:
            find_result = await wrapper.find(
                session, vulnerable=True, json_output=True, stdout_output=True,
            )
            if find_result.cas:
                ca_count = len(find_result.cas)
                vuln_count = len(find_result.vulnerable_templates)
                return CheckResult.likely_vulnerable(
                    confidence=0.95,
                    details=(
                        f"ADCS environment detected: {ca_count} CA(s), "
                        f"{vuln_count} vulnerable template(s)"
                    ),
                )
        except Exception:
            pass

        # Fallback: if we can reach LDAP we can likely enumerate
        return CheckResult(
            vulnerable=True,
            confidence=0.6,
            details="LDAP port is reachable; ADCS enumeration should be possible",
        )

    async def run(self, session: Any) -> ModuleResult:
        """Execute ADCS enumeration and report findings."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        artifacts: list[Artifact] = []

        rhost = self.get_option("RHOST")
        domain = self.get_option("DOMAIN")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        ntlm_hash = self.get_option("NTLM_HASH")
        output_file = self.get_option("OUTPUT_FILE")
        vuln_only = self.get_option("VULN_ONLY")
        scheme = self.get_option("LDAP_SCHEME")

        if not password and not ntlm_hash:
            return ModuleResult.failure(
                error="Either PASSWORD or NTLM_HASH must be set",
            )

        output_lines.append("=" * 72)
        output_lines.append("  AD CS Enumeration")
        output_lines.append("=" * 72)
        output_lines.append("")
        output_lines.append(f"  Target DC:  {rhost}")
        output_lines.append(f"  Domain:     {domain}")
        output_lines.append(f"  Auth user:  {domain}\\{username}")
        output_lines.append(f"  Scheme:     {scheme}")
        output_lines.append("")

        wrapper = self._build_wrapper()
        recommended: list[str] = []

        try:
            # ------------------------------------------------------------------
            # Step 1: Run Certipy find
            # ------------------------------------------------------------------
            output_lines.append("[*] Running ADCS enumeration via Certipy ...")
            output_lines.append("")

            find_result = await wrapper.find(
                session,
                vulnerable=vuln_only,
                json_output=True,
                stdout_output=True,
                scheme=scheme,
            )

            if find_result.errors:
                for err in find_result.errors:
                    output_lines.append(f"[!] Error: {err}")
                output_lines.append("")

            # ------------------------------------------------------------------
            # Step 2: Display Certificate Authorities
            # ------------------------------------------------------------------
            output_lines.append("-" * 72)
            output_lines.append("  CERTIFICATE AUTHORITIES")
            output_lines.append("-" * 72)

            if not find_result.cas:
                output_lines.append("  [!] No Certificate Authorities found")
                output_lines.append("")
            else:
                # Detect CA types (Enterprise vs Standalone)
                ca_types: dict[str, str] = {}
                try:
                    ca_types = await wrapper.detect_ca_type(session)
                except Exception:
                    pass

                for ca in find_result.cas:
                    # Populate CA type from detection results
                    if ca.ca_name in ca_types:
                        ca.ca_type = ca_types[ca.ca_name]

                    output_lines.append(f"  CA Name:           {ca.ca_name}")
                    output_lines.append(f"  DNS Name:          {ca.dns_name}")
                    ca_type_display = ca.ca_type or "Unknown"
                    output_lines.append(f"  CA Type:           {ca_type_display}")
                    output_lines.append(f"  Subject:           {ca.certificate_subject}")
                    output_lines.append(f"  Web Enrollment:    {ca.web_enrollment}")
                    output_lines.append(f"  User Specified SAN:{ca.user_specified_san}")
                    if ca.vulnerabilities:
                        output_lines.append(
                            f"  [!] Vulnerabilities: {', '.join(ca.vulnerabilities)}"
                        )
                    output_lines.append("")

            # ------------------------------------------------------------------
            # Step 3: Display Certificate Templates
            # ------------------------------------------------------------------
            templates_to_show = (
                find_result.vulnerable_templates
                if vuln_only
                else find_result.templates
            )

            output_lines.append("-" * 72)
            output_lines.append(
                f"  CERTIFICATE TEMPLATES"
                f"{'  (vulnerable only)' if vuln_only else ''}"
            )
            output_lines.append("-" * 72)

            if not templates_to_show:
                output_lines.append("  [+] No vulnerable templates found")
                output_lines.append("")
            else:
                for tpl in templates_to_show:
                    output_lines.append(f"  Template Name:     {tpl.template_name}")
                    output_lines.append(f"  Display Name:      {tpl.display_name}")
                    output_lines.append(f"  Enabled:           {tpl.enabled}")
                    output_lines.append(
                        f"  Client Auth:       {tpl.client_authentication}"
                    )
                    output_lines.append(
                        f"  Enrollee SAN:      {tpl.enrollee_supplies_subject}"
                    )
                    output_lines.append(f"  Any Purpose:       {tpl.any_purpose}")
                    if tpl.extended_key_usage:
                        output_lines.append(
                            f"  EKUs:              {', '.join(tpl.extended_key_usage)}"
                        )
                    output_lines.append(f"  Schema Version:    {tpl.schema_version}")
                    output_lines.append(
                        f"  Min Key Size:      {tpl.minimum_key_size} bits"
                    )

                    # Flag templates with unusual key length requirements
                    if tpl.minimum_key_size < 2048:
                        output_lines.append(
                            f"  [!] WARNING: Weak minimum key size "
                            f"({tpl.minimum_key_size} < 2048 bits) -- "
                            f"certificates may be vulnerable to factoring"
                        )
                    elif tpl.minimum_key_size > 4096:
                        output_lines.append(
                            f"  [!] NOTE: Unusual key size requirement "
                            f"({tpl.minimum_key_size} > 4096 bits) -- "
                            f"may cause compatibility issues"
                        )

                    # Warn for enrollee-supplies-subject combined with
                    # auto-enrollment
                    if tpl.enrollee_supplies_subject and tpl.auto_enrollment:
                        output_lines.append(
                            "  [!] CRITICAL: CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT "
                            "combined with auto-enrollment -- certificates with "
                            "attacker-controlled SANs may be issued automatically"
                        )

                    if tpl.vulnerabilities:
                        output_lines.append(
                            f"  [!] Vulnerabilities: {', '.join(tpl.vulnerabilities)}"
                        )
                        # Map vulnerabilities to recommended modules
                        for vuln in tpl.vulnerabilities:
                            esc_match = re.search(r"ESC(\d+)", vuln, re.IGNORECASE)
                            if esc_match:
                                esc_num = int(esc_match.group(1))
                                mod_name = f"ad/adcs/esc{esc_num}"
                                if mod_name not in recommended:
                                    recommended.append(mod_name)
                    output_lines.append("")

            # ------------------------------------------------------------------
            # Step 4: Vulnerability summary
            # ------------------------------------------------------------------
            all_vulns: dict[str, list[str]] = {}
            for tpl in find_result.vulnerable_templates:
                for vuln in tpl.vulnerabilities:
                    all_vulns.setdefault(vuln, []).append(tpl.template_name)
            for ca in find_result.cas:
                for vuln in ca.vulnerabilities:
                    all_vulns.setdefault(vuln, []).append(f"CA:{ca.ca_name}")

            output_lines.append("=" * 72)
            output_lines.append("  VULNERABILITY SUMMARY")
            output_lines.append("=" * 72)

            if not all_vulns:
                output_lines.append("  [+] No ESC vulnerabilities detected")
            else:
                output_lines.append("")
                output_lines.append(
                    f"  {'VULNERABILITY':<50} {'AFFECTED OBJECTS'}"
                )
                output_lines.append(f"  {'-' * 50} {'-' * 20}")
                for vuln_name in sorted(all_vulns.keys()):
                    affected = all_vulns[vuln_name]
                    esc_match = re.search(r"ESC(\d+)", vuln_name, re.IGNORECASE)
                    if esc_match:
                        esc_num = int(esc_match.group(1))
                        desc = _VULN_ESC_NAMES.get(esc_num, vuln_name)
                    else:
                        desc = vuln_name
                    output_lines.append(
                        f"  {desc:<50} {', '.join(affected)}"
                    )

            output_lines.append("")
            output_lines.append(f"  Total CAs:                 {len(find_result.cas)}")
            output_lines.append(
                f"  Total templates:           {len(find_result.templates)}"
            )
            output_lines.append(
                f"  Vulnerable templates:      {len(find_result.vulnerable_templates)}"
            )
            output_lines.append(
                f"  Unique vulnerabilities:    {len(all_vulns)}"
            )
            output_lines.append("=" * 72)

            # ------------------------------------------------------------------
            # Step 5: Write output file if requested
            # ------------------------------------------------------------------
            if output_file and find_result.raw_json:
                try:
                    import json as _json

                    with open(output_file, "w", encoding="utf-8") as fh:
                        _json.dump(find_result.raw_json, fh, indent=2, default=str)
                    output_lines.append(f"\n[+] Full JSON results written to {output_file}")
                    artifacts.append(Artifact(
                        artifact_type=ArtifactType.FILE,
                        path=output_file,
                        action=ArtifactAction.CREATED,
                        description="ADCS enumeration JSON results",
                    ))
                except OSError as exc:
                    output_lines.append(f"\n[-] Failed to write output: {exc}")

        except Exception as exc:
            return ModuleResult.failure(
                error=f"ADCS enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)

        # Build structured data
        structured: dict[str, Any] = {
            "domain": domain,
            "dc": rhost,
            "cas": [
                {
                    "ca_name": ca.ca_name,
                    "dns_name": ca.dns_name,
                    "ca_type": ca.ca_type or "Unknown",
                    "web_enrollment": ca.web_enrollment,
                    "vulnerabilities": ca.vulnerabilities,
                }
                for ca in find_result.cas
            ],
            "templates": [
                {
                    "template_name": tpl.template_name,
                    "display_name": tpl.display_name,
                    "enabled": tpl.enabled,
                    "client_authentication": tpl.client_authentication,
                    "enrollee_supplies_subject": tpl.enrollee_supplies_subject,
                    "any_purpose": tpl.any_purpose,
                    "minimum_key_size": tpl.minimum_key_size,
                    "auto_enrollment": tpl.auto_enrollment,
                    "weak_key": tpl.minimum_key_size < 2048,
                    "unusual_key": tpl.minimum_key_size > 4096,
                    "dangerous_auto_enroll": (
                        tpl.enrollee_supplies_subject and tpl.auto_enrollment
                    ),
                    "vulnerabilities": tpl.vulnerabilities,
                }
                for tpl in find_result.templates
            ],
            "vulnerable_templates": [
                {
                    "template_name": tpl.template_name,
                    "minimum_key_size": tpl.minimum_key_size,
                    "vulnerabilities": tpl.vulnerabilities,
                }
                for tpl in find_result.vulnerable_templates
            ],
            "vulnerability_summary": {
                k: v for k, v in sorted(all_vulns.items())
            },
        }

        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            artifacts_created=artifacts,
            mitre_techniques_used=["T1649"],
            next_recommended=recommended or ["ad/adcs/esc1", "ad/adcs/esc4", "ad/adcs/esc8"],
            start_time=start_time,
            end_time=end_time,
        )

    # ======================================================================
    # Internal helpers
    # ======================================================================

    def _build_wrapper(self) -> CertipyWrapper:
        """Construct a :class:`CertipyWrapper` from current module options.

        Validates all string options through ``sanitize_command_arg`` to
        reject command-injection payloads before they reach shell execution.
        """
        target = self.get_option("RHOST")
        domain = self.get_option("DOMAIN")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        ntlm_hash = self.get_option("NTLM_HASH")

        sanitize_command_arg(target)
        sanitize_command_arg(domain)
        sanitize_command_arg(username)
        if password:
            sanitize_command_arg(password)
        if ntlm_hash:
            sanitize_command_arg(ntlm_hash)

        return CertipyWrapper(
            target=target,
            domain=domain,
            username=username,
            password=password,
            ntlm_hash=ntlm_hash,
            ldap_port=self.get_option("LDAP_PORT"),
        )

    async def _check_port(
        self, session: Any, host: str, port: int
    ) -> bool:
        """Return ``True`` if *host*:*port* is reachable."""
        try:
            safe_host = sanitize_command_arg(host)
            safe_port = str(int(port))  # Ensure port is a clean integer
            result = await session.execute(
                f"powershell -NoProfile -Command "
                f"\"(Test-NetConnection -ComputerName {safe_host} -Port {safe_port} "
                f"-WarningAction SilentlyContinue).TcpTestSucceeded\""
            )
            stdout = result.stdout if hasattr(result, "stdout") else str(result)
            return stdout.strip().lower() == "true"
        except Exception:
            return False
