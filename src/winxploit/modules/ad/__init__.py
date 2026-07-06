"""
winxploit.modules.ad - Active Directory Attack Modules
=======================================================

Phase 6 Active Directory modules for attacking domain environments.
Each module implements a specific AD abuse technique using the standard
:class:`BaseModule` interface.

Modules:

* :class:`ACLAbuseModule` -- Enumerate and abuse misconfigured AD ACLs
  (GenericAll, GenericWrite, WriteDACL, WriteOwner, ForceChangePassword).

* :class:`DelegationModule` -- Kerberos delegation abuse (unconstrained,
  constrained, resource-based constrained delegation).

* :class:`CoercionModule` -- Authentication coercion (PetitPotam,
  PrinterBug, DFSCoerce, ShadowCoerce).

* :class:`GPOAbuseModule` -- Enumerate writable GPOs and deploy payloads
  via scheduled tasks, startup scripts, or immediate tasks.

* :class:`gMSAModule` -- Read gMSA (Group Managed Service Account)
  passwords via LDAP.

* :class:`LAPSModule` -- Read LAPS passwords (legacy and Windows LAPS)
  from Active Directory.

* :class:`ShadowCredentialsModule` -- Add msDS-KeyCredentialLink for
  certificate-based authentication and NTLM hash recovery.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.modules.ad.acl.acl_abuse import ACLAbuseModule
from winxploit.modules.ad.coercion.coercion import CoercionModule
from winxploit.modules.ad.delegation.delegation import DelegationModule
from winxploit.modules.ad.gmsa import gMSAModule
from winxploit.modules.ad.gpo_abuse import GPOAbuseModule
from winxploit.modules.ad.laps import LAPSModule
from winxploit.modules.ad.shadow_credentials import ShadowCredentialsModule

__all__: list[str] = [
    "ACLAbuseModule",
    "CoercionModule",
    "DelegationModule",
    "gMSAModule",
    "GPOAbuseModule",
    "LAPSModule",
    "ShadowCredentialsModule",
]
