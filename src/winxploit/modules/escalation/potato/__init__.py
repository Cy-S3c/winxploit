"""
winxploit.modules.escalation.potato - Potato Privilege Escalation Family
=========================================================================

This package implements the complete Potato family of Windows privilege
escalation techniques.  Each technique exploits different aspects of
Windows authentication and impersonation to escalate from a service
account (with SeImpersonatePrivilege) to NT AUTHORITY\\SYSTEM.

Modules
-------

Decision Engine:
    :class:`PotatoEngine` -- Evaluates target profile and ranks applicable
    Potato variants by confidence and OPSEC risk.

Base Class:
    :class:`PotatoModuleBase` -- Abstract base for all Potato modules.

Binary Management:
    :class:`BinaryManager` -- Manages cached pre-compiled Potato binaries.

Individual Variants:
    - :class:`GodPotato` -- RPC Service (RPCSS) impersonation (modern, broad support)
    - :class:`CoercedPotato` -- Named pipe via RPC coercion
    - :class:`S4UPotato` -- Kerberos S4U2Self ticket impersonation (domain-joined)
    - :class:`GenericPotato` -- HTTP/named pipe impersonation (flexible trigger)
    - :class:`LocalPotato` -- CVE-2023-21746 local NTLM relay (no SeImpersonate)
    - :class:`SweetPotato` -- Combined BeefPotato + PrintSpoofer + EfsPotato
    - :class:`EfsPotato` -- EFS RPC (MS-EFSR) abuse
    - :class:`SilverPotato` -- DCOM type 1 NTLM exploitation
    - :class:`RoguePotato` -- Remote DCOM OXID resolver abuse
    - :class:`JuicyPotato` -- DCOM CLSID activation abuse (legacy)
    - :class:`RottenPotato` -- NTLM reflection via DCOM (deprecated)
    - :class:`HotPotato` -- NBNS spoofing + WPAD + NTLM relay (deprecated)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.escalation.potato.base import PotatoModuleBase
from winxploit.modules.escalation.potato.binary_manager import BinaryManager
from winxploit.modules.escalation.potato.coerced_potato import CoercedPotato
from winxploit.modules.escalation.potato.reflective_loader import ReflectiveLoader
from winxploit.modules.escalation.potato.ef_potato import EfsPotato
from winxploit.modules.escalation.potato.engine import PotatoEngine
from winxploit.modules.escalation.potato.generic_potato import GenericPotato
from winxploit.modules.escalation.potato.god_potato import GodPotato
from winxploit.modules.escalation.potato.hot_potato import HotPotato
from winxploit.modules.escalation.potato.juicy_potato import JuicyPotato
from winxploit.modules.escalation.potato.local_potato import LocalPotato
from winxploit.modules.escalation.potato.rogue_potato import RoguePotato
from winxploit.modules.escalation.potato.rotten_potato import RottenPotato
from winxploit.modules.escalation.potato.s4u_potato import S4UPotato
from winxploit.modules.escalation.potato.silver_potato import SilverPotato
from winxploit.modules.escalation.potato.sweet_potato import SweetPotato

__all__ = [
    # Engine and infrastructure
    "PotatoEngine",
    "PotatoModuleBase",
    "BinaryManager",
    "ReflectiveLoader",
    # Individual variants (ordered by recommendation priority)
    "GodPotato",
    "CoercedPotato",
    "S4UPotato",
    "GenericPotato",
    "LocalPotato",
    "SweetPotato",
    "EfsPotato",
    "SilverPotato",
    "RoguePotato",
    "JuicyPotato",
    "RottenPotato",
    "HotPotato",
]
