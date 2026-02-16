"""
winxploit.modules.ad.adcs - Active Directory Certificate Services Attacks
==========================================================================

This package implements the complete suite of ADCS (Active Directory
Certificate Services) attack techniques, commonly known as **ESC1
through ESC13**, based on the SpecterOps "Certified Pre-Owned" research
and subsequent community discoveries.

Utility:
    :class:`CertipyWrapper` -- Wraps the Certipy tool for ADCS operations.

Enumeration:
    :class:`ADCSEnumerator` -- Enumerate CAs, templates, and vulnerabilities.

Exploitation Modules (ESC1-ESC13):
    - :class:`ESC1Module`  -- Enrollee supplies SAN with client auth EKU
    - :class:`ESC2Module`  -- Any Purpose EKU or no EKU template
    - :class:`ESC3Module`  -- Enrollment agent certificate abuse (two-stage)
    - :class:`ESC4Module`  -- Writable certificate template ACLs
    - :class:`ESC5Module`  -- Writable PKI object ACLs
    - :class:`ESC6Module`  -- EDITF_ATTRIBUTESUBJECTALTNAME2 CA flag
    - :class:`ESC7Module`  -- ManageCA / ManageCertificates permissions
    - :class:`ESC8Module`  -- NTLM relay to HTTP web enrollment
    - :class:`ESC9Module`  -- CT_FLAG_NO_SECURITY_EXTENSION flag
    - :class:`ESC10Module` -- Weak certificate mapping (strong vs weak)
    - :class:`ESC11Module` -- NTLM relay to ICPR RPC endpoint
    - :class:`ESC12Module` -- CA PKCS#12 private key access (Golden Cert)
    - :class:`ESC13Module` -- OID group link abuse via issuance policy

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.ad.adcs.certipy_wrapper import CertipyWrapper
from winxploit.modules.ad.adcs.enumerator import ADCSEnumerator
from winxploit.modules.ad.adcs.esc1 import ESC1Module
from winxploit.modules.ad.adcs.esc2 import ESC2Module
from winxploit.modules.ad.adcs.esc3 import ESC3Module
from winxploit.modules.ad.adcs.esc4 import ESC4Module
from winxploit.modules.ad.adcs.esc5 import ESC5Module
from winxploit.modules.ad.adcs.esc6 import ESC6Module
from winxploit.modules.ad.adcs.esc7 import ESC7Module
from winxploit.modules.ad.adcs.esc8 import ESC8Module
from winxploit.modules.ad.adcs.esc9 import ESC9Module
from winxploit.modules.ad.adcs.esc10 import ESC10Module
from winxploit.modules.ad.adcs.esc11 import ESC11Module
from winxploit.modules.ad.adcs.esc12 import ESC12Module
from winxploit.modules.ad.adcs.esc13 import ESC13Module

__all__ = [
    # Utility
    "CertipyWrapper",
    # Enumeration
    "ADCSEnumerator",
    # ESC modules (ordered by number)
    "ESC1Module",
    "ESC2Module",
    "ESC3Module",
    "ESC4Module",
    "ESC5Module",
    "ESC6Module",
    "ESC7Module",
    "ESC8Module",
    "ESC9Module",
    "ESC10Module",
    "ESC11Module",
    "ESC12Module",
    "ESC13Module",
]
