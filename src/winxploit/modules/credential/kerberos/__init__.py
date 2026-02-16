"""
winxploit.modules.credential.kerberos - Kerberos Attack Modules
=================================================================

This package provides modules for attacking Kerberos authentication in
Active Directory environments:

- **kerberoast** -- Request TGS tickets for SPN-registered accounts and
  extract hashes for offline cracking (T1558.003).
- **asreproast** -- AS-REP Roasting for accounts without Kerberos
  pre-authentication (T1558.004).
- **dcsync** -- DCSync via MS-DRSR replication to extract NTLM hashes
  from Domain Controllers (T1003.006).
- **ticket_extract** -- Extract Kerberos tickets from LSASS memory and
  export as ccache/kirbi (T1558).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.credential.kerberos.asreproast import ASREPRoastModule
from winxploit.modules.credential.kerberos.dcsync import DCSyncModule
from winxploit.modules.credential.kerberos.kerberoast import KerberoastModule
from winxploit.modules.credential.kerberos.ticket_extract import TicketExtractModule

__all__ = [
    "ASREPRoastModule",
    "DCSyncModule",
    "KerberoastModule",
    "TicketExtractModule",
]
