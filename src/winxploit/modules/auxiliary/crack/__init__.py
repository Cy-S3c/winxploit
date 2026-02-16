"""
winxploit.modules.auxiliary.crack - Hash Cracking Integration
==============================================================

This package provides modules for offline password hash cracking,
integrating with industry-standard tools (Hashcat, John the Ripper)
and managing the complete cracking workflow from hash export through
result import.

Modules
-------

Cracking Engines:
    :class:`HashcatModule`  -- GPU-accelerated cracking via Hashcat.
    :class:`JohnModule`     -- CPU-based cracking via John the Ripper.

Workflow Utilities:
    :class:`HashExporterModule`   -- Export hashes from the credential
        store in tool-specific formats.
    :class:`ResultImporterModule` -- Import cracked passwords from
        potfiles back into the credential store.

Wordlist Management:
    :class:`WordlistManager`       -- Standalone utility for wordlist
        discovery, generation, and combination.
    :class:`WordlistManagerModule` -- Module wrapper exposing wordlist
        management via the standard module interface.

Typical Workflow::

    # 1. Export hashes from credential store
    use auxiliary/crack/hash_exporter
    set CRED_TYPE ntlm
    set OUTPUT_FILE /tmp/hashes.txt
    set OUTPUT_FORMAT hashcat
    run

    # 2. Crack with hashcat
    use auxiliary/crack/hashcat
    set HASH_FILE /tmp/hashes.txt
    set HASH_TYPE ntlm
    set ATTACK_MODE dictionary
    set WORDLIST /usr/share/wordlists/rockyou.txt
    run

    # 3. Import cracked results
    use auxiliary/crack/result_importer
    set POTFILE ~/.hashcat/hashcat.potfile
    set SOURCE hashcat
    run

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.modules.auxiliary.crack.hash_exporter import HashExporterModule
from winxploit.modules.auxiliary.crack.hashcat_module import HashcatModule
from winxploit.modules.auxiliary.crack.john_module import JohnModule
from winxploit.modules.auxiliary.crack.result_importer import ResultImporterModule
from winxploit.modules.auxiliary.crack.wordlist_manager import (
    WordlistManager,
    WordlistManagerModule,
)

__all__ = [
    # Cracking engines
    "HashcatModule",
    "JohnModule",
    # Workflow utilities
    "HashExporterModule",
    "ResultImporterModule",
    # Wordlist management
    "WordlistManager",
    "WordlistManagerModule",
]
