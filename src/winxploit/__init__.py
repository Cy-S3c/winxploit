"""
Winxploit - Windows Privilege Escalation Framework
===================================================

A unified, Linux-based Windows privilege escalation framework for authorized
penetration testing, CTF competitions, and offensive security research.

Maintained by Hackchive Labs (Penetration Testing Department).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

__title__ = "winxploit"
__version__ = "0.1.0"
__author__ = "Hackchive Labs"
__author_email__ = "contact@hackchive.com"
__description__ = (
    "Unified Linux-based Windows privilege escalation framework "
    "for authorized penetration testing and offensive security research."
)
__url__ = "https://github.com/Cy-S3c/Winxploit"
__license__ = "Proprietary"

VERSION_INFO: tuple[int, int, int] = (0, 1, 0)
VERSION_STRING: str = ".".join(str(v) for v in VERSION_INFO)

__all__: list[str] = [
    "__title__",
    "__version__",
    "__author__",
    "__author_email__",
    "__description__",
    "__url__",
    "__license__",
    "VERSION_INFO",
    "VERSION_STRING",
]
