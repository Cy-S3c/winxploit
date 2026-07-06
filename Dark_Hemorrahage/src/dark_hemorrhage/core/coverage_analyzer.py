"""Coverage & Gap Analyzer.

Tracks what has and hasn't been tested across all agents and tools,
maps against OWASP WSTG test cases, and generates coverage reports
with gap analysis and compliance framework comparisons.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# OWASP WSTG Test Case Registry
# ---------------------------------------------------------------------------

class WSTGCategory(str, Enum):
    """OWASP Web Security Testing Guide categories."""

    INFO = "WSTG-INFO"
    CONF = "WSTG-CONF"
    IDNT = "WSTG-IDNT"
    ATHN = "WSTG-ATHN"
    ATHZ = "WSTG-ATHZ"
    SESS = "WSTG-SESS"
    INPV = "WSTG-INPV"
    ERRH = "WSTG-ERRH"
    CRYP = "WSTG-CRYP"
    BUSL = "WSTG-BUSL"
    CLNT = "WSTG-CLNT"
    APIT = "WSTG-APIT"


# Comprehensive OWASP WSTG v4.2 test case definitions
WSTG_TEST_CASES: dict[str, dict[str, Any]] = {
    # Information Gathering
    "WSTG-INFO-01": {"name": "Conduct Search Engine Discovery Reconnaissance", "category": WSTGCategory.INFO},
    "WSTG-INFO-02": {"name": "Fingerprint Web Server", "category": WSTGCategory.INFO},
    "WSTG-INFO-03": {"name": "Review Webserver Metafiles for Information Leakage", "category": WSTGCategory.INFO},
    "WSTG-INFO-04": {"name": "Enumerate Applications on Webserver", "category": WSTGCategory.INFO},
    "WSTG-INFO-05": {"name": "Review Webpage Content for Information Leakage", "category": WSTGCategory.INFO},
    "WSTG-INFO-06": {"name": "Identify Application Entry Points", "category": WSTGCategory.INFO},
    "WSTG-INFO-07": {"name": "Map Execution Paths Through Application", "category": WSTGCategory.INFO},
    "WSTG-INFO-08": {"name": "Fingerprint Web Application Framework", "category": WSTGCategory.INFO},
    "WSTG-INFO-09": {"name": "Fingerprint Web Application", "category": WSTGCategory.INFO},
    "WSTG-INFO-10": {"name": "Map Application Architecture", "category": WSTGCategory.INFO},
    # Configuration and Deployment Management
    "WSTG-CONF-01": {"name": "Test Network Infrastructure Configuration", "category": WSTGCategory.CONF},
    "WSTG-CONF-02": {"name": "Test Application Platform Configuration", "category": WSTGCategory.CONF},
    "WSTG-CONF-03": {"name": "Test File Extensions Handling for Sensitive Information", "category": WSTGCategory.CONF},
    "WSTG-CONF-04": {"name": "Review Old Backup and Unreferenced Files", "category": WSTGCategory.CONF},
    "WSTG-CONF-05": {"name": "Enumerate Infrastructure and Application Admin Interfaces", "category": WSTGCategory.CONF},
    "WSTG-CONF-06": {"name": "Test HTTP Methods", "category": WSTGCategory.CONF},
    "WSTG-CONF-07": {"name": "Test HTTP Strict Transport Security", "category": WSTGCategory.CONF},
    "WSTG-CONF-08": {"name": "Test RIA Cross Domain Policy", "category": WSTGCategory.CONF},
    "WSTG-CONF-09": {"name": "Test File Permission", "category": WSTGCategory.CONF},
    "WSTG-CONF-10": {"name": "Test for Subdomain Takeover", "category": WSTGCategory.CONF},
    "WSTG-CONF-11": {"name": "Test Cloud Storage", "category": WSTGCategory.CONF},
    "WSTG-CONF-12": {"name": "Test for Content Security Policy", "category": WSTGCategory.CONF},
    # Identity Management
    "WSTG-IDNT-01": {"name": "Test Role Definitions", "category": WSTGCategory.IDNT},
    "WSTG-IDNT-02": {"name": "Test User Registration Process", "category": WSTGCategory.IDNT},
    "WSTG-IDNT-03": {"name": "Test Account Provisioning Process", "category": WSTGCategory.IDNT},
    "WSTG-IDNT-04": {"name": "Testing for Account Enumeration", "category": WSTGCategory.IDNT},
    "WSTG-IDNT-05": {"name": "Testing for Weak or Unenforced Username Policy", "category": WSTGCategory.IDNT},
    # Authentication
    "WSTG-ATHN-01": {"name": "Testing for Credentials Transported over Encrypted Channel", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-02": {"name": "Testing for Default Credentials", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-03": {"name": "Testing for Weak Lock Out Mechanism", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-04": {"name": "Testing for Bypassing Authentication Schema", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-05": {"name": "Testing for Vulnerable Remember Password", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-06": {"name": "Testing for Browser Cache Weaknesses", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-07": {"name": "Testing for Weak Password Policy", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-08": {"name": "Testing for Weak Security Question Answer", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-09": {"name": "Testing for Weak Password Change or Reset Functionalities", "category": WSTGCategory.ATHN},
    "WSTG-ATHN-10": {"name": "Testing for Weaker Authentication in Alternative Channel", "category": WSTGCategory.ATHN},
    # Authorization
    "WSTG-ATHZ-01": {"name": "Testing Directory Traversal File Include", "category": WSTGCategory.ATHZ},
    "WSTG-ATHZ-02": {"name": "Testing for Bypassing Authorization Schema", "category": WSTGCategory.ATHZ},
    "WSTG-ATHZ-03": {"name": "Testing for Privilege Escalation", "category": WSTGCategory.ATHZ},
    "WSTG-ATHZ-04": {"name": "Testing for Insecure Direct Object References", "category": WSTGCategory.ATHZ},
    # Session Management
    "WSTG-SESS-01": {"name": "Testing for Session Management Schema", "category": WSTGCategory.SESS},
    "WSTG-SESS-02": {"name": "Testing for Cookies Attributes", "category": WSTGCategory.SESS},
    "WSTG-SESS-03": {"name": "Testing for Session Fixation", "category": WSTGCategory.SESS},
    "WSTG-SESS-04": {"name": "Testing for Exposed Session Variables", "category": WSTGCategory.SESS},
    "WSTG-SESS-05": {"name": "Testing for Cross Site Request Forgery", "category": WSTGCategory.SESS},
    "WSTG-SESS-06": {"name": "Testing for Logout Functionality", "category": WSTGCategory.SESS},
    "WSTG-SESS-07": {"name": "Testing Session Timeout", "category": WSTGCategory.SESS},
    "WSTG-SESS-08": {"name": "Testing for Session Puzzling", "category": WSTGCategory.SESS},
    "WSTG-SESS-09": {"name": "Testing for Session Hijacking", "category": WSTGCategory.SESS},
    # Input Validation
    "WSTG-INPV-01": {"name": "Testing for Reflected Cross Site Scripting", "category": WSTGCategory.INPV},
    "WSTG-INPV-02": {"name": "Testing for Stored Cross Site Scripting", "category": WSTGCategory.INPV},
    "WSTG-INPV-03": {"name": "Testing for HTTP Verb Tampering", "category": WSTGCategory.INPV},
    "WSTG-INPV-04": {"name": "Testing for HTTP Parameter Pollution", "category": WSTGCategory.INPV},
    "WSTG-INPV-05": {"name": "Testing for SQL Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-06": {"name": "Testing for LDAP Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-07": {"name": "Testing for XML Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-08": {"name": "Testing for SSI Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-09": {"name": "Testing for XPath Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-10": {"name": "Testing for IMAP SMTP Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-11": {"name": "Testing for Code Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-12": {"name": "Testing for Command Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-13": {"name": "Testing for Format String Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-14": {"name": "Testing for Incubated Vulnerability", "category": WSTGCategory.INPV},
    "WSTG-INPV-15": {"name": "Testing for HTTP Splitting Smuggling", "category": WSTGCategory.INPV},
    "WSTG-INPV-16": {"name": "Testing for HTTP Incoming Requests", "category": WSTGCategory.INPV},
    "WSTG-INPV-17": {"name": "Testing for Host Header Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-18": {"name": "Testing for Server-side Template Injection", "category": WSTGCategory.INPV},
    "WSTG-INPV-19": {"name": "Testing for Server-Side Request Forgery", "category": WSTGCategory.INPV},
    # Error Handling
    "WSTG-ERRH-01": {"name": "Testing for Improper Error Handling", "category": WSTGCategory.ERRH},
    "WSTG-ERRH-02": {"name": "Testing for Stack Traces", "category": WSTGCategory.ERRH},
    # Cryptography
    "WSTG-CRYP-01": {"name": "Testing for Weak Transport Layer Security", "category": WSTGCategory.CRYP},
    "WSTG-CRYP-02": {"name": "Testing for Padding Oracle", "category": WSTGCategory.CRYP},
    "WSTG-CRYP-03": {"name": "Testing for Sensitive Information Sent via Unencrypted Channels", "category": WSTGCategory.CRYP},
    "WSTG-CRYP-04": {"name": "Testing for Weak Encryption", "category": WSTGCategory.CRYP},
    # Business Logic
    "WSTG-BUSL-01": {"name": "Test Business Logic Data Validation", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-02": {"name": "Test Ability to Forge Requests", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-03": {"name": "Test Integrity Checks", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-04": {"name": "Test for Process Timing", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-05": {"name": "Test Number of Times a Function Can Be Used Limits", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-06": {"name": "Testing for the Circumvention of Work Flows", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-07": {"name": "Test Defenses Against Application Misuse", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-08": {"name": "Test Upload of Unexpected File Types", "category": WSTGCategory.BUSL},
    "WSTG-BUSL-09": {"name": "Test Upload of Malicious Files", "category": WSTGCategory.BUSL},
    # Client-side
    "WSTG-CLNT-01": {"name": "Testing for DOM-Based Cross Site Scripting", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-02": {"name": "Testing for JavaScript Execution", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-03": {"name": "Testing for HTML Injection", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-04": {"name": "Testing for Client-side URL Redirect", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-05": {"name": "Testing for CSS Injection", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-06": {"name": "Testing for Client-side Resource Manipulation", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-07": {"name": "Testing Cross Origin Resource Sharing", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-08": {"name": "Testing for Cross Site Flashing", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-09": {"name": "Testing for Clickjacking", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-10": {"name": "Testing WebSockets", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-11": {"name": "Testing Web Messaging", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-12": {"name": "Testing Browser Storage", "category": WSTGCategory.CLNT},
    "WSTG-CLNT-13": {"name": "Testing for Cross Site Script Inclusion", "category": WSTGCategory.CLNT},
    # API Testing
    "WSTG-APIT-01": {"name": "Testing GraphQL", "category": WSTGCategory.APIT},
    "WSTG-APIT-02": {"name": "Testing REST API", "category": WSTGCategory.APIT},
    "WSTG-APIT-03": {"name": "Testing SOAP API", "category": WSTGCategory.APIT},
}


# ---------------------------------------------------------------------------
# Compliance Framework Mappings
# ---------------------------------------------------------------------------

class ComplianceFramework(str, Enum):
    """Supported compliance frameworks."""

    OWASP_ASVS = "owasp_asvs"
    PCI_DSS = "pci_dss"
    NIST_800_53 = "nist_800_53"
    CIS_BENCHMARK = "cis_benchmark"


# Maps compliance requirements to WSTG test cases
COMPLIANCE_MAPPINGS: dict[str, dict[str, list[str]]] = {
    ComplianceFramework.OWASP_ASVS.value: {
        "V1-Architecture": ["WSTG-INFO-10", "WSTG-CONF-01"],
        "V2-Authentication": [
            "WSTG-ATHN-01", "WSTG-ATHN-02", "WSTG-ATHN-03",
            "WSTG-ATHN-04", "WSTG-ATHN-05", "WSTG-ATHN-06",
            "WSTG-ATHN-07", "WSTG-ATHN-08", "WSTG-ATHN-09",
            "WSTG-ATHN-10",
        ],
        "V3-Session": [
            "WSTG-SESS-01", "WSTG-SESS-02", "WSTG-SESS-03",
            "WSTG-SESS-04", "WSTG-SESS-05", "WSTG-SESS-06",
            "WSTG-SESS-07", "WSTG-SESS-08", "WSTG-SESS-09",
        ],
        "V4-Access-Control": [
            "WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-03",
            "WSTG-ATHZ-04",
        ],
        "V5-Validation": [
            "WSTG-INPV-01", "WSTG-INPV-02", "WSTG-INPV-03",
            "WSTG-INPV-04", "WSTG-INPV-05", "WSTG-INPV-06",
            "WSTG-INPV-07", "WSTG-INPV-08", "WSTG-INPV-09",
            "WSTG-INPV-10", "WSTG-INPV-11", "WSTG-INPV-12",
            "WSTG-INPV-13", "WSTG-INPV-14", "WSTG-INPV-15",
            "WSTG-INPV-16", "WSTG-INPV-17", "WSTG-INPV-18",
            "WSTG-INPV-19",
        ],
        "V6-Cryptography": [
            "WSTG-CRYP-01", "WSTG-CRYP-02", "WSTG-CRYP-03",
            "WSTG-CRYP-04",
        ],
        "V7-Error-Handling": ["WSTG-ERRH-01", "WSTG-ERRH-02"],
        "V8-Data-Protection": ["WSTG-CRYP-03", "WSTG-CONF-09"],
        "V9-Communications": ["WSTG-CRYP-01", "WSTG-CONF-07"],
        "V10-Malicious-Code": ["WSTG-CLNT-01", "WSTG-CLNT-02", "WSTG-CLNT-13"],
        "V11-Business-Logic": [
            "WSTG-BUSL-01", "WSTG-BUSL-02", "WSTG-BUSL-03",
            "WSTG-BUSL-04", "WSTG-BUSL-05", "WSTG-BUSL-06",
            "WSTG-BUSL-07", "WSTG-BUSL-08", "WSTG-BUSL-09",
        ],
        "V13-API": ["WSTG-APIT-01", "WSTG-APIT-02", "WSTG-APIT-03"],
        "V14-Configuration": [
            "WSTG-CONF-01", "WSTG-CONF-02", "WSTG-CONF-03",
            "WSTG-CONF-04", "WSTG-CONF-05", "WSTG-CONF-06",
            "WSTG-CONF-07", "WSTG-CONF-08", "WSTG-CONF-09",
            "WSTG-CONF-10", "WSTG-CONF-11", "WSTG-CONF-12",
        ],
    },
    ComplianceFramework.PCI_DSS.value: {
        "Req-2-Default-Config": ["WSTG-ATHN-02", "WSTG-CONF-01", "WSTG-CONF-02", "WSTG-CONF-05"],
        "Req-3-Stored-Data": ["WSTG-CRYP-03", "WSTG-CRYP-04"],
        "Req-4-Encryption-Transit": ["WSTG-CRYP-01", "WSTG-CONF-07"],
        "Req-6-Secure-Development": [
            "WSTG-INPV-01", "WSTG-INPV-02", "WSTG-INPV-05",
            "WSTG-INPV-11", "WSTG-INPV-12", "WSTG-INPV-19",
            "WSTG-ATHZ-01", "WSTG-ATHZ-02",
        ],
        "Req-7-Access-Control": ["WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-ATHZ-04"],
        "Req-8-Authentication": [
            "WSTG-ATHN-01", "WSTG-ATHN-03", "WSTG-ATHN-04",
            "WSTG-ATHN-07", "WSTG-SESS-01", "WSTG-SESS-07",
        ],
        "Req-10-Logging": ["WSTG-ERRH-01", "WSTG-ERRH-02"],
        "Req-11-Testing": ["WSTG-INFO-01", "WSTG-INFO-02", "WSTG-INFO-04"],
    },
    ComplianceFramework.NIST_800_53.value: {
        "AC-Access-Control": [
            "WSTG-ATHN-01", "WSTG-ATHN-02", "WSTG-ATHN-03",
            "WSTG-ATHN-04", "WSTG-ATHZ-01", "WSTG-ATHZ-02",
            "WSTG-ATHZ-03", "WSTG-ATHZ-04",
        ],
        "AU-Audit": ["WSTG-ERRH-01", "WSTG-ERRH-02"],
        "IA-Identification": [
            "WSTG-IDNT-01", "WSTG-IDNT-02", "WSTG-IDNT-03",
            "WSTG-IDNT-04", "WSTG-IDNT-05",
        ],
        "SC-System-Communications": [
            "WSTG-CRYP-01", "WSTG-CRYP-02", "WSTG-CRYP-03",
            "WSTG-CRYP-04", "WSTG-CONF-07",
        ],
        "SI-System-Integrity": [
            "WSTG-INPV-01", "WSTG-INPV-02", "WSTG-INPV-05",
            "WSTG-INPV-11", "WSTG-INPV-12",
        ],
        "CM-Configuration": [
            "WSTG-CONF-01", "WSTG-CONF-02", "WSTG-CONF-03",
            "WSTG-CONF-04", "WSTG-CONF-05", "WSTG-CONF-06",
        ],
    },
    ComplianceFramework.CIS_BENCHMARK.value: {
        "CIS-1-Install-Config": ["WSTG-CONF-01", "WSTG-CONF-02"],
        "CIS-2-Logging": ["WSTG-ERRH-01", "WSTG-ERRH-02"],
        "CIS-3-Network": ["WSTG-CRYP-01", "WSTG-CONF-07"],
        "CIS-4-Access": [
            "WSTG-ATHN-01", "WSTG-ATHN-02", "WSTG-ATHN-07",
            "WSTG-ATHZ-02", "WSTG-ATHZ-03",
        ],
    },
}


# ---------------------------------------------------------------------------
# Agent/Tool to WSTG Mapping
# ---------------------------------------------------------------------------

# Default mapping of agents/tools to WSTG test cases they cover
DEFAULT_TOOL_COVERAGE: dict[str, list[str]] = {
    # Recon / Info Gathering agents
    "recon_agent": [
        "WSTG-INFO-01", "WSTG-INFO-02", "WSTG-INFO-03", "WSTG-INFO-04",
        "WSTG-INFO-05", "WSTG-INFO-06", "WSTG-INFO-07", "WSTG-INFO-08",
        "WSTG-INFO-09", "WSTG-INFO-10",
    ],
    # Configuration scanner
    "config_scanner": [
        "WSTG-CONF-01", "WSTG-CONF-02", "WSTG-CONF-03", "WSTG-CONF-04",
        "WSTG-CONF-05", "WSTG-CONF-06", "WSTG-CONF-07", "WSTG-CONF-08",
        "WSTG-CONF-09", "WSTG-CONF-10", "WSTG-CONF-11", "WSTG-CONF-12",
    ],
    # Authentication tester
    "auth_tester": [
        "WSTG-ATHN-01", "WSTG-ATHN-02", "WSTG-ATHN-03", "WSTG-ATHN-04",
        "WSTG-ATHN-05", "WSTG-ATHN-06", "WSTG-ATHN-07", "WSTG-ATHN-08",
        "WSTG-ATHN-09", "WSTG-ATHN-10",
    ],
    # Authorization tester
    "authz_tester": [
        "WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-ATHZ-04",
    ],
    # Identity tester
    "identity_tester": [
        "WSTG-IDNT-01", "WSTG-IDNT-02", "WSTG-IDNT-03",
        "WSTG-IDNT-04", "WSTG-IDNT-05",
    ],
    # Session tester
    "session_tester": [
        "WSTG-SESS-01", "WSTG-SESS-02", "WSTG-SESS-03", "WSTG-SESS-04",
        "WSTG-SESS-05", "WSTG-SESS-06", "WSTG-SESS-07", "WSTG-SESS-08",
        "WSTG-SESS-09",
    ],
    # Injection scanner (input validation)
    "injection_scanner": [
        "WSTG-INPV-01", "WSTG-INPV-02", "WSTG-INPV-03", "WSTG-INPV-04",
        "WSTG-INPV-05", "WSTG-INPV-06", "WSTG-INPV-07", "WSTG-INPV-08",
        "WSTG-INPV-09", "WSTG-INPV-10", "WSTG-INPV-11", "WSTG-INPV-12",
        "WSTG-INPV-13", "WSTG-INPV-14", "WSTG-INPV-15", "WSTG-INPV-16",
        "WSTG-INPV-17", "WSTG-INPV-18", "WSTG-INPV-19",
    ],
    # Error handling analyzer
    "error_analyzer": ["WSTG-ERRH-01", "WSTG-ERRH-02"],
    # Cryptography scanner
    "crypto_scanner": [
        "WSTG-CRYP-01", "WSTG-CRYP-02", "WSTG-CRYP-03", "WSTG-CRYP-04",
    ],
    # Business logic tester
    "business_logic_tester": [
        "WSTG-BUSL-01", "WSTG-BUSL-02", "WSTG-BUSL-03",
        "WSTG-BUSL-04", "WSTG-BUSL-05", "WSTG-BUSL-06",
        "WSTG-BUSL-07", "WSTG-BUSL-08", "WSTG-BUSL-09",
    ],
    # Client-side tester
    "client_side_tester": [
        "WSTG-CLNT-01", "WSTG-CLNT-02", "WSTG-CLNT-03", "WSTG-CLNT-04",
        "WSTG-CLNT-05", "WSTG-CLNT-06", "WSTG-CLNT-07", "WSTG-CLNT-08",
        "WSTG-CLNT-09", "WSTG-CLNT-10", "WSTG-CLNT-11", "WSTG-CLNT-12",
        "WSTG-CLNT-13",
    ],
    # API tester
    "api_tester": ["WSTG-APIT-01", "WSTG-APIT-02", "WSTG-APIT-03"],
    # SCA / Supply chain (MONOCYTE)
    "monocyte": [],  # SCA doesn't map directly to WSTG, tracked separately
    "sca_scanner": [],
}


# ---------------------------------------------------------------------------
# Pydantic Models for Coverage Reports
# ---------------------------------------------------------------------------

class CoverageGap(BaseModel):
    """A gap in test coverage."""

    test_id: str = Field(description="WSTG test case ID")
    test_name: str = Field(description="Human-readable test name")
    category: str = Field(description="WSTG category")
    covered_by: list[str] = Field(default_factory=list, description="Tools/agents that cover this test")
    was_executed: bool = Field(default=False, description="Whether this test was actually run")
    reason_skipped: str = Field(default="", description="Why the test was not executed")
    risk_if_untested: str = Field(default="medium", description="Risk level if this test is skipped")

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class CategoryCoverage(BaseModel):
    """Coverage statistics for a single WSTG category."""

    category_id: str = Field(description="Category identifier")
    category_name: str = Field(description="Human-readable category name")
    total_tests: int = Field(default=0)
    covered_tests: int = Field(default=0, description="Tests with at least one tool mapping")
    executed_tests: int = Field(default=0, description="Tests actually run in engagement")
    coverage_pct: float = Field(default=0.0, description="Coverage percentage (0-100)")
    execution_pct: float = Field(default=0.0, description="Execution percentage (0-100)")
    gaps: list[str] = Field(default_factory=list, description="Test IDs not covered/executed")


class ComplianceCoverage(BaseModel):
    """Coverage against a compliance framework."""

    framework: str = Field(description="Compliance framework name")
    total_requirements: int = Field(default=0)
    covered_requirements: int = Field(default=0)
    coverage_pct: float = Field(default=0.0)
    gaps: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Requirement -> list of uncovered WSTG test IDs",
    )


class CoverageReport(BaseModel):
    """Complete coverage report with gap analysis."""

    engagement_id: str = Field(default="", description="Engagement identifier")
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    total_tests: int = Field(default=0, description="Total WSTG test cases")
    covered_tests: int = Field(default=0, description="Tests covered by at least one tool")
    executed_tests: int = Field(default=0, description="Tests actually executed")
    coverage_pct: float = Field(default=0.0, description="Theoretical coverage (0-100)")
    execution_pct: float = Field(default=0.0, description="Actual execution coverage (0-100)")
    by_category: dict[str, CategoryCoverage] = Field(
        default_factory=dict,
        description="Coverage breakdown by WSTG category",
    )
    gaps: list[CoverageGap] = Field(
        default_factory=list,
        description="Identified coverage gaps",
    )
    compliance: dict[str, ComplianceCoverage] = Field(
        default_factory=dict,
        description="Coverage against compliance frameworks",
    )
    recommendations: list[str] = Field(
        default_factory=list,
        description="Recommended actions to improve coverage",
    )
    tool_summary: dict[str, int] = Field(
        default_factory=dict,
        description="Number of test cases each tool covers",
    )


# ---------------------------------------------------------------------------
# Test Execution Tracking
# ---------------------------------------------------------------------------

@dataclass
class TestExecution:
    """Record of a test case execution."""

    test_id: str
    tool: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "completed"  # completed, failed, skipped, error
    findings_count: int = 0
    duration_seconds: float = 0.0
    notes: str = ""


# ---------------------------------------------------------------------------
# Coverage Analyzer
# ---------------------------------------------------------------------------

class CoverageAnalyzer:
    """Tracks and analyzes security testing coverage across agents and tools.

    Maps all OWASP WSTG test cases to which agent/tool covers them,
    tracks actual execution, identifies gaps, and generates reports
    with compliance framework comparisons.
    """

    CATEGORY_NAMES = {
        WSTGCategory.INFO: "Information Gathering",
        WSTGCategory.CONF: "Configuration and Deployment Management",
        WSTGCategory.IDNT: "Identity Management",
        WSTGCategory.ATHN: "Authentication",
        WSTGCategory.ATHZ: "Authorization",
        WSTGCategory.SESS: "Session Management",
        WSTGCategory.INPV: "Input Validation",
        WSTGCategory.ERRH: "Error Handling",
        WSTGCategory.CRYP: "Cryptography",
        WSTGCategory.BUSL: "Business Logic",
        WSTGCategory.CLNT: "Client-side",
        WSTGCategory.APIT: "API Testing",
    }

    def __init__(
        self,
        tool_coverage: dict[str, list[str]] | None = None,
        wstg_test_cases: dict[str, dict[str, Any]] | None = None,
    ):
        """Initialize the coverage analyzer.

        Args:
            tool_coverage: Mapping of tool/agent names to WSTG test case IDs.
            wstg_test_cases: Override WSTG test case definitions.
        """
        self.tool_coverage = tool_coverage if tool_coverage is not None else dict(DEFAULT_TOOL_COVERAGE)
        self.test_cases = wstg_test_cases if wstg_test_cases is not None else dict(WSTG_TEST_CASES)
        self.executions: list[TestExecution] = []
        self._coverage_map: dict[str, list[str]] = {}  # test_id -> [tools]
        self._rebuild_coverage_map()

    def _rebuild_coverage_map(self) -> None:
        """Build reverse mapping: test_id -> list of tools that cover it."""
        self._coverage_map.clear()
        for tool, test_ids in self.tool_coverage.items():
            for test_id in test_ids:
                if test_id not in self._coverage_map:
                    self._coverage_map[test_id] = []
                if tool not in self._coverage_map[test_id]:
                    self._coverage_map[test_id].append(tool)

    def register_tool(self, tool_name: str, test_ids: list[str]) -> None:
        """Register a tool/agent and the test cases it covers.

        Args:
            tool_name: Name of the tool or agent.
            test_ids: List of WSTG test case IDs it covers.
        """
        self.tool_coverage[tool_name] = list(test_ids)
        self._rebuild_coverage_map()

    def unregister_tool(self, tool_name: str) -> None:
        """Remove a tool/agent from coverage tracking."""
        self.tool_coverage.pop(tool_name, None)
        self._rebuild_coverage_map()

    def record_execution(
        self,
        test_id: str,
        tool: str,
        status: str = "completed",
        findings_count: int = 0,
        duration_seconds: float = 0.0,
        notes: str = "",
    ) -> TestExecution:
        """Record that a test case was executed.

        Args:
            test_id: WSTG test case ID.
            tool: Tool/agent that executed it.
            status: Execution status (completed, failed, skipped, error).
            findings_count: Number of findings from this test.
            duration_seconds: Time taken.
            notes: Additional notes.

        Returns:
            TestExecution record.
        """
        execution = TestExecution(
            test_id=test_id,
            tool=tool,
            status=status,
            findings_count=findings_count,
            duration_seconds=duration_seconds,
            notes=notes,
        )
        self.executions.append(execution)
        return execution

    def get_executed_test_ids(self) -> set[str]:
        """Get set of test IDs that have been executed successfully."""
        return {
            e.test_id for e in self.executions
            if e.status in ("completed", "failed")  # failed still means it ran
        }

    def get_covered_test_ids(self) -> set[str]:
        """Get set of test IDs covered by at least one tool."""
        return set(self._coverage_map.keys())

    def get_uncovered_test_ids(self) -> set[str]:
        """Get test IDs not covered by any tool."""
        all_ids = set(self.test_cases.keys())
        covered = self.get_covered_test_ids()
        return all_ids - covered

    def get_unexecuted_test_ids(self) -> set[str]:
        """Get test IDs covered but not yet executed."""
        covered = self.get_covered_test_ids()
        executed = self.get_executed_test_ids()
        return covered - executed

    def get_category_test_ids(self, category: WSTGCategory) -> set[str]:
        """Get all test IDs for a given WSTG category."""
        return {
            test_id for test_id, info in self.test_cases.items()
            if info.get("category") == category
        }

    def calculate_coverage(self) -> tuple[int, int, float]:
        """Calculate overall coverage percentage.

        Returns:
            Tuple of (total_tests, covered_tests, coverage_pct).
        """
        total = len(self.test_cases)
        covered = len(self.get_covered_test_ids())
        pct = (covered / total * 100) if total > 0 else 0.0
        return total, covered, round(pct, 2)

    def calculate_execution_coverage(self) -> tuple[int, int, float]:
        """Calculate execution coverage percentage.

        Returns:
            Tuple of (total_tests, executed_tests, execution_pct).
        """
        total = len(self.test_cases)
        executed = len(self.get_executed_test_ids())
        pct = (executed / total * 100) if total > 0 else 0.0
        return total, executed, round(pct, 2)

    def get_category_coverage(self, category: WSTGCategory) -> CategoryCoverage:
        """Get coverage statistics for a single category."""
        cat_tests = self.get_category_test_ids(category)
        covered = cat_tests & self.get_covered_test_ids()
        executed = cat_tests & self.get_executed_test_ids()
        total = len(cat_tests)
        gaps = list(cat_tests - covered)

        return CategoryCoverage(
            category_id=category.value,
            category_name=self.CATEGORY_NAMES.get(category, category.value),
            total_tests=total,
            covered_tests=len(covered),
            executed_tests=len(executed),
            coverage_pct=round(len(covered) / total * 100, 2) if total > 0 else 0.0,
            execution_pct=round(len(executed) / total * 100, 2) if total > 0 else 0.0,
            gaps=sorted(gaps),
        )

    def identify_gaps(self) -> list[CoverageGap]:
        """Identify all coverage gaps with risk assessment."""
        gaps: list[CoverageGap] = []
        executed = self.get_executed_test_ids()
        covered = self.get_covered_test_ids()

        # High-risk uncovered tests
        HIGH_RISK_PATTERNS = {
            "WSTG-INPV": "high",    # Injection tests
            "WSTG-ATHN": "high",    # Authentication
            "WSTG-ATHZ": "high",    # Authorization
            "WSTG-CRYP": "high",    # Cryptography
            "WSTG-SESS": "medium",  # Session
            "WSTG-CONF": "medium",  # Configuration
            "WSTG-BUSL": "medium",  # Business logic
            "WSTG-ERRH": "low",     # Error handling
            "WSTG-INFO": "low",     # Information gathering
            "WSTG-CLNT": "medium",  # Client-side
            "WSTG-IDNT": "medium",  # Identity
            "WSTG-APIT": "high",    # API testing
        }

        for test_id, info in sorted(self.test_cases.items()):
            was_executed = test_id in executed
            covered_by = self._coverage_map.get(test_id, [])

            # Only flag as gap if not executed
            if not was_executed:
                risk = "medium"
                for prefix, risk_level in HIGH_RISK_PATTERNS.items():
                    if test_id.startswith(prefix):
                        risk = risk_level
                        break

                reason = ""
                if not covered_by:
                    reason = "No tool/agent mapped to this test case"
                else:
                    reason = f"Covered by {', '.join(covered_by)} but not yet executed"

                gaps.append(CoverageGap(
                    test_id=test_id,
                    test_name=info.get("name", ""),
                    category=info.get("category", WSTGCategory.INFO).value,
                    covered_by=covered_by,
                    was_executed=False,
                    reason_skipped=reason,
                    risk_if_untested=risk,
                ))

        return gaps

    def check_compliance(
        self, framework: ComplianceFramework
    ) -> ComplianceCoverage:
        """Check coverage against a compliance framework.

        Args:
            framework: The compliance framework to check against.

        Returns:
            ComplianceCoverage with gap analysis.
        """
        mapping = COMPLIANCE_MAPPINGS.get(framework.value, {})
        if not mapping:
            return ComplianceCoverage(framework=framework.value)

        executed = self.get_executed_test_ids()
        total_reqs = len(mapping)
        covered_reqs = 0
        gaps: dict[str, list[str]] = {}

        for req_name, test_ids in mapping.items():
            uncovered = [tid for tid in test_ids if tid not in executed]
            if not uncovered:
                covered_reqs += 1
            else:
                gaps[req_name] = uncovered

        return ComplianceCoverage(
            framework=framework.value,
            total_requirements=total_reqs,
            covered_requirements=covered_reqs,
            coverage_pct=round(covered_reqs / total_reqs * 100, 2) if total_reqs > 0 else 0.0,
            gaps=gaps,
        )

    def generate_recommendations(self) -> list[str]:
        """Generate prioritized recommendations for improving coverage."""
        recommendations: list[str] = []
        gaps = self.identify_gaps()

        # Count gaps by risk level
        high_risk_gaps = [g for g in gaps if g.risk_if_untested == "high"]
        medium_risk_gaps = [g for g in gaps if g.risk_if_untested == "medium"]

        if high_risk_gaps:
            # Group by category
            cats: dict[str, list[str]] = {}
            for gap in high_risk_gaps:
                cat = gap.category
                if cat not in cats:
                    cats[cat] = []
                cats[cat].append(gap.test_id)

            for cat, test_ids in cats.items():
                recommendations.append(
                    f"[HIGH PRIORITY] Execute {len(test_ids)} untested {cat} checks: {', '.join(test_ids[:5])}"
                    + (f" (+{len(test_ids)-5} more)" if len(test_ids) > 5 else "")
                )

        uncovered = self.get_uncovered_test_ids()
        if uncovered:
            recommendations.append(
                f"Map {len(uncovered)} test case(s) to tools/agents: {', '.join(sorted(uncovered)[:5])}"
                + (f" (+{len(uncovered)-5} more)" if len(uncovered) > 5 else "")
            )

        if medium_risk_gaps:
            recommendations.append(
                f"[MEDIUM PRIORITY] {len(medium_risk_gaps)} medium-risk test cases remain unexecuted"
            )

        _, _, exec_pct = self.calculate_execution_coverage()
        if exec_pct < 50:
            recommendations.append(
                f"Overall execution coverage is {exec_pct}% — target at least 80% for thorough assessment"
            )
        elif exec_pct < 80:
            recommendations.append(
                f"Execution coverage at {exec_pct}% — consider running remaining checks for comprehensive assessment"
            )

        # Compliance-specific recommendations
        for framework in ComplianceFramework:
            compliance = self.check_compliance(framework)
            if compliance.gaps:
                gap_count = sum(len(v) for v in compliance.gaps.values())
                recommendations.append(
                    f"[COMPLIANCE] {framework.value}: {gap_count} test case(s) needed for "
                    f"{len(compliance.gaps)} requirement(s)"
                )

        return recommendations

    def generate_report(
        self,
        engagement_id: str = "",
        include_compliance: bool = True,
    ) -> CoverageReport:
        """Generate a comprehensive coverage report.

        Args:
            engagement_id: Optional engagement identifier.
            include_compliance: Whether to include compliance framework analysis.

        Returns:
            CoverageReport with full analysis.
        """
        total, covered, cov_pct = self.calculate_coverage()
        _, executed, exec_pct = self.calculate_execution_coverage()

        # Category breakdown
        by_category: dict[str, CategoryCoverage] = {}
        for category in WSTGCategory:
            cat_cov = self.get_category_coverage(category)
            by_category[category.value] = cat_cov

        # Gaps
        gaps = self.identify_gaps()

        # Compliance
        compliance: dict[str, ComplianceCoverage] = {}
        if include_compliance:
            for framework in ComplianceFramework:
                compliance[framework.value] = self.check_compliance(framework)

        # Recommendations
        recommendations = self.generate_recommendations()

        # Tool summary
        tool_summary = {
            tool: len(tests)
            for tool, tests in self.tool_coverage.items()
            if tests  # Skip tools with no coverage
        }

        return CoverageReport(
            engagement_id=engagement_id,
            total_tests=total,
            covered_tests=covered,
            executed_tests=executed,
            coverage_pct=cov_pct,
            execution_pct=exec_pct,
            by_category=by_category,
            gaps=gaps,
            compliance=compliance,
            recommendations=recommendations,
            tool_summary=tool_summary,
        )

    def get_tools_for_test(self, test_id: str) -> list[str]:
        """Get list of tools that cover a specific test case."""
        return self._coverage_map.get(test_id, [])

    def get_tests_for_tool(self, tool_name: str) -> list[str]:
        """Get list of test cases covered by a specific tool."""
        return self.tool_coverage.get(tool_name, [])

    def get_execution_history(
        self, test_id: str | None = None, tool: str | None = None
    ) -> list[TestExecution]:
        """Get filtered execution history.

        Args:
            test_id: Filter by test case ID.
            tool: Filter by tool name.

        Returns:
            List of matching executions.
        """
        results = self.executions
        if test_id:
            results = [e for e in results if e.test_id == test_id]
        if tool:
            results = [e for e in results if e.tool == tool]
        return results

    def reset_executions(self) -> None:
        """Clear all execution records."""
        self.executions.clear()
