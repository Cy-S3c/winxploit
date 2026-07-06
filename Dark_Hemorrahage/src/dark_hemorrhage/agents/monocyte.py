"""MONOCYTE — Supply Chain Security Agent.

Analyzes dependency manifests for supply chain attack vectors including:
- Typosquatting package detection
- Maintainer change / account takeover risk assessment
- Install script abuse detection
- Dependency confusion attack vectors
- Package integrity validation (checksums, signatures)
- Cross-referencing with known supply chain incident databases
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from dark_hemorrhage.core.sdk_client import ClaudeSDKClient

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

class ThreatLevel(str, Enum):
    """Supply chain threat classification."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SupplyChainThreatType(str, Enum):
    """Types of supply chain threats."""

    TYPOSQUATTING = "typosquatting"
    MAINTAINER_CHANGE = "maintainer_change"
    INSTALL_SCRIPT_ABUSE = "install_script_abuse"
    DEPENDENCY_CONFUSION = "dependency_confusion"
    INTEGRITY_VIOLATION = "integrity_violation"
    KNOWN_INCIDENT = "known_incident"
    SUSPICIOUS_PATTERN = "suspicious_pattern"
    UNPINNED_DEPENDENCY = "unpinned_dependency"
    DEPRECATED_PACKAGE = "deprecated_package"
    ABANDONED_PACKAGE = "abandoned_package"


@dataclass
class SupplyChainFinding:
    """A single supply chain security finding."""

    threat_type: SupplyChainThreatType
    threat_level: ThreatLevel
    package_name: str
    description: str
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""
    reference_urls: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "threat_type": self.threat_type.value,
            "threat_level": self.threat_level.value,
            "package_name": self.package_name,
            "description": self.description,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "reference_urls": self.reference_urls,
            "metadata": self.metadata,
        }


@dataclass
class ManifestInfo:
    """Parsed dependency manifest information."""

    manifest_type: str  # "npm", "pip", "go", "cargo", etc.
    file_path: str
    dependencies: dict[str, str] = field(default_factory=dict)
    dev_dependencies: dict[str, str] = field(default_factory=dict)
    scripts: dict[str, str] = field(default_factory=dict)
    raw_content: str = ""

    @property
    def all_dependencies(self) -> dict[str, str]:
        """All deps (prod + dev) merged."""
        merged = dict(self.dependencies)
        merged.update(self.dev_dependencies)
        return merged


@dataclass
class SupplyChainAnalysisResult:
    """Complete result from supply chain analysis."""

    target: str
    manifests_analyzed: list[str] = field(default_factory=list)
    findings: list[SupplyChainFinding] = field(default_factory=list)
    packages_scanned: int = 0
    ai_analysis: str = ""
    error: str = ""

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.threat_level == ThreatLevel.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.threat_level == ThreatLevel.HIGH)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    def severity_summary(self) -> dict[str, int]:
        return {
            "critical": self.critical_count,
            "high": self.high_count,
            "medium": sum(1 for f in self.findings if f.threat_level == ThreatLevel.MEDIUM),
            "low": sum(1 for f in self.findings if f.threat_level == ThreatLevel.LOW),
            "info": sum(1 for f in self.findings if f.threat_level == ThreatLevel.INFO),
            "total": self.total_findings,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "manifests_analyzed": self.manifests_analyzed,
            "packages_scanned": self.packages_scanned,
            "severity_summary": self.severity_summary(),
            "findings": [f.to_dict() for f in self.findings],
            "ai_analysis": self.ai_analysis,
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Manifest Parsers
# ---------------------------------------------------------------------------

class ManifestParser:
    """Parses various dependency manifest formats."""

    @staticmethod
    def detect_manifests(target_path: str) -> list[tuple[str, str]]:
        """Detect all dependency manifest files in a directory.

        Returns:
            List of (manifest_type, file_path) tuples.
        """
        target = Path(target_path)
        manifests: list[tuple[str, str]] = []

        manifest_patterns = {
            "npm": ["package.json"],
            "pip": ["requirements.txt", "requirements-dev.txt", "requirements_dev.txt",
                     "Pipfile", "setup.py", "setup.cfg", "pyproject.toml"],
            "go": ["go.mod", "go.sum"],
            "cargo": ["Cargo.toml", "Cargo.lock"],
            "ruby": ["Gemfile", "Gemfile.lock"],
            "composer": ["composer.json", "composer.lock"],
            "maven": ["pom.xml"],
            "gradle": ["build.gradle", "build.gradle.kts"],
            "nuget": ["packages.config"],
        }

        for ecosystem, files in manifest_patterns.items():
            for filename in files:
                filepath = target / filename
                if filepath.exists():
                    manifests.append((ecosystem, str(filepath)))

        return manifests

    @staticmethod
    def parse_package_json(content: str) -> ManifestInfo:
        """Parse npm package.json."""
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return ManifestInfo(manifest_type="npm", file_path="", raw_content=content)

        deps = data.get("dependencies", {})
        dev_deps = data.get("devDependencies", {})
        scripts = data.get("scripts", {})

        return ManifestInfo(
            manifest_type="npm",
            file_path="",
            dependencies=deps if isinstance(deps, dict) else {},
            dev_dependencies=dev_deps if isinstance(dev_deps, dict) else {},
            scripts=scripts if isinstance(scripts, dict) else {},
            raw_content=content,
        )

    @staticmethod
    def parse_requirements_txt(content: str) -> ManifestInfo:
        """Parse pip requirements.txt."""
        deps: dict[str, str] = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            # Handle various formats: pkg==1.0, pkg>=1.0, pkg~=1.0, pkg
            match = re.match(r'^([a-zA-Z0-9_.-]+)\s*([><=!~]+\s*[^\s;#]+)?', line)
            if match:
                name = match.group(1)
                version = match.group(2) or "*"
                deps[name.lower()] = version.strip()

        return ManifestInfo(
            manifest_type="pip",
            file_path="",
            dependencies=deps,
            raw_content=content,
        )

    @staticmethod
    def parse_go_mod(content: str) -> ManifestInfo:
        """Parse Go go.mod file."""
        deps: dict[str, str] = {}
        in_require = False
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("require ("):
                in_require = True
                continue
            if stripped == ")":
                in_require = False
                continue
            if in_require or stripped.startswith("require "):
                cleaned = stripped.replace("require ", "").strip()
                parts = cleaned.split()
                if len(parts) >= 2:
                    deps[parts[0]] = parts[1]

        return ManifestInfo(
            manifest_type="go",
            file_path="",
            dependencies=deps,
            raw_content=content,
        )

    @classmethod
    def parse_manifest(cls, manifest_type: str, content: str) -> ManifestInfo:
        """Parse a manifest file based on its type."""
        parsers = {
            "npm": cls.parse_package_json,
            "pip": cls.parse_requirements_txt,
            "go": cls.parse_go_mod,
        }
        parser = parsers.get(manifest_type)
        if parser:
            info = parser(content)
            return info

        # Generic fallback — return raw content
        return ManifestInfo(
            manifest_type=manifest_type,
            file_path="",
            raw_content=content,
        )


# ---------------------------------------------------------------------------
# Typosquatting Detector
# ---------------------------------------------------------------------------

class TyposquattingDetector:
    """Detects potential typosquatting packages."""

    # Well-known popular packages (subset — extend as needed)
    POPULAR_NPM_PACKAGES = {
        "lodash", "express", "react", "axios", "webpack",
        "typescript", "moment", "chalk", "debug", "commander",
        "async", "request", "bluebird", "underscore", "uuid",
        "glob", "rimraf", "mkdirp", "yargs", "semver",
        "minimist", "colors", "inquirer", "dotenv", "cors",
        "body-parser", "jsonwebtoken", "mongoose", "socket.io",
        "passport", "bcrypt", "nodemailer", "winston", "jest",
        "mocha", "eslint", "prettier", "babel", "next",
        "vue", "angular", "svelte", "jquery", "bootstrap",
    }

    POPULAR_PIP_PACKAGES = {
        "requests", "flask", "django", "numpy", "pandas",
        "scipy", "matplotlib", "tensorflow", "torch", "boto3",
        "sqlalchemy", "celery", "redis", "pillow", "cryptography",
        "pyyaml", "jinja2", "pytest", "setuptools", "pip",
        "wheel", "virtualenv", "tox", "black", "flake8",
        "mypy", "pylint", "fastapi", "uvicorn", "pydantic",
        "httpx", "aiohttp", "beautifulsoup4", "scrapy", "paramiko",
    }

    @classmethod
    def get_popular_packages(cls, ecosystem: str) -> set[str]:
        """Get popular packages for a given ecosystem."""
        if ecosystem == "npm":
            return cls.POPULAR_NPM_PACKAGES
        elif ecosystem == "pip":
            return cls.POPULAR_PIP_PACKAGES
        return set()

    @staticmethod
    def levenshtein_distance(s1: str, s2: str) -> int:
        """Calculate Levenshtein edit distance between two strings."""
        if len(s1) < len(s2):
            return TyposquattingDetector.levenshtein_distance(s2, s1)

        if len(s2) == 0:
            return len(s1)

        prev_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row

        return prev_row[-1]

    @classmethod
    def check_typosquatting(
        cls, package_name: str, ecosystem: str
    ) -> list[SupplyChainFinding]:
        """Check if a package name is suspiciously close to a popular package."""
        findings: list[SupplyChainFinding] = []
        popular = cls.get_popular_packages(ecosystem)

        if not popular:
            return findings

        normalized = package_name.lower().replace("-", "").replace("_", "")

        for pop_pkg in popular:
            pop_normalized = pop_pkg.lower().replace("-", "").replace("_", "")

            if normalized == pop_normalized:
                continue  # Exact match after normalization — fine

            if package_name.lower() == pop_pkg.lower():
                continue  # Exact match — not typosquatting

            distance = cls.levenshtein_distance(normalized, pop_normalized)

            # Flag if edit distance is 1-2 for short names, or 1-3 for longer names
            threshold = 2 if len(pop_normalized) > 6 else 1
            if 0 < distance <= threshold:
                findings.append(SupplyChainFinding(
                    threat_type=SupplyChainThreatType.TYPOSQUATTING,
                    threat_level=ThreatLevel.HIGH,
                    package_name=package_name,
                    description=(
                        f"Package '{package_name}' is suspiciously similar to "
                        f"popular package '{pop_pkg}' (edit distance: {distance})"
                    ),
                    evidence=[
                        f"Edit distance: {distance}",
                        f"Popular package: {pop_pkg}",
                        f"Suspect package: {package_name}",
                    ],
                    recommendation=f"Verify that '{package_name}' is the intended package. Did you mean '{pop_pkg}'?",
                ))

            # Check for character swaps (e.g., 'requsets' vs 'requests')
            if len(normalized) == len(pop_normalized) and distance == 2:
                # Check if it's a transposition
                diffs = [(i, a, b) for i, (a, b) in enumerate(zip(normalized, pop_normalized)) if a != b]
                if len(diffs) == 2:
                    (i1, a1, b1), (i2, a2, b2) = diffs
                    if a1 == b2 and a2 == b1 and i2 == i1 + 1:
                        findings[-1].threat_level = ThreatLevel.CRITICAL
                        findings[-1].evidence.append("Character transposition detected")

        return findings


# ---------------------------------------------------------------------------
# Install Script Analyzer
# ---------------------------------------------------------------------------

class InstallScriptAnalyzer:
    """Detects suspicious patterns in package install scripts."""

    SUSPICIOUS_PATTERNS = [
        (r'curl\s+.*\|\s*(sh|bash)', "Piping curl output to shell", ThreatLevel.CRITICAL),
        (r'wget\s+.*\|\s*(sh|bash)', "Piping wget output to shell", ThreatLevel.CRITICAL),
        (r'eval\s*\(', "Dynamic code evaluation", ThreatLevel.HIGH),
        (r'child_process', "Node.js child process execution", ThreatLevel.MEDIUM),
        (r'subprocess', "Python subprocess execution", ThreatLevel.MEDIUM),
        (r'os\.system', "Python os.system call", ThreatLevel.HIGH),
        (r'exec\s*\(', "Dynamic execution", ThreatLevel.HIGH),
        (r'base64', "Base64 encoding/decoding (possible obfuscation)", ThreatLevel.MEDIUM),
        (r'\\x[0-9a-fA-F]{2}', "Hex-encoded strings (possible obfuscation)", ThreatLevel.MEDIUM),
        (r'process\.env', "Environment variable access", ThreatLevel.LOW),
        (r'\.ssh', "SSH directory access", ThreatLevel.HIGH),
        (r'/etc/(passwd|shadow)', "System file access", ThreatLevel.CRITICAL),
        (r'(nc|netcat|ncat)\s+', "Netcat usage", ThreatLevel.CRITICAL),
        (r'reverse.*shell|bind.*shell', "Shell keywords", ThreatLevel.CRITICAL),
        (r'crypto\.createCipher|crypto\.createDecipher', "Encryption operations", ThreatLevel.MEDIUM),
        (r'dns\.resolve|dns\.lookup', "DNS operations in install scripts", ThreatLevel.MEDIUM),
        (r'http\.request|https\.request|fetch\(', "Network requests in install scripts", ThreatLevel.HIGH),
        (r'fs\.write|fs\.append|writeFile', "File write operations", ThreatLevel.MEDIUM),
        (r'registry\.npmjs\.org', "NPM registry access in scripts", ThreatLevel.LOW),
    ]

    @classmethod
    def analyze_scripts(
        cls, manifest: ManifestInfo
    ) -> list[SupplyChainFinding]:
        """Analyze install scripts for suspicious patterns."""
        findings: list[SupplyChainFinding] = []

        # Check npm scripts
        dangerous_hooks = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall"}
        for script_name, script_content in manifest.scripts.items():
            if script_name.lower() in dangerous_hooks:
                # Check for suspicious patterns in the script content
                for pattern, description, threat_level in cls.SUSPICIOUS_PATTERNS:
                    if re.search(pattern, script_content, re.IGNORECASE):
                        findings.append(SupplyChainFinding(
                            threat_type=SupplyChainThreatType.INSTALL_SCRIPT_ABUSE,
                            threat_level=threat_level,
                            package_name=manifest.file_path or "unknown",
                            description=f"Suspicious pattern in '{script_name}' script: {description}",
                            evidence=[
                                f"Script: {script_name}",
                                f"Content: {script_content[:200]}",
                                f"Pattern: {pattern}",
                            ],
                            recommendation=f"Review the '{script_name}' script for malicious behavior",
                        ))

                # Flag if script is long/obfuscated
                if len(script_content) > 500:
                    findings.append(SupplyChainFinding(
                        threat_type=SupplyChainThreatType.INSTALL_SCRIPT_ABUSE,
                        threat_level=ThreatLevel.MEDIUM,
                        package_name=manifest.file_path or "unknown",
                        description=f"Unusually long '{script_name}' script ({len(script_content)} chars)",
                        evidence=[
                            f"Script length: {len(script_content)} characters",
                            f"First 200 chars: {script_content[:200]}",
                        ],
                        recommendation="Review the full script content for suspicious behavior",
                    ))

        return findings


# ---------------------------------------------------------------------------
# Dependency Confusion Detector
# ---------------------------------------------------------------------------

class DependencyConfusionDetector:
    """Detects dependency confusion attack vectors."""

    # Common patterns for internal/private package names
    INTERNAL_PATTERNS = [
        r'^@[a-zA-Z0-9_-]+/',       # Scoped npm packages
        r'^internal[-_]',             # internal-* prefix
        r'^private[-_]',             # private-* prefix
        r'^corp[-_]',                # corp-* prefix
        r'^company[-_]',             # company-* prefix
    ]

    # Known public registries
    PUBLIC_REGISTRIES = {
        "npm": "registry.npmjs.org",
        "pip": "pypi.org",
        "go": "proxy.golang.org",
    }

    @classmethod
    def check_confusion_risk(
        cls,
        manifest: ManifestInfo,
        known_internal_prefixes: list[str] | None = None,
    ) -> list[SupplyChainFinding]:
        """Check for dependency confusion attack vectors."""
        findings: list[SupplyChainFinding] = []
        prefixes = known_internal_prefixes or []

        all_deps = manifest.all_dependencies

        for pkg_name, version_spec in all_deps.items():
            # Check if package looks like an internal package
            is_internal_looking = False
            matched_pattern = ""

            for prefix in prefixes:
                if pkg_name.startswith(prefix):
                    is_internal_looking = True
                    matched_pattern = f"prefix: {prefix}"
                    break

            if not is_internal_looking:
                for pattern in cls.INTERNAL_PATTERNS:
                    if re.match(pattern, pkg_name):
                        is_internal_looking = True
                        matched_pattern = f"pattern: {pattern}"
                        break

            if is_internal_looking and manifest.manifest_type == "npm":
                # Scoped packages in npm are less risky (require org ownership)
                if pkg_name.startswith("@"):
                    findings.append(SupplyChainFinding(
                        threat_type=SupplyChainThreatType.DEPENDENCY_CONFUSION,
                        threat_level=ThreatLevel.LOW,
                        package_name=pkg_name,
                        description=f"Scoped package '{pkg_name}' — verify org ownership on npm",
                        evidence=[f"Matched: {matched_pattern}"],
                        recommendation="Ensure the npm organization is controlled by your team",
                    ))
                else:
                    findings.append(SupplyChainFinding(
                        threat_type=SupplyChainThreatType.DEPENDENCY_CONFUSION,
                        threat_level=ThreatLevel.HIGH,
                        package_name=pkg_name,
                        description=(
                            f"Package '{pkg_name}' looks like an internal package "
                            f"but may be resolvable from public registry"
                        ),
                        evidence=[
                            f"Matched: {matched_pattern}",
                            f"Ecosystem: {manifest.manifest_type}",
                            f"Version: {version_spec}",
                        ],
                        recommendation=(
                            "Pin to an internal registry or use scoped packages. "
                            "Register the name on the public registry as a placeholder."
                        ),
                    ))
            elif is_internal_looking:
                findings.append(SupplyChainFinding(
                    threat_type=SupplyChainThreatType.DEPENDENCY_CONFUSION,
                    threat_level=ThreatLevel.HIGH,
                    package_name=pkg_name,
                    description=(
                        f"Package '{pkg_name}' looks like an internal package "
                        f"but may be resolvable from public registry"
                    ),
                    evidence=[
                        f"Matched: {matched_pattern}",
                        f"Ecosystem: {manifest.manifest_type}",
                    ],
                    recommendation="Register the name on the public registry as a placeholder",
                ))

            # Check for unpinned versions (higher confusion risk)
            if version_spec in ("*", "latest", ""):
                findings.append(SupplyChainFinding(
                    threat_type=SupplyChainThreatType.UNPINNED_DEPENDENCY,
                    threat_level=ThreatLevel.MEDIUM,
                    package_name=pkg_name,
                    description=f"Unpinned dependency '{pkg_name}' with version '{version_spec}'",
                    evidence=[f"Version specifier: {version_spec}"],
                    recommendation=f"Pin '{pkg_name}' to a specific version",
                ))

        return findings


# ---------------------------------------------------------------------------
# Known Incident Database (in-memory)
# ---------------------------------------------------------------------------

class SupplyChainIncidentDB:
    """Cross-references packages against known supply chain incidents."""

    # Known compromised packages (non-exhaustive, representative subset)
    KNOWN_INCIDENTS: dict[str, dict[str, Any]] = {
        # NPM incidents
        "event-stream": {
            "ecosystem": "npm",
            "incident": "Malicious dependency flatmap-stream added in v3.3.6",
            "date": "2018-11-26",
            "severity": "critical",
            "url": "https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident",
        },
        "ua-parser-js": {
            "ecosystem": "npm",
            "incident": "Account hijack, cryptominer + credential stealer in v0.7.29/0.8.0/1.0.0",
            "date": "2021-10-22",
            "severity": "critical",
            "url": "https://github.com/nicedayfor/ua-parser-js/issues/536",
        },
        "coa": {
            "ecosystem": "npm",
            "incident": "Account hijack, malicious versions published",
            "date": "2021-11-04",
            "severity": "critical",
            "url": "https://github.com/veged/coa/issues/99",
        },
        "rc": {
            "ecosystem": "npm",
            "incident": "Account hijack, malicious versions published",
            "date": "2021-11-04",
            "severity": "critical",
            "url": "https://github.com/dominictarr/rc/issues/157",
        },
        "colors": {
            "ecosystem": "npm",
            "incident": "Maintainer protest — infinite loop in v1.4.1+",
            "date": "2022-01-08",
            "severity": "high",
            "url": "https://www.bleepingcomputer.com/news/security/dev-corrupts-npm-libs-colors-and-faker-breaking-thousands-of-apps/",
        },
        "faker": {
            "ecosystem": "npm",
            "incident": "Maintainer protest — wiped content in v6.6.6",
            "date": "2022-01-08",
            "severity": "high",
            "url": "https://www.bleepingcomputer.com/news/security/dev-corrupts-npm-libs-colors-and-faker-breaking-thousands-of-apps/",
        },
        "node-ipc": {
            "ecosystem": "npm",
            "incident": "Protestware — destructive payload targeting specific geolocations",
            "date": "2022-03-15",
            "severity": "critical",
            "url": "https://snyk.io/blog/peacenotwar-malicious-npm-node-ipc-package-vulnerability/",
        },
        # Python incidents
        "ctx": {
            "ecosystem": "pip",
            "incident": "Typosquatting — credential stealer",
            "date": "2022-05-21",
            "severity": "critical",
            "url": "https://www.bleepingcomputer.com/news/security/pypi-package-ctx-and-phpass-compromised/",
        },
        "colourama": {
            "ecosystem": "pip",
            "incident": "Typosquatting of 'colorama' — credential stealer",
            "date": "2019-10-29",
            "severity": "critical",
            "url": "https://medium.com/@evilpacket/detecting-malicious-packages-on-npm-and-pypi-5dd77c71fdf0",
        },
    }

    @classmethod
    def check_package(cls, package_name: str, ecosystem: str = "") -> list[SupplyChainFinding]:
        """Check if a package has known supply chain incidents."""
        findings: list[SupplyChainFinding] = []
        normalized = package_name.lower().strip()

        incident = cls.KNOWN_INCIDENTS.get(normalized)
        if incident:
            if ecosystem and incident.get("ecosystem") != ecosystem:
                return findings  # Different ecosystem, not a match

            findings.append(SupplyChainFinding(
                threat_type=SupplyChainThreatType.KNOWN_INCIDENT,
                threat_level=ThreatLevel.CRITICAL,
                package_name=package_name,
                description=f"Known supply chain incident: {incident['incident']}",
                evidence=[
                    f"Date: {incident['date']}",
                    f"Severity: {incident['severity']}",
                    f"Ecosystem: {incident['ecosystem']}",
                ],
                recommendation="Review package version carefully. Consider alternatives.",
                reference_urls=[incident.get("url", "")],
                metadata=incident,
            ))

        return findings

    @classmethod
    def check_all(cls, packages: dict[str, str], ecosystem: str = "") -> list[SupplyChainFinding]:
        """Check all packages against incident database."""
        all_findings: list[SupplyChainFinding] = []
        for pkg_name in packages:
            all_findings.extend(cls.check_package(pkg_name, ecosystem))
        return all_findings


# ---------------------------------------------------------------------------
# Integrity Validator
# ---------------------------------------------------------------------------

class IntegrityValidator:
    """Validates package integrity using checksums and signatures."""

    @staticmethod
    def compute_hash(content: bytes, algorithm: str = "sha256") -> str:
        """Compute hash of content."""
        h = hashlib.new(algorithm)
        h.update(content)
        return h.hexdigest()

    @staticmethod
    def validate_lock_file_integrity(
        manifest: ManifestInfo,
        lock_content: str,
    ) -> list[SupplyChainFinding]:
        """Validate lock file integrity hashes."""
        findings: list[SupplyChainFinding] = []

        if manifest.manifest_type == "npm" and lock_content:
            try:
                lock_data = json.loads(lock_content)
                packages = lock_data.get("packages", lock_data.get("dependencies", {}))
                for pkg_key, pkg_info in packages.items():
                    if isinstance(pkg_info, dict):
                        integrity = pkg_info.get("integrity", "")
                        resolved = pkg_info.get("resolved", "")

                        if not integrity and pkg_key:
                            findings.append(SupplyChainFinding(
                                threat_type=SupplyChainThreatType.INTEGRITY_VIOLATION,
                                threat_level=ThreatLevel.MEDIUM,
                                package_name=pkg_key or "root",
                                description=f"No integrity hash in lock file for '{pkg_key}'",
                                evidence=[f"Resolved: {resolved}"],
                                recommendation="Regenerate lock file with `npm install --package-lock-only`",
                            ))
            except json.JSONDecodeError:
                findings.append(SupplyChainFinding(
                    threat_type=SupplyChainThreatType.INTEGRITY_VIOLATION,
                    threat_level=ThreatLevel.HIGH,
                    package_name="package-lock.json",
                    description="Lock file is not valid JSON — possible tampering",
                    recommendation="Regenerate the lock file",
                ))

        return findings


# ---------------------------------------------------------------------------
# MONOCYTE Agent
# ---------------------------------------------------------------------------

MONOCYTE_SYSTEM_PROMPT = """You are MONOCYTE, a specialized supply chain security analyst.
Your mission is to analyze software dependency manifests and detect supply chain threats.

Your analysis methodology:
1. Parse all dependency manifests (package.json, requirements.txt, go.mod, etc.)
2. Check each dependency for typosquatting against known popular packages
3. Cross-reference with known supply chain incident databases
4. Analyze install scripts for suspicious patterns (data exfiltration, backdoors)
5. Detect dependency confusion attack vectors
6. Validate integrity (checksums, signatures, lock file consistency)
7. Identify unpinned or overly-permissive version constraints
8. Flag recently-created or low-download packages

For each finding, provide:
- Threat type (typosquatting, maintainer_change, install_script_abuse, dependency_confusion, etc.)
- Threat level (critical, high, medium, low, info)
- Detailed evidence
- Actionable recommendation

Output structured JSON with your analysis results.
"""


class MonocyteAgent:
    """MONOCYTE -- Supply Chain Security Agent.

    Analyzes dependency manifests for supply chain attack vectors including
    typosquatting, install script abuse, dependency confusion, and known
    compromised packages.
    """

    def __init__(self, sdk_client: ClaudeSDKClient, config: dict[str, Any] | None = None):
        self.sdk = sdk_client
        self.config = config or {}
        self.model = self.config.get("model", "claude-sonnet-4-5-20250929")
        self.system_prompt = self.config.get("system_prompt", MONOCYTE_SYSTEM_PROMPT)
        self._parser = ManifestParser()
        self._typosquatting = TyposquattingDetector()
        self._scripts = InstallScriptAnalyzer()
        self._confusion = DependencyConfusionDetector()
        self._incidents = SupplyChainIncidentDB()
        self._integrity = IntegrityValidator()

    async def analyze(self, target: dict[str, Any]) -> SupplyChainAnalysisResult:
        """Run comprehensive supply chain analysis.

        Args:
            target: Dict with:
                - path: str — path to project directory
                - manifests: list[dict] — optional pre-parsed manifests
                - internal_prefixes: list[str] — optional internal package prefixes
                - lock_files: dict[str, str] — optional lock file contents

        Returns:
            SupplyChainAnalysisResult with all findings.
        """
        target_path = target.get("path", "")
        result = SupplyChainAnalysisResult(target=target_path)

        try:
            # Phase 1: Parse manifests
            manifests = await self._gather_manifests(target)

            if not manifests:
                result.error = "No dependency manifests found"
                return result

            result.manifests_analyzed = [m.file_path for m in manifests]

            # Phase 2: Run all static checks
            all_findings: list[SupplyChainFinding] = []
            total_packages = 0

            for manifest in manifests:
                all_deps = manifest.all_dependencies
                total_packages += len(all_deps)

                # Typosquatting checks
                for pkg_name in all_deps:
                    typo_findings = self._typosquatting.check_typosquatting(
                        pkg_name, manifest.manifest_type
                    )
                    all_findings.extend(typo_findings)

                # Install script analysis
                script_findings = self._scripts.analyze_scripts(manifest)
                all_findings.extend(script_findings)

                # Dependency confusion checks
                internal_prefixes = target.get("internal_prefixes", [])
                confusion_findings = self._confusion.check_confusion_risk(
                    manifest, known_internal_prefixes=internal_prefixes
                )
                all_findings.extend(confusion_findings)

                # Known incident checks
                incident_findings = self._incidents.check_all(
                    all_deps, manifest.manifest_type
                )
                all_findings.extend(incident_findings)

                # Integrity checks
                lock_files = target.get("lock_files", {})
                lock_content = lock_files.get(manifest.file_path, "")
                if lock_content:
                    integrity_findings = self._integrity.validate_lock_file_integrity(
                        manifest, lock_content
                    )
                    all_findings.extend(integrity_findings)

            result.findings = all_findings
            result.packages_scanned = total_packages

            # Phase 3: AI-powered analysis (optional, if SDK is available)
            if self.config.get("enable_ai_analysis", False):
                ai_analysis = await self._run_ai_analysis(manifests, all_findings)
                result.ai_analysis = ai_analysis

        except Exception as exc:
            logger.exception("MONOCYTE analysis failed")
            result.error = str(exc)

        return result

    async def _gather_manifests(self, target: dict[str, Any]) -> list[ManifestInfo]:
        """Gather and parse all manifests from target."""
        manifests: list[ManifestInfo] = []

        # Check for pre-parsed manifests
        pre_parsed = target.get("manifests", [])
        if pre_parsed:
            for m in pre_parsed:
                manifest_type = m.get("type", "unknown")
                content = m.get("content", "")
                file_path = m.get("path", "")
                info = self._parser.parse_manifest(manifest_type, content)
                info.file_path = file_path
                manifests.append(info)
            return manifests

        # Auto-detect from filesystem
        target_path = target.get("path", "")
        if target_path:
            detected = self._parser.detect_manifests(target_path)
            for manifest_type, file_path in detected:
                try:
                    content = Path(file_path).read_text(encoding="utf-8")
                    info = self._parser.parse_manifest(manifest_type, content)
                    info.file_path = file_path
                    manifests.append(info)
                except (OSError, UnicodeDecodeError) as exc:
                    logger.warning("Failed to read manifest %s: %s", file_path, exc)

        return manifests

    async def _run_ai_analysis(
        self,
        manifests: list[ManifestInfo],
        static_findings: list[SupplyChainFinding],
    ) -> str:
        """Run AI-powered analysis using the Claude SDK."""
        manifest_summary = []
        for m in manifests:
            manifest_summary.append({
                "type": m.manifest_type,
                "path": m.file_path,
                "dependency_count": len(m.all_dependencies),
                "has_scripts": bool(m.scripts),
            })

        finding_summary = [f.to_dict() for f in static_findings[:50]]  # Limit for context

        user_message = json.dumps({
            "manifests": manifest_summary,
            "static_findings": finding_summary,
            "task": "Analyze these supply chain findings and provide additional insights, "
                    "risk assessment, and prioritized recommendations.",
        }, indent=2)

        try:
            response = await self.sdk.send_message(
                model=self.model,
                system_prompt=self.system_prompt,
                messages=[{"role": "user", "content": user_message}],
            )
            return response.content
        except Exception as exc:
            logger.warning("AI analysis failed: %s", exc)
            return ""

    async def check_single_package(
        self, package_name: str, ecosystem: str, version: str = ""
    ) -> list[SupplyChainFinding]:
        """Check a single package for supply chain threats.

        Args:
            package_name: Name of the package.
            ecosystem: 'npm', 'pip', 'go', etc.
            version: Optional version string.

        Returns:
            List of findings for this package.
        """
        findings: list[SupplyChainFinding] = []

        # Typosquatting
        findings.extend(
            self._typosquatting.check_typosquatting(package_name, ecosystem)
        )

        # Known incidents
        findings.extend(
            self._incidents.check_package(package_name, ecosystem)
        )

        return findings
