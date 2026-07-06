"""SCA (Software Composition Analysis) Tools.

Provides Docker-sandboxed scanning tools for dependency vulnerability analysis,
SBOM generation, license compliance, and dependency graph construction.

Tools:
    - npm_audit_scan: npm audit with deep dependency analysis
    - pip_audit_scan: pip-audit for Python dependencies
    - snyk_scan: Snyk vulnerability scanning (Docker-wrapped)
    - trivy_scan: Container/filesystem/repo scanning via Trivy
    - sbom_generate: Generate SBOM in CycloneDX or SPDX format
    - license_check: Scan for problematic licenses
    - dependency_graph: Build and analyze dependency trees for transitive vulns
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shlex
import subprocess
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    """Vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        """Parse severity from various tool output formats."""
        normalized = value.strip().lower()
        mapping = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "moderate": cls.MEDIUM,
            "medium": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
            "negligible": cls.INFO,
        }
        return mapping.get(normalized, cls.UNKNOWN)


class SBOMFormat(str, Enum):
    """Supported SBOM output formats."""

    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"


class LicenseRisk(str, Enum):
    """License risk classification."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


@dataclass
class VulnerabilityFinding:
    """A single vulnerability finding from any SCA tool."""

    tool: str
    package_name: str
    installed_version: str
    severity: Severity
    cve_ids: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    affected_versions: str = ""
    fixed_version: str = ""
    fix_recommendation: str = ""
    cvss_score: float | None = None
    url: str = ""
    dependency_path: list[str] = field(default_factory=list)
    is_direct: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "tool": self.tool,
            "package_name": self.package_name,
            "installed_version": self.installed_version,
            "severity": self.severity.value,
            "cve_ids": self.cve_ids,
            "title": self.title,
            "description": self.description,
            "affected_versions": self.affected_versions,
            "fixed_version": self.fixed_version,
            "fix_recommendation": self.fix_recommendation,
            "cvss_score": self.cvss_score,
            "url": self.url,
            "dependency_path": self.dependency_path,
            "is_direct": self.is_direct,
        }


@dataclass
class LicenseFinding:
    """A license compliance finding."""

    package_name: str
    version: str
    license_id: str
    license_name: str
    risk: LicenseRisk
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_name": self.package_name,
            "version": self.version,
            "license_id": self.license_id,
            "license_name": self.license_name,
            "risk": self.risk.value,
            "reason": self.reason,
        }


@dataclass
class DependencyNode:
    """A node in the dependency graph."""

    name: str
    version: str
    is_direct: bool = True
    dependencies: list[str] = field(default_factory=list)
    vulnerabilities: list[VulnerabilityFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "is_direct": self.is_direct,
            "dependencies": self.dependencies,
            "vulnerability_count": len(self.vulnerabilities),
        }


@dataclass
class SCAResult:
    """Aggregated result from an SCA scan."""

    tool: str
    target: str
    success: bool
    findings: list[VulnerabilityFinding] = field(default_factory=list)
    license_findings: list[LicenseFinding] = field(default_factory=list)
    sbom: dict[str, Any] | None = None
    dependency_graph: dict[str, DependencyNode] | None = None
    raw_output: str = ""
    error: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    def severity_summary(self) -> dict[str, int]:
        """Return counts by severity."""
        return {
            "critical": self.critical_count,
            "high": self.high_count,
            "medium": self.medium_count,
            "low": self.low_count,
            "total": self.total_findings,
        }

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "tool": self.tool,
            "target": self.target,
            "success": self.success,
            "severity_summary": self.severity_summary(),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }
        if self.error:
            result["error"] = self.error
        if self.license_findings:
            result["license_findings"] = [lf.to_dict() for lf in self.license_findings]
        if self.sbom:
            result["sbom"] = self.sbom
        if self.dependency_graph:
            result["dependency_graph"] = {
                k: v.to_dict() for k, v in self.dependency_graph.items()
            }
        return result


# ---------------------------------------------------------------------------
# Docker Sandbox Runner
# ---------------------------------------------------------------------------

class DockerSandbox:
    """Runs tools inside Docker containers for isolation."""

    def __init__(
        self,
        timeout: int = 300,
        network_enabled: bool = True,
        memory_limit: str = "512m",
        cpu_limit: float = 1.0,
    ):
        self.timeout = timeout
        self.network_enabled = network_enabled
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit

    async def run(
        self,
        image: str,
        command: list[str],
        volumes: dict[str, str] | None = None,
        env_vars: dict[str, str] | None = None,
        workdir: str | None = None,
    ) -> tuple[int, str, str]:
        """Run a command in a Docker container.

        Returns:
            Tuple of (return_code, stdout, stderr).
        """
        docker_cmd = [
            "docker", "run", "--rm",
            "--memory", self.memory_limit,
            f"--cpus={self.cpu_limit}",
        ]

        if not self.network_enabled:
            docker_cmd.append("--network=none")

        if workdir:
            docker_cmd.extend(["--workdir", workdir])

        if volumes:
            for host_path, container_path in volumes.items():
                docker_cmd.extend(["-v", f"{host_path}:{container_path}:ro"])

        if env_vars:
            for key, value in env_vars.items():
                docker_cmd.extend(["-e", f"{key}={value}"])

        docker_cmd.append(image)
        docker_cmd.extend(command)

        try:
            proc = await asyncio.create_subprocess_exec(
                *docker_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout
            )
            return (
                proc.returncode or 0,
                stdout.decode("utf-8", errors="replace"),
                stderr.decode("utf-8", errors="replace"),
            )
        except asyncio.TimeoutError:
            logger.error("Docker command timed out after %ds", self.timeout)
            return (124, "", f"Command timed out after {self.timeout}s")
        except FileNotFoundError:
            return (127, "", "Docker not found. Is Docker installed and in PATH?")
        except Exception as exc:
            logger.exception("Docker execution failed")
            return (1, "", str(exc))


# ---------------------------------------------------------------------------
# NPM Audit Scanner
# ---------------------------------------------------------------------------

class NpmAuditParser:
    """Parses npm audit JSON output into VulnerabilityFinding objects."""

    @staticmethod
    def parse(raw_json: str, target: str) -> list[VulnerabilityFinding]:
        """Parse npm audit --json output."""
        findings: list[VulnerabilityFinding] = []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            logger.warning("Failed to parse npm audit JSON output")
            return findings

        # npm audit v2 format (npm 7+)
        vulnerabilities = data.get("vulnerabilities", {})
        for pkg_name, vuln_data in vulnerabilities.items():
            severity = Severity.from_string(vuln_data.get("severity", "unknown"))
            via_list = vuln_data.get("via", [])

            # Direct CVE references
            cve_ids: list[str] = []
            title = ""
            url = ""
            for via_item in via_list:
                if isinstance(via_item, dict):
                    cve_list = via_item.get("cve", [])
                    if isinstance(cve_list, str):
                        cve_ids.append(cve_list)
                    elif isinstance(cve_list, list):
                        cve_ids.extend(cve_list)
                    title = via_item.get("title", title)
                    url = via_item.get("url", url)

            fix_available = vuln_data.get("fixAvailable", False)
            fix_recommendation = ""
            if isinstance(fix_available, dict):
                fix_name = fix_available.get("name", "")
                fix_ver = fix_available.get("version", "")
                fix_recommendation = f"Update {fix_name} to {fix_ver}"
            elif fix_available:
                fix_recommendation = "Run `npm audit fix` to resolve"

            dep_path = vuln_data.get("nodes", [pkg_name])
            is_direct = vuln_data.get("isDirect", True)

            findings.append(VulnerabilityFinding(
                tool="npm_audit",
                package_name=pkg_name,
                installed_version=vuln_data.get("range", "unknown"),
                severity=severity,
                cve_ids=cve_ids,
                title=title,
                description=vuln_data.get("name", ""),
                affected_versions=vuln_data.get("range", ""),
                fixed_version=fix_recommendation,
                fix_recommendation=fix_recommendation,
                url=url,
                dependency_path=dep_path if isinstance(dep_path, list) else [dep_path],
                is_direct=is_direct,
            ))

        # npm audit v1 format fallback
        if not vulnerabilities and "advisories" in data:
            advisories = data.get("advisories", {})
            for _adv_id, adv in advisories.items():
                cve_ids = []
                cves_field = adv.get("cves", [])
                if isinstance(cves_field, list):
                    cve_ids = cves_field

                findings.append(VulnerabilityFinding(
                    tool="npm_audit",
                    package_name=adv.get("module_name", "unknown"),
                    installed_version=adv.get("findings", [{}])[0].get("version", "unknown")
                    if adv.get("findings") else "unknown",
                    severity=Severity.from_string(adv.get("severity", "unknown")),
                    cve_ids=cve_ids,
                    title=adv.get("title", ""),
                    description=adv.get("overview", ""),
                    affected_versions=adv.get("vulnerable_versions", ""),
                    fixed_version=adv.get("patched_versions", ""),
                    fix_recommendation=adv.get("recommendation", ""),
                    url=adv.get("url", ""),
                    is_direct=True,
                ))

        return findings


async def npm_audit_scan(
    target_path: str,
    sandbox: DockerSandbox | None = None,
    production_only: bool = False,
) -> SCAResult:
    """Run npm audit with deep dependency analysis.

    Args:
        target_path: Path to directory containing package.json/package-lock.json.
        sandbox: Optional DockerSandbox instance; creates default if None.
        production_only: If True, only audit production dependencies.

    Returns:
        SCAResult with parsed vulnerability findings.
    """
    sandbox = sandbox or DockerSandbox()
    target = Path(target_path).resolve()

    if not (target / "package.json").exists():
        return SCAResult(
            tool="npm_audit",
            target=str(target),
            success=False,
            error="No package.json found in target directory",
        )

    cmd = ["npm", "audit", "--json"]
    if production_only:
        cmd.append("--production")

    volumes = {str(target): "/app"}
    return_code, stdout, stderr = await sandbox.run(
        image="node:20-slim",
        command=cmd,
        volumes=volumes,
        workdir="/app",
    )

    # npm audit returns non-zero when vulnerabilities are found
    findings = NpmAuditParser.parse(stdout, str(target))

    return SCAResult(
        tool="npm_audit",
        target=str(target),
        success=True,
        findings=findings,
        raw_output=stdout,
        metadata={
            "production_only": production_only,
            "return_code": return_code,
        },
    )


# ---------------------------------------------------------------------------
# pip-audit Scanner
# ---------------------------------------------------------------------------

class PipAuditParser:
    """Parses pip-audit JSON output."""

    @staticmethod
    def parse(raw_json: str) -> list[VulnerabilityFinding]:
        """Parse pip-audit --format=json output."""
        findings: list[VulnerabilityFinding] = []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            logger.warning("Failed to parse pip-audit JSON output")
            return findings

        dependencies = data.get("dependencies", [])
        if isinstance(data, list):
            # pip-audit can output a flat list
            dependencies = data

        for dep in dependencies:
            vulns = dep.get("vulns", [])
            pkg_name = dep.get("name", "unknown")
            pkg_version = dep.get("version", "unknown")

            for vuln in vulns:
                vuln_id = vuln.get("id", "")
                cve_ids = [vuln_id] if vuln_id.startswith("CVE-") else []
                aliases = vuln.get("aliases", [])
                for alias in aliases:
                    if alias.startswith("CVE-") and alias not in cve_ids:
                        cve_ids.append(alias)
                if not cve_ids and vuln_id:
                    cve_ids = [vuln_id]  # PYSEC/GHSA IDs

                fix_versions = vuln.get("fix_versions", [])
                fixed = ", ".join(fix_versions) if fix_versions else ""

                findings.append(VulnerabilityFinding(
                    tool="pip_audit",
                    package_name=pkg_name,
                    installed_version=pkg_version,
                    severity=Severity.from_string(vuln.get("severity", "unknown")),
                    cve_ids=cve_ids,
                    title=vuln.get("description", vuln_id),
                    description=vuln.get("description", ""),
                    affected_versions=f"<{fixed}" if fixed else "",
                    fixed_version=fixed,
                    fix_recommendation=f"Upgrade {pkg_name} to {fixed}" if fixed else "No fix available",
                    url=vuln.get("url", ""),
                    is_direct=True,
                ))

        return findings


async def pip_audit_scan(
    target_path: str,
    sandbox: DockerSandbox | None = None,
    requirements_file: str = "requirements.txt",
) -> SCAResult:
    """Run pip-audit for Python dependency vulnerability scanning.

    Args:
        target_path: Path to directory containing requirements file.
        sandbox: Optional DockerSandbox instance.
        requirements_file: Name of requirements file to scan.

    Returns:
        SCAResult with parsed findings.
    """
    sandbox = sandbox or DockerSandbox()
    target = Path(target_path).resolve()
    req_file = target / requirements_file

    if not req_file.exists():
        return SCAResult(
            tool="pip_audit",
            target=str(target),
            success=False,
            error=f"No {requirements_file} found in target directory",
        )

    cmd = [
        "pip-audit",
        "--requirement", f"/app/{requirements_file}",
        "--format", "json",
        "--output", "/tmp/pip-audit-output.json",
    ]

    volumes = {str(target): "/app"}
    return_code, stdout, stderr = await sandbox.run(
        image="python:3.11-slim",
        command=["sh", "-c", f"pip install pip-audit -q && {shlex.join(cmd)} && cat /tmp/pip-audit-output.json"],
        volumes=volumes,
        workdir="/app",
    )

    findings = PipAuditParser.parse(stdout)

    return SCAResult(
        tool="pip_audit",
        target=str(target),
        success=return_code in (0, 1),  # 1 = vulns found
        findings=findings,
        raw_output=stdout,
        error=stderr if return_code not in (0, 1) else "",
        metadata={
            "requirements_file": requirements_file,
            "return_code": return_code,
        },
    )


# ---------------------------------------------------------------------------
# Snyk Scanner
# ---------------------------------------------------------------------------

class SnykParser:
    """Parses Snyk test --json output."""

    @staticmethod
    def parse(raw_json: str) -> list[VulnerabilityFinding]:
        """Parse Snyk JSON output."""
        findings: list[VulnerabilityFinding] = []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            logger.warning("Failed to parse Snyk JSON output")
            return findings

        # Snyk can return a single object or array
        results = data if isinstance(data, list) else [data]

        for result in results:
            vulns = result.get("vulnerabilities", [])
            for vuln in vulns:
                identifiers = vuln.get("identifiers", {})
                cve_ids = identifiers.get("CVE", [])
                cwe_ids = identifiers.get("CWE", [])

                from_path = vuln.get("from", [])
                is_direct = len(from_path) <= 2  # [project, direct_dep]

                cvss_score = vuln.get("cvssScore")
                if cvss_score is not None:
                    try:
                        cvss_score = float(cvss_score)
                    except (ValueError, TypeError):
                        cvss_score = None

                upgrade_path = vuln.get("upgradePath", [])
                fix_recommendation = ""
                if upgrade_path and len(upgrade_path) > 1:
                    fix_recommendation = f"Upgrade path: {' -> '.join(str(u) for u in upgrade_path[1:])}"

                findings.append(VulnerabilityFinding(
                    tool="snyk",
                    package_name=vuln.get("packageName", vuln.get("moduleName", "unknown")),
                    installed_version=vuln.get("version", "unknown"),
                    severity=Severity.from_string(vuln.get("severity", "unknown")),
                    cve_ids=cve_ids,
                    title=vuln.get("title", ""),
                    description=vuln.get("description", ""),
                    affected_versions=vuln.get("semver", {}).get("vulnerable", [""])[0]
                    if isinstance(vuln.get("semver", {}).get("vulnerable"), list)
                    else vuln.get("semver", {}).get("vulnerable", ""),
                    fixed_version=vuln.get("fixedIn", [""])[0]
                    if isinstance(vuln.get("fixedIn"), list) and vuln.get("fixedIn")
                    else "",
                    fix_recommendation=fix_recommendation,
                    cvss_score=cvss_score,
                    url=vuln.get("url", ""),
                    dependency_path=from_path,
                    is_direct=is_direct,
                ))

        return findings


async def snyk_scan(
    target_path: str,
    sandbox: DockerSandbox | None = None,
    snyk_token: str = "",
    scan_type: str = "test",
) -> SCAResult:
    """Run Snyk vulnerability scanning in Docker sandbox.

    Args:
        target_path: Path to project directory.
        sandbox: Optional DockerSandbox instance.
        snyk_token: Snyk API token for authentication.
        scan_type: Type of scan: 'test' or 'monitor'.

    Returns:
        SCAResult with parsed findings.
    """
    sandbox = sandbox or DockerSandbox()
    target = Path(target_path).resolve()

    cmd = ["snyk", scan_type, "--json"]
    env_vars = {}
    if snyk_token:
        env_vars["SNYK_TOKEN"] = snyk_token

    volumes = {str(target): "/app"}
    return_code, stdout, stderr = await sandbox.run(
        image="snyk/snyk:node",
        command=cmd,
        volumes=volumes,
        workdir="/app",
        env_vars=env_vars if env_vars else None,
    )

    findings = SnykParser.parse(stdout)

    return SCAResult(
        tool="snyk",
        target=str(target),
        success=return_code in (0, 1),  # 1 = vulns found
        findings=findings,
        raw_output=stdout,
        error=stderr if return_code not in (0, 1) else "",
        metadata={
            "scan_type": scan_type,
            "return_code": return_code,
            "authenticated": bool(snyk_token),
        },
    )


# ---------------------------------------------------------------------------
# Trivy Scanner
# ---------------------------------------------------------------------------

class TrivyParser:
    """Parses Trivy JSON output."""

    @staticmethod
    def parse(raw_json: str) -> list[VulnerabilityFinding]:
        """Parse Trivy JSON output."""
        findings: list[VulnerabilityFinding] = []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            logger.warning("Failed to parse Trivy JSON output")
            return findings

        results = data.get("Results", [])
        for result in results:
            target_name = result.get("Target", "")
            vulns = result.get("Vulnerabilities", []) or []

            for vuln in vulns:
                vuln_id = vuln.get("VulnerabilityID", "")
                cve_ids = [vuln_id] if vuln_id.startswith("CVE-") else []

                cvss_data = vuln.get("CVSS", {})
                cvss_score = None
                if cvss_data:
                    # Try NVD first, then any source
                    for source in ["nvd", "ghsa", "redhat"]:
                        if source in cvss_data:
                            cvss_score = cvss_data[source].get("V3Score")
                            break
                    if cvss_score is None:
                        for _source, score_data in cvss_data.items():
                            if isinstance(score_data, dict):
                                cvss_score = score_data.get("V3Score")
                                if cvss_score is not None:
                                    break

                fixed_version = vuln.get("FixedVersion", "")
                pkg_name = vuln.get("PkgName", "unknown")
                fix_rec = f"Upgrade {pkg_name} to {fixed_version}" if fixed_version else "No fix available"

                findings.append(VulnerabilityFinding(
                    tool="trivy",
                    package_name=pkg_name,
                    installed_version=vuln.get("InstalledVersion", "unknown"),
                    severity=Severity.from_string(vuln.get("Severity", "UNKNOWN")),
                    cve_ids=cve_ids,
                    title=vuln.get("Title", ""),
                    description=vuln.get("Description", ""),
                    affected_versions=vuln.get("InstalledVersion", ""),
                    fixed_version=fixed_version,
                    fix_recommendation=fix_rec,
                    cvss_score=cvss_score,
                    url=vuln.get("PrimaryURL", ""),
                    dependency_path=[target_name, pkg_name],
                    is_direct=True,
                ))

        return findings


async def trivy_scan(
    target_path: str,
    sandbox: DockerSandbox | None = None,
    scan_type: str = "fs",
    severity_filter: list[str] | None = None,
) -> SCAResult:
    """Run Trivy container/filesystem/repo scanning.

    Args:
        target_path: Path to scan target (directory, image name, etc.).
        sandbox: Optional DockerSandbox instance.
        scan_type: One of 'fs', 'image', 'repo', 'config'.
        severity_filter: List of severities to include, e.g. ['CRITICAL', 'HIGH'].

    Returns:
        SCAResult with parsed findings.
    """
    sandbox = sandbox or DockerSandbox()
    target = Path(target_path).resolve()

    cmd = ["trivy", scan_type, "--format", "json"]
    if severity_filter:
        cmd.extend(["--severity", ",".join(severity_filter)])

    if scan_type in ("fs", "config"):
        cmd.append("/app")
        volumes = {str(target): "/app"}
    elif scan_type == "image":
        cmd.append(target_path)  # Image name as-is
        volumes = None
    elif scan_type == "repo":
        cmd.append(target_path)  # Repo URL
        volumes = None
    else:
        return SCAResult(
            tool="trivy",
            target=str(target),
            success=False,
            error=f"Unsupported scan type: {scan_type}",
        )

    return_code, stdout, stderr = await sandbox.run(
        image="aquasec/trivy:latest",
        command=cmd,
        volumes=volumes,
    )

    findings = TrivyParser.parse(stdout)

    return SCAResult(
        tool="trivy",
        target=str(target),
        success=return_code == 0 or len(findings) > 0,
        findings=findings,
        raw_output=stdout,
        error=stderr if return_code != 0 and not findings else "",
        metadata={
            "scan_type": scan_type,
            "severity_filter": severity_filter,
            "return_code": return_code,
        },
    )


# ---------------------------------------------------------------------------
# SBOM Generator
# ---------------------------------------------------------------------------

async def sbom_generate(
    target_path: str,
    sandbox: DockerSandbox | None = None,
    output_format: SBOMFormat = SBOMFormat.CYCLONEDX,
) -> SCAResult:
    """Generate Software Bill of Materials (SBOM).

    Args:
        target_path: Path to project directory.
        sandbox: Optional DockerSandbox instance.
        output_format: CycloneDX or SPDX format.

    Returns:
        SCAResult with SBOM data in the sbom field.
    """
    sandbox = sandbox or DockerSandbox()
    target = Path(target_path).resolve()

    if output_format == SBOMFormat.CYCLONEDX:
        cmd = ["trivy", "fs", "--format", "cyclonedx", "--output", "/tmp/sbom.json", "/app"]
    else:  # SPDX
        cmd = ["trivy", "fs", "--format", "spdx-json", "--output", "/tmp/sbom.json", "/app"]

    volumes = {str(target): "/app"}
    return_code, stdout, stderr = await sandbox.run(
        image="aquasec/trivy:latest",
        command=["sh", "-c", f"{shlex.join(cmd)} && cat /tmp/sbom.json"],
        volumes=volumes,
    )

    sbom_data = None
    try:
        sbom_data = json.loads(stdout)
    except json.JSONDecodeError:
        logger.warning("Failed to parse SBOM JSON output")

    return SCAResult(
        tool="sbom_generate",
        target=str(target),
        success=sbom_data is not None,
        sbom=sbom_data,
        raw_output=stdout,
        error=stderr if sbom_data is None else "",
        metadata={
            "format": output_format.value,
            "return_code": return_code,
        },
    )


# ---------------------------------------------------------------------------
# License Checker
# ---------------------------------------------------------------------------

# Known problematic licenses
COPYLEFT_LICENSES = {
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
    "AGPL-1.0", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "SSPL-1.0", "EUPL-1.1", "EUPL-1.2",
    "OSL-3.0", "RPL-1.1", "RPL-1.5",
    "CPAL-1.0", "CC-BY-SA-4.0",
}

WEAK_COPYLEFT_LICENSES = {
    "LGPL-2.0", "LGPL-2.0-only", "LGPL-2.0-or-later",
    "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MPL-1.0", "MPL-1.1", "MPL-2.0",
    "EPL-1.0", "EPL-2.0", "CPL-1.0",
}

PERMISSIVE_LICENSES = {
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Unlicense", "0BSD", "CC0-1.0", "Zlib",
    "PSF-2.0", "Python-2.0", "BSL-1.0",
}


class LicenseChecker:
    """Checks package licenses against policy."""

    def __init__(
        self,
        denied_licenses: set[str] | None = None,
        allowed_licenses: set[str] | None = None,
    ):
        self.denied_licenses = denied_licenses or COPYLEFT_LICENSES
        self.allowed_licenses = allowed_licenses or PERMISSIVE_LICENSES

    def classify_license(self, license_id: str) -> LicenseRisk:
        """Classify a license by risk level."""
        normalized = license_id.strip()
        if normalized in self.denied_licenses or normalized in COPYLEFT_LICENSES:
            return LicenseRisk.HIGH
        if normalized in WEAK_COPYLEFT_LICENSES:
            return LicenseRisk.MEDIUM
        if normalized in self.allowed_licenses or normalized in PERMISSIVE_LICENSES:
            return LicenseRisk.LOW
        return LicenseRisk.UNKNOWN

    def check_package(
        self, name: str, version: str, license_id: str
    ) -> LicenseFinding:
        """Check a single package license."""
        risk = self.classify_license(license_id)
        reason = ""
        if risk == LicenseRisk.HIGH:
            reason = f"Copyleft license {license_id} requires source code disclosure"
        elif risk == LicenseRisk.MEDIUM:
            reason = f"Weak copyleft license {license_id} may have linking restrictions"
        elif risk == LicenseRisk.UNKNOWN:
            reason = f"Unknown license {license_id} — manual review required"

        return LicenseFinding(
            package_name=name,
            version=version,
            license_id=license_id,
            license_name=license_id,
            risk=risk,
            reason=reason,
        )

    def parse_sbom_licenses(self, sbom: dict[str, Any]) -> list[LicenseFinding]:
        """Extract and check licenses from an SBOM."""
        findings: list[LicenseFinding] = []

        # CycloneDX format
        components = sbom.get("components", [])
        for comp in components:
            name = comp.get("name", "unknown")
            version = comp.get("version", "unknown")
            licenses = comp.get("licenses", [])
            for lic in licenses:
                if isinstance(lic, dict):
                    license_obj = lic.get("license", lic)
                    lic_id = license_obj.get("id", license_obj.get("name", "unknown"))
                else:
                    lic_id = str(lic)
                findings.append(self.check_package(name, version, lic_id))

        # SPDX format
        packages = sbom.get("packages", [])
        for pkg in packages:
            name = pkg.get("name", "unknown")
            version = pkg.get("versionInfo", "unknown")
            lic_concluded = pkg.get("licenseConcluded", "NOASSERTION")
            if lic_concluded and lic_concluded != "NOASSERTION":
                findings.append(self.check_package(name, version, lic_concluded))

        return findings


async def license_check(
    target_path: str,
    sandbox: DockerSandbox | None = None,
    denied_licenses: set[str] | None = None,
    allowed_licenses: set[str] | None = None,
) -> SCAResult:
    """Scan for problematic licenses in project dependencies.

    Args:
        target_path: Path to project directory.
        sandbox: Optional DockerSandbox instance.
        denied_licenses: Set of license IDs to flag as violations.
        allowed_licenses: Set of explicitly allowed license IDs.

    Returns:
        SCAResult with license findings.
    """
    # First generate SBOM, then check licenses
    sbom_result = await sbom_generate(target_path, sandbox)
    if not sbom_result.success or not sbom_result.sbom:
        return SCAResult(
            tool="license_check",
            target=str(Path(target_path).resolve()),
            success=False,
            error=sbom_result.error or "Failed to generate SBOM for license analysis",
        )

    checker = LicenseChecker(
        denied_licenses=denied_licenses,
        allowed_licenses=allowed_licenses,
    )
    license_findings = checker.parse_sbom_licenses(sbom_result.sbom)

    return SCAResult(
        tool="license_check",
        target=str(Path(target_path).resolve()),
        success=True,
        license_findings=license_findings,
        sbom=sbom_result.sbom,
        metadata={
            "total_packages": len(license_findings),
            "high_risk": sum(1 for f in license_findings if f.risk == LicenseRisk.HIGH),
            "medium_risk": sum(1 for f in license_findings if f.risk == LicenseRisk.MEDIUM),
            "unknown_risk": sum(1 for f in license_findings if f.risk == LicenseRisk.UNKNOWN),
        },
    )


# ---------------------------------------------------------------------------
# Dependency Graph Builder
# ---------------------------------------------------------------------------

class DependencyGraphBuilder:
    """Builds and analyzes dependency trees for transitive vulnerability detection."""

    def __init__(self) -> None:
        self.nodes: dict[str, DependencyNode] = {}

    def add_node(self, name: str, version: str, is_direct: bool = True) -> DependencyNode:
        """Add a dependency node to the graph."""
        key = f"{name}@{version}"
        if key not in self.nodes:
            self.nodes[key] = DependencyNode(
                name=name, version=version, is_direct=is_direct
            )
        return self.nodes[key]

    def add_edge(self, parent_name: str, parent_version: str, child_name: str, child_version: str) -> None:
        """Add a dependency relationship edge."""
        parent_key = f"{parent_name}@{parent_version}"
        child_key = f"{child_name}@{child_version}"

        if parent_key not in self.nodes:
            self.add_node(parent_name, parent_version, is_direct=True)
        if child_key not in self.nodes:
            self.add_node(child_name, child_version, is_direct=False)

        if child_key not in self.nodes[parent_key].dependencies:
            self.nodes[parent_key].dependencies.append(child_key)

    def attach_vulnerabilities(self, findings: list[VulnerabilityFinding]) -> None:
        """Attach vulnerability findings to matching graph nodes."""
        for finding in findings:
            matched = False
            for key, node in self.nodes.items():
                if node.name == finding.package_name:
                    node.vulnerabilities.append(finding)
                    matched = True
            if not matched:
                # Create node for packages not yet in graph
                node = self.add_node(
                    finding.package_name,
                    finding.installed_version,
                    is_direct=finding.is_direct,
                )
                node.vulnerabilities.append(finding)

    def find_transitive_vulnerabilities(self) -> list[dict[str, Any]]:
        """Find all transitive (indirect) vulnerability paths."""
        transitive: list[dict[str, Any]] = []

        for key, node in self.nodes.items():
            if not node.is_direct:
                continue
            # BFS from direct deps to find vulnerable transitive deps
            paths = self._find_vulnerable_paths(key, set())
            transitive.extend(paths)

        return transitive

    def _find_vulnerable_paths(
        self, start_key: str, visited: set[str]
    ) -> list[dict[str, Any]]:
        """BFS to find paths to vulnerable dependencies."""
        results: list[dict[str, Any]] = []
        if start_key in visited:
            return results
        visited.add(start_key)

        node = self.nodes.get(start_key)
        if not node:
            return results

        for dep_key in node.dependencies:
            dep_node = self.nodes.get(dep_key)
            if not dep_node:
                continue

            if dep_node.vulnerabilities:
                results.append({
                    "source": start_key,
                    "vulnerable_dep": dep_key,
                    "vulnerabilities": [
                        {
                            "cve_ids": v.cve_ids,
                            "severity": v.severity.value,
                            "title": v.title,
                        }
                        for v in dep_node.vulnerabilities
                    ],
                })

            # Recurse into transitive deps
            results.extend(self._find_vulnerable_paths(dep_key, visited))

        return results

    def get_depth(self) -> int:
        """Calculate maximum depth of the dependency tree."""
        if not self.nodes:
            return 0

        direct_nodes = [k for k, v in self.nodes.items() if v.is_direct]
        if not direct_nodes:
            return 1

        max_depth = 0
        for key in direct_nodes:
            depth = self._calculate_depth(key, set())
            max_depth = max(max_depth, depth)
        return max_depth

    def _calculate_depth(self, key: str, visited: set[str]) -> int:
        """Calculate depth from a given node."""
        if key in visited:
            return 0
        visited.add(key)

        node = self.nodes.get(key)
        if not node or not node.dependencies:
            return 1

        child_depths = [
            self._calculate_depth(dep, visited) for dep in node.dependencies
        ]
        return 1 + max(child_depths) if child_depths else 1

    def get_stats(self) -> dict[str, Any]:
        """Get summary statistics for the dependency graph."""
        total = len(self.nodes)
        direct = sum(1 for n in self.nodes.values() if n.is_direct)
        transitive = total - direct
        vulnerable = sum(1 for n in self.nodes.values() if n.vulnerabilities)

        return {
            "total_dependencies": total,
            "direct_dependencies": direct,
            "transitive_dependencies": transitive,
            "vulnerable_dependencies": vulnerable,
            "max_depth": self.get_depth(),
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full graph."""
        return {
            "nodes": {k: v.to_dict() for k, v in self.nodes.items()},
            "stats": self.get_stats(),
            "transitive_vulns": self.find_transitive_vulnerabilities(),
        }


def parse_npm_ls_json(raw_json: str) -> DependencyGraphBuilder:
    """Parse `npm ls --json` output into a dependency graph."""
    builder = DependencyGraphBuilder()

    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return builder

    def _walk(deps: dict[str, Any], parent_name: str | None = None, parent_version: str | None = None) -> None:
        for name, info in deps.items():
            version = info.get("version", "unknown")
            is_direct = parent_name is None
            builder.add_node(name, version, is_direct=is_direct)
            if parent_name and parent_version:
                builder.add_edge(parent_name, parent_version, name, version)

            child_deps = info.get("dependencies", {})
            if child_deps:
                _walk(child_deps, name, version)

    root_deps = data.get("dependencies", {})
    _walk(root_deps)

    return builder


def parse_pip_deps_json(raw_json: str) -> DependencyGraphBuilder:
    """Parse `pipdeptree --json` output into a dependency graph."""
    builder = DependencyGraphBuilder()

    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return builder

    if not isinstance(data, list):
        return builder

    for entry in data:
        pkg = entry.get("package", {})
        name = pkg.get("package_name", pkg.get("key", "unknown"))
        version = pkg.get("installed_version", "unknown")
        builder.add_node(name, version, is_direct=True)

        for dep in entry.get("dependencies", []):
            dep_name = dep.get("package_name", dep.get("key", "unknown"))
            dep_version = dep.get("installed_version", "unknown")
            builder.add_node(dep_name, dep_version, is_direct=False)
            builder.add_edge(name, version, dep_name, dep_version)

    return builder


async def dependency_graph(
    target_path: str,
    sandbox: DockerSandbox | None = None,
    ecosystem: str = "auto",
    vulnerability_findings: list[VulnerabilityFinding] | None = None,
) -> SCAResult:
    """Build and analyze dependency trees for transitive vulnerability detection.

    Args:
        target_path: Path to project directory.
        sandbox: Optional DockerSandbox instance.
        ecosystem: 'npm', 'pip', or 'auto' (detect from files).
        vulnerability_findings: Optional pre-existing findings to attach.

    Returns:
        SCAResult with dependency_graph populated.
    """
    sandbox = sandbox or DockerSandbox()
    target = Path(target_path).resolve()

    detected_ecosystem = ecosystem
    if ecosystem == "auto":
        if (target / "package.json").exists():
            detected_ecosystem = "npm"
        elif (target / "requirements.txt").exists() or (target / "setup.py").exists():
            detected_ecosystem = "pip"
        else:
            return SCAResult(
                tool="dependency_graph",
                target=str(target),
                success=False,
                error="Could not detect package ecosystem. Specify ecosystem parameter.",
            )

    volumes = {str(target): "/app"}

    if detected_ecosystem == "npm":
        return_code, stdout, stderr = await sandbox.run(
            image="node:20-slim",
            command=["sh", "-c", "npm install --package-lock-only 2>/dev/null; npm ls --json --all 2>/dev/null"],
            volumes=volumes,
            workdir="/app",
        )
        builder = parse_npm_ls_json(stdout)
    elif detected_ecosystem == "pip":
        return_code, stdout, stderr = await sandbox.run(
            image="python:3.11-slim",
            command=["sh", "-c",
                     "pip install pipdeptree -q 2>/dev/null && "
                     "pip install -r /app/requirements.txt -q 2>/dev/null; "
                     "pipdeptree --json 2>/dev/null"],
            volumes=volumes,
            workdir="/app",
        )
        builder = parse_pip_deps_json(stdout)
    else:
        return SCAResult(
            tool="dependency_graph",
            target=str(target),
            success=False,
            error=f"Unsupported ecosystem: {detected_ecosystem}",
        )

    if vulnerability_findings:
        builder.attach_vulnerabilities(vulnerability_findings)

    return SCAResult(
        tool="dependency_graph",
        target=str(target),
        success=len(builder.nodes) > 0,
        dependency_graph=builder.nodes,
        findings=[
            vuln
            for node in builder.nodes.values()
            for vuln in node.vulnerabilities
        ],
        raw_output=stdout,
        metadata={
            "ecosystem": detected_ecosystem,
            **builder.get_stats(),
        },
    )
