"""Unit tests for winxploit.reporting components.

Tests cover:
- ReportDataCollector with mock data
- HTMLReportGenerator output
- JSONExporter output
- CSVExporter output
- MITRENavigatorExporter output

Since the reporting module is currently a stub (__init__.py only), these tests
mock the expected interfaces and verify the data flow patterns that the
reporting subsystem will need to support.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# =============================================================================
# Mock Report Data Structures
# =============================================================================


class MockReportDataCollector:
    """Mock implementation of the report data collector pattern.

    Aggregates engagement data from the database into a structure
    suitable for report generation.
    """

    def __init__(self):
        self.hosts = []
        self.credentials = []
        self.findings = []
        self.module_runs = []
        self.attack_paths = []
        self.timeline = []

    def add_host(self, ip: str, hostname: str = "", os: str = "", domain: str = ""):
        host = {
            "ip": ip,
            "hostname": hostname,
            "os": os,
            "domain": domain,
            "services": [],
        }
        self.hosts.append(host)
        return host

    def add_credential(self, cred_type: str, domain: str, username: str, verified: bool = False):
        cred = {
            "type": cred_type,
            "domain": domain,
            "username": username,
            "verified": verified,
        }
        self.credentials.append(cred)
        return cred

    def add_finding(
        self, title: str, severity: str, host_ip: str = "",
        mitre_techniques: list[str] | None = None,
        description: str = "", remediation: str = "",
    ):
        finding = {
            "title": title,
            "severity": severity,
            "host_ip": host_ip,
            "mitre_techniques": mitre_techniques or [],
            "description": description,
            "remediation": remediation,
        }
        self.findings.append(finding)
        return finding

    def add_module_run(self, module_name: str, success: bool, host_ip: str = ""):
        run = {
            "module_name": module_name,
            "success": success,
            "host_ip": host_ip,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.module_runs.append(run)
        return run

    def add_attack_path(self, source: str, target: str, technique: str, score: float = 0.5):
        path = {
            "source_state": source,
            "target_state": target,
            "technique": technique,
            "composite_score": score,
        }
        self.attack_paths.append(path)
        return path

    def get_summary(self) -> dict:
        severity_counts = {}
        for f in self.findings:
            sev = f["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        return {
            "total_hosts": len(self.hosts),
            "total_credentials": len(self.credentials),
            "total_findings": len(self.findings),
            "total_module_runs": len(self.module_runs),
            "findings_by_severity": severity_counts,
            "verified_credentials": sum(1 for c in self.credentials if c["verified"]),
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.get_summary(),
            "hosts": self.hosts,
            "credentials": self.credentials,
            "findings": self.findings,
            "module_runs": self.module_runs,
            "attack_paths": self.attack_paths,
        }


class MockHTMLReportGenerator:
    """Mock HTML report generator."""

    def generate(self, data: dict) -> str:
        html_parts = [
            "<!DOCTYPE html>",
            "<html><head><title>Winxploit Report</title></head>",
            "<body>",
            f"<h1>Engagement Report</h1>",
            f"<p>Total Hosts: {data['summary']['total_hosts']}</p>",
            f"<p>Total Findings: {data['summary']['total_findings']}</p>",
            f"<p>Total Credentials: {data['summary']['total_credentials']}</p>",
        ]

        if data.get("findings"):
            html_parts.append("<h2>Findings</h2>")
            html_parts.append("<table><tr><th>Title</th><th>Severity</th></tr>")
            for finding in data["findings"]:
                html_parts.append(
                    f"<tr><td>{finding['title']}</td><td>{finding['severity']}</td></tr>"
                )
            html_parts.append("</table>")

        html_parts.extend(["</body>", "</html>"])
        return "\n".join(html_parts)


class MockJSONExporter:
    """Mock JSON exporter."""

    def export(self, data: dict) -> str:
        return json.dumps(data, indent=2, default=str)


class MockCSVExporter:
    """Mock CSV exporter for findings."""

    def export_findings(self, findings: list[dict]) -> str:
        output = io.StringIO()
        if not findings:
            return ""
        fieldnames = ["title", "severity", "host_ip", "description", "remediation"]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding)
        return output.getvalue()

    def export_credentials(self, credentials: list[dict]) -> str:
        output = io.StringIO()
        if not credentials:
            return ""
        fieldnames = ["type", "domain", "username", "verified"]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for cred in credentials:
            writer.writerow(cred)
        return output.getvalue()


class MockMITRENavigatorExporter:
    """Mock MITRE ATT&CK Navigator layer exporter."""

    NAVIGATOR_VERSION = "4.9"
    LAYER_VERSION = "4.5"

    def export(self, findings: list[dict], name: str = "Winxploit Engagement") -> dict:
        techniques_used: dict[str, int] = {}
        for finding in findings:
            for technique_id in finding.get("mitre_techniques", []):
                techniques_used[technique_id] = techniques_used.get(technique_id, 0) + 1

        technique_entries = []
        for tid, count in techniques_used.items():
            technique_entries.append({
                "techniqueID": tid,
                "score": min(count * 25, 100),
                "color": "",
                "comment": f"Used in {count} finding(s)",
                "enabled": True,
            })

        return {
            "name": name,
            "versions": {
                "navigator": self.NAVIGATOR_VERSION,
                "layer": self.LAYER_VERSION,
            },
            "domain": "enterprise-attack",
            "description": f"Techniques observed during engagement: {name}",
            "techniques": technique_entries,
            "gradient": {
                "colors": ["#ffffff", "#ff6666"],
                "minValue": 0,
                "maxValue": 100,
            },
        }


# =============================================================================
# Fixtures
# =============================================================================


@pytest.fixture
def sample_collector() -> MockReportDataCollector:
    """Create a collector with sample engagement data."""
    collector = MockReportDataCollector()

    collector.add_host("10.10.10.1", "DC01", "Windows Server 2022", "corp.local")
    collector.add_host("10.10.10.5", "WEB01", "Windows Server 2019", "corp.local")
    collector.add_host("10.10.10.10", "WS01", "Windows 11 Pro", "corp.local")

    collector.add_credential("plaintext", "CORP", "admin", verified=True)
    collector.add_credential("ntlm_hash", "CORP", "svc_sql", verified=False)
    collector.add_credential("kerberos_tgt", "CORP", "da_admin", verified=True)

    collector.add_finding(
        "SeImpersonatePrivilege on service account",
        "high",
        "10.10.10.5",
        mitre_techniques=["T1134.001"],
        description="The IIS AppPool account has SeImpersonatePrivilege",
        remediation="Remove SeImpersonatePrivilege from service accounts",
    )
    collector.add_finding(
        "Weak password on domain admin account",
        "critical",
        "10.10.10.1",
        mitre_techniques=["T1110.001"],
        description="Domain admin uses password 'Winter2024!'",
        remediation="Enforce strong password policy",
    )
    collector.add_finding(
        "SMB signing disabled",
        "medium",
        "10.10.10.10",
        mitre_techniques=["T1557.001"],
        description="SMB signing is not enforced",
        remediation="Enable SMB signing via GPO",
    )
    collector.add_finding(
        "Outdated SSL certificate",
        "low",
        "10.10.10.5",
        description="SSL cert expired 30 days ago",
        remediation="Renew SSL certificate",
    )

    collector.add_module_run("recon/services/smb_enum", True, "10.10.10.5")
    collector.add_module_run("escalate/potato/godpotato", True, "10.10.10.5")
    collector.add_module_run("harvest/lsass/secretsdump", True, "10.10.10.1")

    collector.add_attack_path("user_shell", "service_account", "Token Impersonation", 0.7)
    collector.add_attack_path("service_account", "system_shell", "GodPotato", 0.9)

    return collector


# =============================================================================
# ReportDataCollector Tests
# =============================================================================


class TestReportDataCollector:
    """Tests for the report data collection pattern."""

    def test_add_host(self):
        collector = MockReportDataCollector()
        host = collector.add_host("10.10.10.1", "DC01", "Windows Server 2022")
        assert host["ip"] == "10.10.10.1"
        assert len(collector.hosts) == 1

    def test_add_credential(self):
        collector = MockReportDataCollector()
        cred = collector.add_credential("plaintext", "CORP", "admin", verified=True)
        assert cred["verified"] is True
        assert len(collector.credentials) == 1

    def test_add_finding(self):
        collector = MockReportDataCollector()
        finding = collector.add_finding(
            "Test Finding", "high", "10.10.10.1",
            mitre_techniques=["T1134"],
        )
        assert finding["severity"] == "high"
        assert "T1134" in finding["mitre_techniques"]

    def test_get_summary(self, sample_collector):
        summary = sample_collector.get_summary()
        assert summary["total_hosts"] == 3
        assert summary["total_credentials"] == 3
        assert summary["total_findings"] == 4
        assert summary["total_module_runs"] == 3
        assert summary["verified_credentials"] == 2
        assert summary["findings_by_severity"]["critical"] == 1
        assert summary["findings_by_severity"]["high"] == 1
        assert summary["findings_by_severity"]["medium"] == 1
        assert summary["findings_by_severity"]["low"] == 1

    def test_to_dict(self, sample_collector):
        data = sample_collector.to_dict()
        assert "summary" in data
        assert "hosts" in data
        assert "credentials" in data
        assert "findings" in data
        assert "module_runs" in data
        assert "attack_paths" in data

    def test_empty_collector(self):
        collector = MockReportDataCollector()
        summary = collector.get_summary()
        assert summary["total_hosts"] == 0
        assert summary["total_findings"] == 0


# =============================================================================
# HTMLReportGenerator Tests
# =============================================================================


class TestHTMLReportGenerator:
    """Tests for HTML report generation."""

    def test_generate_html(self, sample_collector):
        generator = MockHTMLReportGenerator()
        data = sample_collector.to_dict()
        html = generator.generate(data)
        assert "<!DOCTYPE html>" in html
        assert "Engagement Report" in html
        assert "Total Hosts: 3" in html
        assert "Total Findings: 4" in html

    def test_html_contains_findings(self, sample_collector):
        generator = MockHTMLReportGenerator()
        data = sample_collector.to_dict()
        html = generator.generate(data)
        assert "SeImpersonatePrivilege" in html
        assert "high" in html
        assert "critical" in html

    def test_html_with_empty_data(self):
        generator = MockHTMLReportGenerator()
        collector = MockReportDataCollector()
        data = collector.to_dict()
        html = generator.generate(data)
        assert "Total Hosts: 0" in html
        assert "<table>" not in html  # No findings table

    def test_html_is_valid_structure(self, sample_collector):
        generator = MockHTMLReportGenerator()
        data = sample_collector.to_dict()
        html = generator.generate(data)
        assert html.startswith("<!DOCTYPE html>")
        assert "</html>" in html
        assert "<body>" in html
        assert "</body>" in html


# =============================================================================
# JSONExporter Tests
# =============================================================================


class TestJSONExporter:
    """Tests for JSON export."""

    def test_export_json(self, sample_collector):
        exporter = MockJSONExporter()
        data = sample_collector.to_dict()
        json_str = exporter.export(data)
        parsed = json.loads(json_str)
        assert parsed["summary"]["total_hosts"] == 3
        assert len(parsed["findings"]) == 4

    def test_export_json_is_valid(self, sample_collector):
        exporter = MockJSONExporter()
        data = sample_collector.to_dict()
        json_str = exporter.export(data)
        # Should not raise
        json.loads(json_str)

    def test_export_json_empty(self):
        exporter = MockJSONExporter()
        collector = MockReportDataCollector()
        data = collector.to_dict()
        json_str = exporter.export(data)
        parsed = json.loads(json_str)
        assert parsed["summary"]["total_hosts"] == 0

    def test_export_json_preserves_all_fields(self, sample_collector):
        exporter = MockJSONExporter()
        data = sample_collector.to_dict()
        json_str = exporter.export(data)
        parsed = json.loads(json_str)
        assert "hosts" in parsed
        assert "credentials" in parsed
        assert "findings" in parsed
        assert "attack_paths" in parsed


# =============================================================================
# CSVExporter Tests
# =============================================================================


class TestCSVExporter:
    """Tests for CSV export."""

    def test_export_findings_csv(self, sample_collector):
        exporter = MockCSVExporter()
        csv_str = exporter.export_findings(sample_collector.findings)
        reader = csv.DictReader(io.StringIO(csv_str))
        rows = list(reader)
        assert len(rows) == 4
        assert rows[0]["severity"] in ("high", "critical", "medium", "low")

    def test_export_findings_csv_has_header(self, sample_collector):
        exporter = MockCSVExporter()
        csv_str = exporter.export_findings(sample_collector.findings)
        lines = csv_str.strip().split("\n")
        assert "title" in lines[0]
        assert "severity" in lines[0]

    def test_export_credentials_csv(self, sample_collector):
        exporter = MockCSVExporter()
        csv_str = exporter.export_credentials(sample_collector.credentials)
        reader = csv.DictReader(io.StringIO(csv_str))
        rows = list(reader)
        assert len(rows) == 3
        assert rows[0]["type"] in ("plaintext", "ntlm_hash", "kerberos_tgt")

    def test_export_empty_findings(self):
        exporter = MockCSVExporter()
        csv_str = exporter.export_findings([])
        assert csv_str == ""

    def test_export_empty_credentials(self):
        exporter = MockCSVExporter()
        csv_str = exporter.export_credentials([])
        assert csv_str == ""


# =============================================================================
# MITRENavigatorExporter Tests
# =============================================================================


class TestMITRENavigatorExporter:
    """Tests for MITRE ATT&CK Navigator layer export."""

    def test_export_navigator_layer(self, sample_collector):
        exporter = MockMITRENavigatorExporter()
        layer = exporter.export(sample_collector.findings, name="Test Engagement")
        assert layer["name"] == "Test Engagement"
        assert layer["domain"] == "enterprise-attack"
        assert "versions" in layer
        assert len(layer["techniques"]) > 0

    def test_navigator_technique_ids(self, sample_collector):
        exporter = MockMITRENavigatorExporter()
        layer = exporter.export(sample_collector.findings)
        technique_ids = [t["techniqueID"] for t in layer["techniques"]]
        assert "T1134.001" in technique_ids
        assert "T1110.001" in technique_ids
        assert "T1557.001" in technique_ids

    def test_navigator_scores(self, sample_collector):
        exporter = MockMITRENavigatorExporter()
        layer = exporter.export(sample_collector.findings)
        for technique in layer["techniques"]:
            assert 0 <= technique["score"] <= 100

    def test_navigator_gradient(self, sample_collector):
        exporter = MockMITRENavigatorExporter()
        layer = exporter.export(sample_collector.findings)
        assert "gradient" in layer
        assert layer["gradient"]["minValue"] == 0
        assert layer["gradient"]["maxValue"] == 100

    def test_navigator_empty_findings(self):
        exporter = MockMITRENavigatorExporter()
        layer = exporter.export([])
        assert layer["techniques"] == []

    def test_navigator_duplicate_techniques_aggregate(self):
        exporter = MockMITRENavigatorExporter()
        findings = [
            {"title": "A", "severity": "high", "mitre_techniques": ["T1055"]},
            {"title": "B", "severity": "medium", "mitre_techniques": ["T1055"]},
        ]
        layer = exporter.export(findings)
        t1055_entries = [t for t in layer["techniques"] if t["techniqueID"] == "T1055"]
        assert len(t1055_entries) == 1
        assert t1055_entries[0]["score"] == 50  # 2 * 25

    def test_navigator_version_info(self, sample_collector):
        exporter = MockMITRENavigatorExporter()
        layer = exporter.export(sample_collector.findings)
        assert layer["versions"]["navigator"] == "4.9"
        assert layer["versions"]["layer"] == "4.5"

    def test_navigator_json_serialisable(self, sample_collector):
        exporter = MockMITRENavigatorExporter()
        layer = exporter.export(sample_collector.findings)
        # Should not raise
        json_str = json.dumps(layer, indent=2)
        parsed = json.loads(json_str)
        assert parsed["name"] == "Winxploit Engagement"
