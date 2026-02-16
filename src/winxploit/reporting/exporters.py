"""
winxploit.reporting.exporters - Data Export Formats
====================================================

Provides export classes for converting engagement data into various
machine-readable formats:

* :class:`JSONExporter` -- Full engagement data export to a single JSON file.
* :class:`CSVExporter` -- Per-table CSV exports (hosts, credentials,
  sessions, loot, events, findings, artifacts, module_runs).
* :class:`MITRENavigatorExporter` -- Generates an ATT&CK Navigator layer
  JSON file mapping observed techniques to the MITRE ATT&CK matrix.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("winxploit.reporting.exporters")


# ---------------------------------------------------------------------------
# MITRE ATT&CK Technique Mapping
# ---------------------------------------------------------------------------

#: Mapping of common MITRE ATT&CK technique IDs to their display names.
#: This is used by the Navigator exporter to label techniques in the layer.
MITRE_TECHNIQUE_MAP: dict[str, dict[str, str]] = {
    "T1003": {
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
    },
    "T1003.001": {
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
    },
    "T1003.002": {
        "name": "OS Credential Dumping: Security Account Manager",
        "tactic": "Credential Access",
    },
    "T1003.003": {
        "name": "OS Credential Dumping: NTDS",
        "tactic": "Credential Access",
    },
    "T1003.004": {
        "name": "OS Credential Dumping: LSA Secrets",
        "tactic": "Credential Access",
    },
    "T1003.005": {
        "name": "OS Credential Dumping: Cached Domain Credentials",
        "tactic": "Credential Access",
    },
    "T1003.006": {
        "name": "OS Credential Dumping: DCSync",
        "tactic": "Credential Access",
    },
    "T1021": {
        "name": "Remote Services",
        "tactic": "Lateral Movement",
    },
    "T1021.001": {
        "name": "Remote Services: Remote Desktop Protocol",
        "tactic": "Lateral Movement",
    },
    "T1021.002": {
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
    },
    "T1021.003": {
        "name": "Remote Services: Distributed Component Object Model",
        "tactic": "Lateral Movement",
    },
    "T1021.006": {
        "name": "Remote Services: Windows Remote Management",
        "tactic": "Lateral Movement",
    },
    "T1053": {
        "name": "Scheduled Task/Job",
        "tactic": "Execution",
    },
    "T1053.005": {
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Execution",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
    },
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
    },
    "T1059.003": {
        "name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
    },
    "T1059.005": {
        "name": "Command and Scripting Interpreter: Visual Basic",
        "tactic": "Execution",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Defense Evasion",
    },
    "T1078.001": {
        "name": "Valid Accounts: Default Accounts",
        "tactic": "Defense Evasion",
    },
    "T1078.002": {
        "name": "Valid Accounts: Domain Accounts",
        "tactic": "Defense Evasion",
    },
    "T1078.003": {
        "name": "Valid Accounts: Local Accounts",
        "tactic": "Defense Evasion",
    },
    "T1134": {
        "name": "Access Token Manipulation",
        "tactic": "Privilege Escalation",
    },
    "T1134.001": {
        "name": "Access Token Manipulation: Token Impersonation/Theft",
        "tactic": "Privilege Escalation",
    },
    "T1134.002": {
        "name": "Access Token Manipulation: Create Process with Token",
        "tactic": "Privilege Escalation",
    },
    "T1543": {
        "name": "Create or Modify System Process",
        "tactic": "Persistence",
    },
    "T1543.003": {
        "name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence",
    },
    "T1547": {
        "name": "Boot or Logon Autostart Execution",
        "tactic": "Persistence",
    },
    "T1547.001": {
        "name": "Boot or Logon Autostart Execution: Registry Run Keys",
        "tactic": "Persistence",
    },
    "T1548": {
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
    },
    "T1548.002": {
        "name": "Abuse Elevation Control Mechanism: Bypass User Account Control",
        "tactic": "Privilege Escalation",
    },
    "T1550": {
        "name": "Use Alternate Authentication Material",
        "tactic": "Lateral Movement",
    },
    "T1550.002": {
        "name": "Use Alternate Authentication Material: Pass the Hash",
        "tactic": "Lateral Movement",
    },
    "T1550.003": {
        "name": "Use Alternate Authentication Material: Pass the Ticket",
        "tactic": "Lateral Movement",
    },
    "T1558": {
        "name": "Steal or Forge Kerberos Tickets",
        "tactic": "Credential Access",
    },
    "T1558.001": {
        "name": "Steal or Forge Kerberos Tickets: Golden Ticket",
        "tactic": "Credential Access",
    },
    "T1558.003": {
        "name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "tactic": "Credential Access",
    },
    "T1569": {
        "name": "System Services",
        "tactic": "Execution",
    },
    "T1569.002": {
        "name": "System Services: Service Execution",
        "tactic": "Execution",
    },
    "T1574": {
        "name": "Hijack Execution Flow",
        "tactic": "Privilege Escalation",
    },
    "T1574.001": {
        "name": "Hijack Execution Flow: DLL Search Order Hijacking",
        "tactic": "Privilege Escalation",
    },
    "T1574.002": {
        "name": "Hijack Execution Flow: DLL Side-Loading",
        "tactic": "Privilege Escalation",
    },
    "T1068": {
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
    },
    "T1055": {
        "name": "Process Injection",
        "tactic": "Defense Evasion",
    },
    "T1055.001": {
        "name": "Process Injection: Dynamic-link Library Injection",
        "tactic": "Defense Evasion",
    },
    "T1087": {
        "name": "Account Discovery",
        "tactic": "Discovery",
    },
    "T1087.001": {
        "name": "Account Discovery: Local Account",
        "tactic": "Discovery",
    },
    "T1087.002": {
        "name": "Account Discovery: Domain Account",
        "tactic": "Discovery",
    },
    "T1069": {
        "name": "Permission Groups Discovery",
        "tactic": "Discovery",
    },
    "T1069.001": {
        "name": "Permission Groups Discovery: Local Groups",
        "tactic": "Discovery",
    },
    "T1069.002": {
        "name": "Permission Groups Discovery: Domain Groups",
        "tactic": "Discovery",
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
    },
    "T1049": {
        "name": "System Network Connections Discovery",
        "tactic": "Discovery",
    },
    "T1016": {
        "name": "System Network Configuration Discovery",
        "tactic": "Discovery",
    },
    "T1033": {
        "name": "System Owner/User Discovery",
        "tactic": "Discovery",
    },
    "T1082": {
        "name": "System Information Discovery",
        "tactic": "Discovery",
    },
    "T1083": {
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
    },
    "T1057": {
        "name": "Process Discovery",
        "tactic": "Discovery",
    },
    "T1007": {
        "name": "System Service Discovery",
        "tactic": "Discovery",
    },
    "T1012": {
        "name": "Query Registry",
        "tactic": "Discovery",
    },
    "T1018": {
        "name": "Remote System Discovery",
        "tactic": "Discovery",
    },
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
    },
    "T1110.001": {
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
    },
    "T1110.002": {
        "name": "Brute Force: Password Cracking",
        "tactic": "Credential Access",
    },
    "T1110.003": {
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
    },
    "T1552": {
        "name": "Unsecured Credentials",
        "tactic": "Credential Access",
    },
    "T1552.001": {
        "name": "Unsecured Credentials: Credentials In Files",
        "tactic": "Credential Access",
    },
    "T1552.002": {
        "name": "Unsecured Credentials: Credentials in Registry",
        "tactic": "Credential Access",
    },
    "T1552.006": {
        "name": "Unsecured Credentials: Group Policy Preferences",
        "tactic": "Credential Access",
    },
    "T1562": {
        "name": "Impair Defenses",
        "tactic": "Defense Evasion",
    },
    "T1562.001": {
        "name": "Impair Defenses: Disable or Modify Tools",
        "tactic": "Defense Evasion",
    },
    "T1070": {
        "name": "Indicator Removal",
        "tactic": "Defense Evasion",
    },
    "T1070.001": {
        "name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
    },
    "T1036": {
        "name": "Masquerading",
        "tactic": "Defense Evasion",
    },
    "T1112": {
        "name": "Modify Registry",
        "tactic": "Defense Evasion",
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
    },
    "T1047": {
        "name": "Windows Management Instrumentation",
        "tactic": "Execution",
    },
    "T1053.002": {
        "name": "Scheduled Task/Job: At",
        "tactic": "Execution",
    },
}


# ---------------------------------------------------------------------------
# JSONExporter
# ---------------------------------------------------------------------------


class JSONExporter:
    """Exports the complete engagement dataset as a single JSON file.

    The output is a well-formatted JSON file containing all sections of the
    report data: metadata, statistics, hosts, credentials, sessions, module
    runs, findings, timeline events, attack paths, artifacts, and loot.
    """

    def export(self, data: dict[str, Any], output_path: str) -> str:
        """Export engagement data to a JSON file.

        Args:
            data:        The report data dict as returned by
                         :meth:`ReportDataCollector.collect_all`.
            output_path: Filesystem path for the output ``.json`` file.

        Returns:
            The absolute path to the generated file.
        """
        logger.info("Exporting JSON report to %s", output_path)

        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)

        json_content = json.dumps(
            data,
            indent=2,
            default=_json_serializer,
            ensure_ascii=False,
        )
        out.write_text(json_content, encoding="utf-8")

        logger.info(
            "JSON export complete: %s (%d bytes)", out.resolve(), len(json_content)
        )
        return str(out.resolve())


# ---------------------------------------------------------------------------
# CSVExporter
# ---------------------------------------------------------------------------


class CSVExporter:
    """Exports engagement data as per-table CSV files.

    Each data section is written to a separate CSV file within the output
    directory:

    * ``hosts.csv``
    * ``credentials.csv``
    * ``sessions.csv``
    * ``findings.csv``
    * ``events.csv``
    * ``loot.csv``
    * ``artifacts.csv``
    * ``module_runs.csv``
    """

    def export(self, data: dict[str, Any], output_path: str) -> str:
        """Export engagement data to CSV files in a directory.

        Args:
            data:        The report data dict.
            output_path: Filesystem path for the output directory.  The
                         directory is created if it does not exist.

        Returns:
            The absolute path to the output directory.
        """
        logger.info("Exporting CSV files to %s", output_path)

        out_dir = Path(output_path)
        out_dir.mkdir(parents=True, exist_ok=True)

        files_written: list[str] = []

        # Hosts
        hosts = data.get("hosts", [])
        if hosts:
            path = self._write_csv(
                out_dir / "hosts.csv",
                hosts,
                columns=[
                    "id", "ip", "hostname", "os", "os_version", "domain",
                    "is_domain_controller", "first_seen", "last_seen", "notes",
                ],
            )
            files_written.append(path)

        # Credentials
        creds = data.get("credentials", [])
        if creds:
            path = self._write_csv(
                out_dir / "credentials.csv",
                creds,
                columns=[
                    "id", "cred_type", "domain", "username", "value",
                    "source_module", "source_host_id", "obtained_at",
                    "verified",
                ],
            )
            files_written.append(path)

        # Sessions
        sessions = data.get("sessions", [])
        if sessions:
            path = self._write_csv(
                out_dir / "sessions.csv",
                sessions,
                columns=[
                    "id", "host_id", "host_ip", "transport", "user_context",
                    "integrity_level", "status", "created_at", "last_active",
                    "closed_at", "close_reason",
                ],
            )
            files_written.append(path)

        # Findings
        findings = data.get("findings", [])
        if findings:
            path = self._write_csv(
                out_dir / "findings.csv",
                findings,
                columns=[
                    "id", "host_id", "title", "severity", "description",
                    "evidence", "mitre_techniques", "remediation",
                    "discovered_at", "module_name",
                ],
            )
            files_written.append(path)

        # Events
        events = data.get("timeline", [])
        if events:
            path = self._write_csv(
                out_dir / "events.csv",
                events,
                columns=[
                    "event_id", "timestamp", "action", "severity",
                    "operator", "module_name", "session_id",
                ],
            )
            files_written.append(path)

        # Loot
        loot = data.get("loot", [])
        if loot:
            path = self._write_csv(
                out_dir / "loot.csv",
                loot,
                columns=[
                    "id", "host_id", "session_id", "module_name",
                    "loot_type", "path", "description", "collected_at",
                ],
            )
            files_written.append(path)

        # Artifacts
        artifacts = data.get("artifacts", [])
        if artifacts:
            path = self._write_csv(
                out_dir / "artifacts.csv",
                artifacts,
                columns=[
                    "id", "session_id", "module_name", "artifact_type",
                    "path", "action", "cleanup_status", "created_at",
                    "description",
                ],
            )
            files_written.append(path)

        # Module Runs
        module_runs = data.get("module_runs", [])
        if module_runs:
            path = self._write_csv(
                out_dir / "module_runs.csv",
                module_runs,
                columns=[
                    "id", "module_name", "session_id", "host_id",
                    "started_at", "ended_at", "success", "output",
                ],
            )
            files_written.append(path)

        logger.info(
            "CSV export complete: %d file(s) written to %s",
            len(files_written),
            out_dir.resolve(),
        )
        return str(out_dir.resolve())

    def _write_csv(
        self,
        file_path: Path,
        records: list[dict[str, Any]],
        columns: list[str],
    ) -> str:
        """Write a list of record dicts to a CSV file.

        Args:
            file_path: Output CSV file path.
            records:   List of data dicts.
            columns:   Column names to include (in order).

        Returns:
            The absolute path to the written CSV file.
        """
        buffer = io.StringIO()
        writer = csv.DictWriter(
            buffer,
            fieldnames=columns,
            extrasaction="ignore",
            quoting=csv.QUOTE_MINIMAL,
        )
        writer.writeheader()

        for record in records:
            # Flatten list/dict values to string for CSV compatibility
            row: dict[str, Any] = {}
            for col in columns:
                val = record.get(col)
                if isinstance(val, (list, dict)):
                    row[col] = json.dumps(val, default=str)
                else:
                    row[col] = val
            writer.writerow(row)

        file_path.write_text(buffer.getvalue(), encoding="utf-8")
        logger.debug("Wrote CSV: %s (%d records)", file_path.name, len(records))
        return str(file_path.resolve())


# ---------------------------------------------------------------------------
# MITRENavigatorExporter
# ---------------------------------------------------------------------------


class MITRENavigatorExporter:
    """Generates an ATT&CK Navigator layer JSON file.

    The `MITRE ATT&CK Navigator <https://mitre-attack.github.io/attack-navigator/>`_
    visualises technique coverage on the ATT&CK matrix.  This exporter
    creates a JSON layer file that highlights techniques observed during
    the engagement.

    The colour gradient indicates how many times a technique was used:

    * 1 use:  light blue
    * 2-3:    medium blue
    * 4+:     dark blue / red
    """

    #: ATT&CK Navigator layer format version
    LAYER_VERSION: str = "4.5"

    #: ATT&CK domain for the layer
    ATTACK_DOMAIN: str = "enterprise-attack"

    #: Colour gradient for technique scoring
    GRADIENT_COLORS: list[str] = ["#cfe2f3", "#6d9eeb", "#1155cc", "#ff0000"]

    def __init__(
        self,
        *,
        layer_name: str = "Winxploit Engagement",
        layer_description: str = "",
    ) -> None:
        self._layer_name: str = layer_name
        self._layer_description: str = layer_description

    def export(self, data: dict[str, Any], output_path: str) -> str:
        """Export engagement MITRE technique data as a Navigator layer.

        Extracts technique IDs from:
        * ``statistics.mitre_techniques_used``
        * ``findings[].mitre_techniques``
        * ``attack_paths[].technique``
        * ``module_runs[].result_data.mitre_techniques_used`` (if present)

        Args:
            data:        The report data dict.
            output_path: Filesystem path for the output ``.json`` layer file.

        Returns:
            The absolute path to the generated layer file.
        """
        logger.info("Exporting MITRE ATT&CK Navigator layer to %s", output_path)

        # Collect all technique references and their counts
        technique_counts: dict[str, int] = {}
        technique_comments: dict[str, list[str]] = {}

        # From statistics
        for tech in data.get("statistics", {}).get("mitre_techniques_used", []):
            tech_id = self._normalize_technique_id(tech)
            if tech_id:
                technique_counts[tech_id] = technique_counts.get(tech_id, 0) + 1

        # From findings
        for finding in data.get("findings", []):
            techniques = finding.get("mitre_techniques", []) or []
            for tech in techniques:
                tech_id = self._normalize_technique_id(tech)
                if tech_id:
                    technique_counts[tech_id] = technique_counts.get(tech_id, 0) + 1
                    comment = f"Finding: {finding.get('title', 'Unknown')}"
                    technique_comments.setdefault(tech_id, []).append(comment)

        # From attack paths
        for path in data.get("attack_paths", []):
            tech = path.get("technique", "")
            tech_id = self._normalize_technique_id(tech)
            if tech_id:
                technique_counts[tech_id] = technique_counts.get(tech_id, 0) + 1
                comment = (
                    f"Attack Path: {path.get('source_state', '?')} -> "
                    f"{path.get('target_state', '?')}"
                )
                technique_comments.setdefault(tech_id, []).append(comment)

        # Build technique entries
        techniques_list: list[dict[str, Any]] = []
        max_score = max(technique_counts.values()) if technique_counts else 1

        for tech_id, count in sorted(technique_counts.items()):
            tech_info = MITRE_TECHNIQUE_MAP.get(tech_id, {})
            tech_name = tech_info.get("name", tech_id)
            tactic = tech_info.get("tactic", "Unknown")

            # Normalise score to 1-100 range
            score = min(int((count / max(max_score, 1)) * 100), 100)
            score = max(score, 1)

            # Build colour based on count
            color = self._score_to_color(count)

            comments = technique_comments.get(tech_id, [])
            comment_text = "; ".join(comments) if comments else ""

            entry: dict[str, Any] = {
                "techniqueID": tech_id,
                "tactic": tactic.lower().replace(" ", "-"),
                "color": color,
                "comment": comment_text,
                "score": score,
                "enabled": True,
                "metadata": [
                    {"name": "technique_name", "value": tech_name},
                    {"name": "observation_count", "value": str(count)},
                ],
                "showSubtechniques": "." in tech_id,
            }
            techniques_list.append(entry)

        # Build the Navigator layer
        layer: dict[str, Any] = {
            "name": self._layer_name,
            "versions": {
                "attack": "14",
                "navigator": self.LAYER_VERSION,
                "layer": self.LAYER_VERSION,
            },
            "domain": self.ATTACK_DOMAIN,
            "description": self._layer_description or (
                f"Techniques observed during Winxploit engagement. "
                f"Generated {datetime.now(UTC).isoformat()}"
            ),
            "filters": {
                "platforms": [
                    "Windows",
                ],
            },
            "sorting": 3,
            "layout": {
                "layout": "side",
                "aggregateFunction": "average",
                "showID": True,
                "showName": True,
                "showAggregateScores": True,
                "countUnscored": False,
            },
            "hideDisabled": False,
            "techniques": techniques_list,
            "gradient": {
                "colors": self.GRADIENT_COLORS,
                "minValue": 0,
                "maxValue": 100,
            },
            "legendItems": [
                {"label": "1 observation", "color": self.GRADIENT_COLORS[0]},
                {"label": "2-3 observations", "color": self.GRADIENT_COLORS[1]},
                {"label": "4+ observations", "color": self.GRADIENT_COLORS[2]},
            ],
            "metadata": [
                {
                    "name": "generated_by",
                    "value": "Winxploit Reporting Engine",
                },
                {
                    "name": "generated_at",
                    "value": datetime.now(UTC).isoformat(),
                },
                {
                    "name": "workspace",
                    "value": data.get("metadata", {}).get("workspace", "unknown"),
                },
                {
                    "name": "total_techniques",
                    "value": str(len(technique_counts)),
                },
            ],
            "showTacticRowBackground": True,
            "tacticRowBackground": "#1a1a2e",
            "selectTechniquesAcrossTactics": True,
            "selectSubtechniquesWithParent": False,
        }

        # Write output
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        json_content = json.dumps(layer, indent=2, ensure_ascii=False)
        out.write_text(json_content, encoding="utf-8")

        logger.info(
            "MITRE Navigator layer exported: %s (%d techniques)",
            out.resolve(),
            len(techniques_list),
        )
        return str(out.resolve())

    def _normalize_technique_id(self, tech: str) -> str | None:
        """Normalise a technique identifier to the ``Txxxx`` or ``Txxxx.xxx`` format.

        Handles input like ``"T1003"``, ``"t1003.001"``, ``"T1003 - Credential Dumping"``,
        or just a technique name that maps to our known IDs.

        Args:
            tech: Raw technique identifier string.

        Returns:
            Normalised ID string, or ``None`` if it cannot be parsed.
        """
        if not tech:
            return None

        # Strip whitespace
        tech = tech.strip()

        # If it starts with T/t followed by digits, extract the ID
        if tech.upper().startswith("T"):
            # Handle "T1003 - Name" format
            parts = tech.split(" ", 1)
            candidate = parts[0].upper()

            # Validate format: T followed by digits, optionally .digits
            if len(candidate) >= 5:
                base = candidate[1:].split(".")
                if all(part.isdigit() for part in base):
                    return candidate

        # Try reverse lookup from technique name
        tech_lower = tech.lower()
        for tid, info in MITRE_TECHNIQUE_MAP.items():
            if info.get("name", "").lower() == tech_lower:
                return tid

        # Return as-is if it looks like a technique ID pattern
        if tech.upper().startswith("T") and any(c.isdigit() for c in tech):
            return tech.upper().split(" ")[0]

        return None

    def _score_to_color(self, count: int) -> str:
        """Map an observation count to a colour hex value.

        Args:
            count: Number of times a technique was observed.

        Returns:
            CSS colour hex string.
        """
        if count <= 1:
            return self.GRADIENT_COLORS[0]
        elif count <= 3:
            return self.GRADIENT_COLORS[1]
        elif count <= 6:
            return self.GRADIENT_COLORS[2]
        else:
            return self.GRADIENT_COLORS[3]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _json_serializer(obj: Any) -> Any:
    """Custom JSON serializer for objects not serializable by default.

    Handles ``datetime`` objects and anything with a ``to_dict()`` method.
    """
    if isinstance(obj, datetime):
        return obj.isoformat()
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")
