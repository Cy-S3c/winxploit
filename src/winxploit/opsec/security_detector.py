"""
winxploit.opsec.security_detector - Security Product Detection Engine
=====================================================================

Comprehensive detection engine that identifies antivirus, EDR, SIEM agents,
Sysmon, Windows Defender, and other security products running on a Windows
target.  Detection methods include process enumeration, service inspection,
driver analysis, registry probing, and WMI SecurityCenter2 queries.

The engine loads product signatures from a built-in JSON database
(``winxploit/data/av_signatures.json``) and cross-references them against
live system data gathered through the session's transport layer.

Usage::

    from winxploit.opsec.security_detector import SecurityDetector

    detector = SecurityDetector()
    posture = await detector.detect_all(session)
    if posture.has_edr:
        print("EDR detected -- proceed with caution")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_SIGNATURES_FILE: Final[str] = "av_signatures.json"

# Sysmon event IDs that indicate active monitoring scope
_SYSMON_EVENT_IDS: Final[list[int]] = [
    1,   # Process creation
    2,   # File creation time changed
    3,   # Network connection
    5,   # Process terminated
    6,   # Driver loaded
    7,   # Image loaded
    8,   # CreateRemoteThread
    9,   # RawAccessRead
    10,  # ProcessAccess
    11,  # FileCreate
    12,  # RegistryEvent (Object create and delete)
    13,  # RegistryEvent (Value Set)
    14,  # RegistryEvent (Key and Value Rename)
    15,  # FileCreateStreamHash
    17,  # PipeEvent (Pipe Created)
    18,  # PipeEvent (Pipe Connected)
    22,  # DNSEvent
    23,  # FileDelete (archived)
    24,  # ClipboardChange
    25,  # ProcessTampering
    26,  # FileDeleteDetected
    27,  # FileBlockExecutable
    28,  # FileBlockShredding
    29,  # FileExecutableDetected
]

# Risk-level scoring thresholds (cumulative score -> risk level)
_RISK_THRESHOLDS: Final[dict[str, int]] = {
    "extreme": 25,
    "high": 15,
    "moderate": 8,
    "low": 3,
    "minimal": 0,
}

# Scoring weights by product type
_PRODUCT_TYPE_SCORES: Final[dict[str, int]] = {
    "edr": 10,
    "av": 4,
    "siem_agent": 5,
    "firewall": 2,
    "dlp": 3,
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class SecurityProduct:
    """Represents a single detected security product on the target host.

    Attributes
    ----------
    name:
        Human-readable product name (e.g. ``"CrowdStrike Falcon"``).
    vendor:
        Vendor or publisher name (e.g. ``"CrowdStrike"``).
    product_type:
        Classification of the product -- one of ``"edr"``, ``"av"``,
        ``"firewall"``, ``"dlp"``, or ``"siem_agent"``.
    detection_method:
        How the product was discovered -- ``"process"``, ``"service"``,
        ``"driver"``, ``"registry"``, or ``"wmi"``.
    process_names:
        Matching process names observed on the target.
    service_names:
        Matching service names observed on the target.
    status:
        Runtime status of the product -- ``"running"``, ``"stopped"``,
        or ``"unknown"``.
    """

    name: str
    vendor: str
    product_type: str
    detection_method: str
    process_names: list[str] = field(default_factory=list)
    service_names: list[str] = field(default_factory=list)
    status: str = "unknown"

    def __str__(self) -> str:
        return f"{self.name} ({self.vendor}) [{self.product_type}] status={self.status}"


@dataclass
class SysmonInfo:
    """Sysmon installation and configuration details.

    Attributes
    ----------
    installed:
        Whether Sysmon is installed on the target.
    version:
        Sysmon version string if detected (e.g. ``"15.0"``).
    driver_name:
        Name of the Sysmon minifilter driver (may be renamed).
    config_hash:
        SHA256 hash of the active Sysmon configuration.
    monitored_events:
        List of Sysmon event IDs that are actively monitored.
    rules_count:
        Approximate number of filtering rules in the configuration.
    """

    installed: bool = False
    version: str | None = None
    driver_name: str | None = None
    config_hash: str | None = None
    monitored_events: list[int] = field(default_factory=list)
    rules_count: int = 0

    def __str__(self) -> str:
        if not self.installed:
            return "Sysmon: not installed"
        return (
            f"Sysmon v{self.version or 'unknown'} "
            f"(driver={self.driver_name or 'unknown'}, "
            f"events={len(self.monitored_events)}, "
            f"rules={self.rules_count})"
        )


@dataclass
class DefenderInfo:
    """Detailed Windows Defender configuration and status.

    Attributes
    ----------
    real_time_protection:
        Whether real-time scanning is enabled.
    cloud_protection:
        Whether cloud-delivered protection (MAPS) is enabled.
    behavior_monitoring:
        Whether behavior monitoring is active.
    tamper_protection:
        Whether tamper protection prevents disabling Defender.
    exclusions:
        List of exclusion paths/extensions/processes configured.
    engine_version:
        Antimalware engine version string.
    definitions_date:
        Date of the last definition update.
    """

    real_time_protection: bool = False
    cloud_protection: bool = False
    behavior_monitoring: bool = False
    tamper_protection: bool = False
    exclusions: list[str] = field(default_factory=list)
    engine_version: str | None = None
    definitions_date: str | None = None

    def __str__(self) -> str:
        flags: list[str] = []
        if self.real_time_protection:
            flags.append("RTP")
        if self.cloud_protection:
            flags.append("Cloud")
        if self.behavior_monitoring:
            flags.append("BM")
        if self.tamper_protection:
            flags.append("TP")
        return (
            f"Defender: [{', '.join(flags) or 'disabled'}] "
            f"engine={self.engine_version or 'unknown'} "
            f"defs={self.definitions_date or 'unknown'} "
            f"exclusions={len(self.exclusions)}"
        )


@dataclass
class SecurityPosture:
    """Consolidated security posture assessment of a target host.

    Aggregates all detected products, Sysmon configuration, Defender
    status, and provides an overall risk rating with OPSEC
    recommendations.

    Attributes
    ----------
    products:
        All detected security products.
    sysmon:
        Sysmon details (``None`` if not detected).
    defender:
        Defender details (``None`` if not detected).
    overall_risk:
        Risk level -- ``"minimal"``, ``"low"``, ``"moderate"``,
        ``"high"``, or ``"extreme"``.
    recommendations:
        List of OPSEC recommendations based on detected products.
    """

    products: list[SecurityProduct] = field(default_factory=list)
    sysmon: SysmonInfo | None = None
    defender: DefenderInfo | None = None
    overall_risk: str = "minimal"
    recommendations: list[str] = field(default_factory=list)

    @property
    def has_edr(self) -> bool:
        """Return ``True`` if at least one EDR product is detected and running."""
        return any(
            p.product_type == "edr" and p.status == "running"
            for p in self.products
        )

    @property
    def has_av(self) -> bool:
        """Return ``True`` if at least one AV product is detected and running."""
        return any(
            p.product_type in {"av", "edr"} and p.status == "running"
            for p in self.products
        )

    @property
    def has_sysmon(self) -> bool:
        """Return ``True`` if Sysmon is installed."""
        return self.sysmon is not None and self.sysmon.installed

    @property
    def edr_products(self) -> list[SecurityProduct]:
        """Return all detected EDR products."""
        return [p for p in self.products if p.product_type == "edr"]

    @property
    def av_products(self) -> list[SecurityProduct]:
        """Return all detected AV products (excluding EDR)."""
        return [p for p in self.products if p.product_type == "av"]

    @property
    def running_products(self) -> list[SecurityProduct]:
        """Return all products with ``status='running'``."""
        return [p for p in self.products if p.status == "running"]

    def __str__(self) -> str:
        lines: list[str] = [
            f"Security Posture: {self.overall_risk.upper()}",
            f"  Products detected: {len(self.products)}",
            f"  EDR: {'YES' if self.has_edr else 'no'}",
            f"  AV:  {'YES' if self.has_av else 'no'}",
            f"  Sysmon: {'YES' if self.has_sysmon else 'no'}",
        ]
        if self.recommendations:
            lines.append("  Recommendations:")
            for rec in self.recommendations:
                lines.append(f"    - {rec}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Signature entry (internal representation of a product from JSON)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _ProductSignature:
    """Internal representation of a product signature loaded from JSON."""

    name: str
    vendor: str
    product_type: str
    processes: frozenset[str]
    services: frozenset[str]
    drivers: frozenset[str]
    registry_keys: tuple[str, ...]


# ---------------------------------------------------------------------------
# SecurityDetector
# ---------------------------------------------------------------------------

class SecurityDetector:
    """Detects AV, EDR, Sysmon, and other security products on a Windows target.

    The detector loads a signature database (JSON) at init time and provides
    multiple asynchronous detection methods that can be run individually or
    collectively via :meth:`detect_all`.

    Parameters
    ----------
    signatures_path:
        Path to a custom ``av_signatures.json`` file.  When ``None``, the
        built-in database shipped with Winxploit is used.
    """

    def __init__(self, signatures_path: str | None = None) -> None:
        self._signatures: list[_ProductSignature] = []
        self._process_index: dict[str, list[_ProductSignature]] = {}
        self._service_index: dict[str, list[_ProductSignature]] = {}
        self._driver_index: dict[str, list[_ProductSignature]] = {}
        self._load_signatures(signatures_path)

    # ------------------------------------------------------------------
    # Signature loading
    # ------------------------------------------------------------------

    def _load_signatures(self, path: str | None) -> None:
        """Load and index the AV/EDR signature database.

        Builds reverse-lookup indices mapping process names, service
        names, and driver names to their owning product signatures for
        O(1) matching during detection.
        """
        if path is not None:
            sig_path = Path(path)
        else:
            # Use the built-in data file shipped with the package.
            from winxploit.data import get_data_file
            sig_path = get_data_file(_DEFAULT_SIGNATURES_FILE)

        logger.debug("Loading AV/EDR signatures from %s", sig_path)

        with open(sig_path, encoding="utf-8") as fh:
            data: dict[str, Any] = json.load(fh)

        for entry in data.get("products", []):
            sig = _ProductSignature(
                name=entry["name"],
                vendor=entry["vendor"],
                product_type=entry["product_type"],
                processes=frozenset(
                    p.lower() for p in entry.get("processes", [])
                ),
                services=frozenset(
                    s.lower() for s in entry.get("services", [])
                ),
                drivers=frozenset(
                    d.lower() for d in entry.get("drivers", [])
                ),
                registry_keys=tuple(entry.get("registry_keys", [])),
            )
            self._signatures.append(sig)

            # Build reverse indices (lowercase keys for case-insensitive matching).
            for proc_name in sig.processes:
                self._process_index.setdefault(proc_name, []).append(sig)
            for svc_name in sig.services:
                self._service_index.setdefault(svc_name, []).append(sig)
            for drv_name in sig.drivers:
                self._driver_index.setdefault(drv_name, []).append(sig)

        logger.info(
            "Loaded %d product signatures (%d processes, %d services, %d drivers)",
            len(self._signatures),
            len(self._process_index),
            len(self._service_index),
            len(self._driver_index),
        )

    # ------------------------------------------------------------------
    # Consolidated detection
    # ------------------------------------------------------------------

    async def detect_all(self, session: Any) -> SecurityPosture:
        """Run every detection method and return a consolidated security posture.

        Parameters
        ----------
        session:
            An active :class:`~winxploit.session.session.Session` instance.

        Returns
        -------
        SecurityPosture
            Aggregated security posture with risk assessment and
            OPSEC recommendations.
        """
        logger.info("Starting comprehensive security product detection on %s", session.host)

        # Collect from all detection methods, deduplicating by product name.
        seen_names: set[str] = set()
        all_products: list[SecurityProduct] = []

        for detect_method in (
            self.detect_by_processes,
            self.detect_by_services,
            self.detect_by_drivers,
            self.detect_by_registry,
            self.detect_by_wmi,
        ):
            try:
                products = await detect_method(session)
                for product in products:
                    if product.name not in seen_names:
                        seen_names.add(product.name)
                        all_products.append(product)
                    else:
                        # Merge additional info into the existing product entry.
                        existing = next(
                            p for p in all_products if p.name == product.name
                        )
                        existing.process_names = list(
                            set(existing.process_names) | set(product.process_names)
                        )
                        existing.service_names = list(
                            set(existing.service_names) | set(product.service_names)
                        )
                        # Promote status to "running" if any method says so.
                        if product.status == "running":
                            existing.status = "running"
            except Exception as exc:
                logger.warning(
                    "Detection method %s failed: %s",
                    detect_method.__name__,
                    exc,
                )

        # Sysmon detection
        sysmon_info: SysmonInfo | None = None
        try:
            sysmon_info = await self.detect_sysmon(session)
        except Exception as exc:
            logger.warning("Sysmon detection failed: %s", exc)

        # Defender detection
        defender_info: DefenderInfo | None = None
        try:
            defender_info = await self.detect_defender(session)
        except Exception as exc:
            logger.warning("Defender detection failed: %s", exc)

        # Build the posture assessment.
        risk_score = self._calculate_risk_score(all_products, sysmon_info, defender_info)
        overall_risk = self._score_to_risk_level(risk_score)
        recommendations = self._generate_recommendations(
            all_products, sysmon_info, defender_info
        )

        posture = SecurityPosture(
            products=all_products,
            sysmon=sysmon_info,
            defender=defender_info,
            overall_risk=overall_risk,
            recommendations=recommendations,
        )

        logger.info(
            "Security posture: %s (score=%d, products=%d, edr=%s, sysmon=%s)",
            posture.overall_risk,
            risk_score,
            len(posture.products),
            posture.has_edr,
            posture.has_sysmon,
        )

        return posture

    # ------------------------------------------------------------------
    # Process-based detection
    # ------------------------------------------------------------------

    async def detect_by_processes(self, session: Any) -> list[SecurityProduct]:
        """Detect security products by matching running processes.

        Executes ``tasklist /FO CSV /NH`` on the target and matches
        process names against the signature database.

        Parameters
        ----------
        session:
            An active session to the target host.

        Returns
        -------
        list[SecurityProduct]
            Products identified through running process names.
        """
        logger.debug("Detecting security products via process enumeration")

        result = await session.execute("tasklist /FO CSV /NH", timeout=15)
        if not result.success:
            logger.warning("tasklist command failed: %s", result.stderr)
            return []

        running_procs: set[str] = set()
        for line in result.stdout.splitlines():
            line = line.strip().strip('"')
            if not line:
                continue
            # CSV format: "ProcessName.exe","PID","SessionName","Session#","MemUsage"
            parts = line.split('","')
            if parts:
                proc_name = parts[0].strip('"').lower()
                running_procs.add(proc_name)

        return self._match_processes(running_procs)

    def _match_processes(self, running_procs: set[str]) -> list[SecurityProduct]:
        """Match a set of running process names against the signature index.

        Parameters
        ----------
        running_procs:
            Set of lowercase process names running on the target.

        Returns
        -------
        list[SecurityProduct]
            Detected products with process match details.
        """
        matched: dict[str, SecurityProduct] = {}

        for proc_name in running_procs:
            for sig in self._process_index.get(proc_name, []):
                if sig.name not in matched:
                    matched[sig.name] = SecurityProduct(
                        name=sig.name,
                        vendor=sig.vendor,
                        product_type=sig.product_type,
                        detection_method="process",
                        process_names=[proc_name],
                        service_names=[],
                        status="running",
                    )
                else:
                    if proc_name not in matched[sig.name].process_names:
                        matched[sig.name].process_names.append(proc_name)

        if matched:
            logger.info(
                "Process detection found %d products: %s",
                len(matched),
                ", ".join(matched.keys()),
            )

        return list(matched.values())

    # ------------------------------------------------------------------
    # Service-based detection
    # ------------------------------------------------------------------

    async def detect_by_services(self, session: Any) -> list[SecurityProduct]:
        """Detect security products by matching Windows services.

        Uses ``sc query state= all`` to enumerate services, then matches
        against the signature database.

        Parameters
        ----------
        session:
            An active session to the target host.

        Returns
        -------
        list[SecurityProduct]
            Products identified through service names and states.
        """
        logger.debug("Detecting security products via service enumeration")

        result = await session.execute("sc query state= all", timeout=20)
        if not result.success:
            logger.warning("sc query failed: %s", result.stderr)
            return []

        services = self._parse_sc_output(result.stdout)
        return self._match_services(services)

    @staticmethod
    def _parse_sc_output(output: str) -> list[dict[str, str]]:
        """Parse ``sc query state= all`` output into service dictionaries.

        Each returned dict contains ``name`` (service name) and ``state``
        (``running``, ``stopped``, or ``unknown``).
        """
        services: list[dict[str, str]] = []
        current: dict[str, str] = {}

        for line in output.splitlines():
            line = line.strip()
            if line.startswith("SERVICE_NAME:"):
                if current:
                    services.append(current)
                current = {
                    "name": line.split(":", 1)[1].strip(),
                    "state": "unknown",
                }
            elif line.startswith("STATE") and current:
                # STATE : 4  RUNNING
                state_str = line.split(":", 1)[1].strip().upper() if ":" in line else ""
                if "RUNNING" in state_str:
                    current["state"] = "running"
                elif "STOPPED" in state_str:
                    current["state"] = "stopped"
                else:
                    current["state"] = "unknown"

        if current:
            services.append(current)

        return services

    def _match_services(
        self, services: list[dict[str, str]]
    ) -> list[SecurityProduct]:
        """Match enumerated services against the signature index.

        Parameters
        ----------
        services:
            List of service dicts with ``name`` and ``state`` keys.

        Returns
        -------
        list[SecurityProduct]
            Products identified through service names.
        """
        matched: dict[str, SecurityProduct] = {}

        for svc in services:
            svc_name_lower = svc["name"].lower()
            for sig in self._service_index.get(svc_name_lower, []):
                if sig.name not in matched:
                    matched[sig.name] = SecurityProduct(
                        name=sig.name,
                        vendor=sig.vendor,
                        product_type=sig.product_type,
                        detection_method="service",
                        process_names=[],
                        service_names=[svc["name"]],
                        status=svc["state"],
                    )
                else:
                    product = matched[sig.name]
                    if svc["name"] not in product.service_names:
                        product.service_names.append(svc["name"])
                    # Promote to running if any matching service is running.
                    if svc["state"] == "running":
                        product.status = "running"

        if matched:
            logger.info(
                "Service detection found %d products: %s",
                len(matched),
                ", ".join(matched.keys()),
            )

        return list(matched.values())

    # ------------------------------------------------------------------
    # Driver-based detection
    # ------------------------------------------------------------------

    async def detect_by_drivers(self, session: Any) -> list[SecurityProduct]:
        """Detect security filter drivers (minifilter, ETW, WFP).

        Queries loaded drivers via ``driverquery /FO CSV /NH`` and matches
        against known security driver names in the signature database.

        Parameters
        ----------
        session:
            An active session to the target host.

        Returns
        -------
        list[SecurityProduct]
            Products identified through loaded kernel drivers.
        """
        logger.debug("Detecting security products via driver enumeration")

        result = await session.execute("driverquery /FO CSV /NH", timeout=20)
        if not result.success:
            logger.warning("driverquery failed: %s", result.stderr)
            return []

        loaded_drivers: set[str] = set()
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            # CSV: "DriverName","DisplayName","DriverType","LinkDate"
            parts = line.split('","')
            if parts:
                driver_name = parts[0].strip('"').lower()
                loaded_drivers.add(driver_name)
                # Also add with .sys suffix for matching.
                if not driver_name.endswith(".sys"):
                    loaded_drivers.add(driver_name + ".sys")

        return self._match_drivers(loaded_drivers)

    def _match_drivers(self, loaded_drivers: set[str]) -> list[SecurityProduct]:
        """Match loaded driver names against the signature index.

        Parameters
        ----------
        loaded_drivers:
            Set of lowercase driver names loaded on the target.

        Returns
        -------
        list[SecurityProduct]
            Products identified through loaded drivers.
        """
        matched: dict[str, SecurityProduct] = {}

        for driver_name in loaded_drivers:
            for sig in self._driver_index.get(driver_name, []):
                if sig.name not in matched:
                    matched[sig.name] = SecurityProduct(
                        name=sig.name,
                        vendor=sig.vendor,
                        product_type=sig.product_type,
                        detection_method="driver",
                        process_names=[],
                        service_names=[],
                        status="running",  # Loaded driver implies running.
                    )

        if matched:
            logger.info(
                "Driver detection found %d products: %s",
                len(matched),
                ", ".join(matched.keys()),
            )

        return list(matched.values())

    # ------------------------------------------------------------------
    # Registry-based detection
    # ------------------------------------------------------------------

    async def detect_by_registry(self, session: Any) -> list[SecurityProduct]:
        """Detect security products by probing Windows Registry keys.

        For each product signature, checks whether the known registry
        keys exist on the target system.

        Parameters
        ----------
        session:
            An active session to the target host.

        Returns
        -------
        list[SecurityProduct]
            Products identified through registry key presence.
        """
        logger.debug("Detecting security products via registry probing")

        products: list[SecurityProduct] = []

        for sig in self._signatures:
            for reg_key in sig.registry_keys:
                try:
                    result = await session.execute(
                        f'reg query "{reg_key}" /ve 2>nul',
                        timeout=10,
                    )
                    if result.success and result.stdout.strip():
                        products.append(
                            SecurityProduct(
                                name=sig.name,
                                vendor=sig.vendor,
                                product_type=sig.product_type,
                                detection_method="registry",
                                process_names=[],
                                service_names=[],
                                status="unknown",
                            )
                        )
                        logger.debug(
                            "Registry detection: found %s via %s",
                            sig.name,
                            reg_key,
                        )
                        break  # One registry hit is enough for this product.
                except Exception as exc:
                    logger.debug(
                        "Registry probe for %s at %s failed: %s",
                        sig.name,
                        reg_key,
                        exc,
                    )

        if products:
            logger.info(
                "Registry detection found %d products: %s",
                len(products),
                ", ".join(p.name for p in products),
            )

        return products

    # ------------------------------------------------------------------
    # WMI-based detection
    # ------------------------------------------------------------------

    async def detect_by_wmi(self, session: Any) -> list[SecurityProduct]:
        """Query WMI SecurityCenter2 namespace for registered security products.

        Uses PowerShell to query ``root\\SecurityCenter2`` for
        ``AntiVirusProduct`` and ``AntiSpywareProduct`` instances.

        Parameters
        ----------
        session:
            An active session to the target host.

        Returns
        -------
        list[SecurityProduct]
            Products registered with Windows Security Center.
        """
        logger.debug("Detecting security products via WMI SecurityCenter2")

        products: list[SecurityProduct] = []

        # Query AntiVirusProduct
        ps_script = (
            "Get-CimInstance -Namespace root/SecurityCenter2 "
            "-ClassName AntiVirusProduct "
            "| Select-Object displayName, productState "
            "| Format-List"
        )
        try:
            result = await session.execute_ps(ps_script, timeout=15)
            if result.success and result.stdout.strip():
                products.extend(
                    self._parse_wmi_security_center(result.stdout, "av")
                )
        except Exception as exc:
            logger.debug("WMI AntiVirusProduct query failed: %s", exc)

        # Query AntiSpywareProduct
        ps_script_spy = (
            "Get-CimInstance -Namespace root/SecurityCenter2 "
            "-ClassName AntiSpywareProduct "
            "| Select-Object displayName, productState "
            "| Format-List"
        )
        try:
            result = await session.execute_ps(ps_script_spy, timeout=15)
            if result.success and result.stdout.strip():
                products.extend(
                    self._parse_wmi_security_center(result.stdout, "av")
                )
        except Exception as exc:
            logger.debug("WMI AntiSpywareProduct query failed: %s", exc)

        # Query FirewallProduct
        ps_script_fw = (
            "Get-CimInstance -Namespace root/SecurityCenter2 "
            "-ClassName FirewallProduct "
            "| Select-Object displayName, productState "
            "| Format-List"
        )
        try:
            result = await session.execute_ps(ps_script_fw, timeout=15)
            if result.success and result.stdout.strip():
                products.extend(
                    self._parse_wmi_security_center(result.stdout, "firewall")
                )
        except Exception as exc:
            logger.debug("WMI FirewallProduct query failed: %s", exc)

        if products:
            logger.info(
                "WMI detection found %d products: %s",
                len(products),
                ", ".join(p.name for p in products),
            )

        return products

    @staticmethod
    def _parse_wmi_security_center(
        output: str, default_type: str
    ) -> list[SecurityProduct]:
        """Parse WMI SecurityCenter2 Format-List output into product entries.

        The output consists of blocks like::

            displayName  : Windows Defender
            productState : 397568

        The ``productState`` is a bitmask where bits 12-15 encode the
        on/off status (0x1000 = enabled/running).

        Parameters
        ----------
        output:
            Raw PowerShell Format-List output.
        default_type:
            Default product type if unknown (``"av"`` or ``"firewall"``).

        Returns
        -------
        list[SecurityProduct]
            Parsed product entries.
        """
        products: list[SecurityProduct] = []
        current_name: str | None = None
        current_state: int = 0

        for line in output.splitlines():
            line = line.strip()
            if not line:
                # End of a block -- commit if we have a name.
                if current_name:
                    # Decode product state bitmask.
                    # Bits 12-15: on/off state. 0x10 = ON.
                    is_running = bool((current_state >> 12) & 0x1)
                    products.append(
                        SecurityProduct(
                            name=current_name,
                            vendor=_extract_vendor_from_name(current_name),
                            product_type=default_type,
                            detection_method="wmi",
                            process_names=[],
                            service_names=[],
                            status="running" if is_running else "stopped",
                        )
                    )
                current_name = None
                current_state = 0
                continue

            if ":" in line:
                key, _, value = line.partition(":")
                key = key.strip().lower()
                value = value.strip()

                if key == "displayname":
                    current_name = value
                elif key == "productstate":
                    try:
                        current_state = int(value)
                    except ValueError:
                        current_state = 0

        # Handle trailing block without empty line.
        if current_name:
            is_running = bool((current_state >> 12) & 0x1)
            products.append(
                SecurityProduct(
                    name=current_name,
                    vendor=_extract_vendor_from_name(current_name),
                    product_type=default_type,
                    detection_method="wmi",
                    process_names=[],
                    service_names=[],
                    status="running" if is_running else "stopped",
                )
            )

        return products

    # ------------------------------------------------------------------
    # Sysmon detection
    # ------------------------------------------------------------------

    async def detect_sysmon(self, session: Any) -> SysmonInfo | None:
        """Detect Sysmon installation, version, driver name, and configuration.

        Uses multiple detection vectors:

        1. Check for ``Sysmon`` / ``Sysmon64`` service.
        2. Read Sysmon driver name from the registry.
        3. Query Sysmon version from its event log.
        4. Parse the active configuration to identify monitored events.

        Parameters
        ----------
        session:
            An active session to the target host.

        Returns
        -------
        SysmonInfo or None
            Detailed Sysmon information, or ``None`` if not installed.
        """
        logger.debug("Detecting Sysmon installation and configuration")

        info = SysmonInfo()

        # Step 1: Check for Sysmon service (handles renamed binaries).
        svc_check = await session.execute(
            'sc query Sysmon64 2>nul & sc query Sysmon 2>nul',
            timeout=10,
        )
        if svc_check.success and "RUNNING" in svc_check.stdout.upper() or svc_check.success and "SERVICE_NAME" in svc_check.stdout:
            info.installed = True

        # Step 2: Check for Sysmon driver in the registry.
        driver_check = await session.execute(
            'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SysmonDrv" '
            '/v ImagePath 2>nul',
            timeout=10,
        )
        if driver_check.success and driver_check.stdout.strip():
            info.installed = True
            # Extract driver path to get the driver name.
            match = re.search(
                r"ImagePath\s+REG_\w+\s+(.+)",
                driver_check.stdout,
                re.IGNORECASE,
            )
            if match:
                driver_path = match.group(1).strip()
                info.driver_name = Path(driver_path).stem

        # If not installed by any vector, also try looking for the Sysmon
        # executable as a process (handles custom service names).
        if not info.installed:
            proc_check = await session.execute(
                'tasklist /FI "IMAGENAME eq Sysmon*" /FO CSV /NH 2>nul',
                timeout=10,
            )
            if proc_check.success and "sysmon" in proc_check.stdout.lower():
                info.installed = True

        if not info.installed:
            logger.debug("Sysmon not detected")
            return None

        # Step 3: Get Sysmon version.
        version_ps = (
            "(Get-ItemProperty "
            "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels"
            "\\Microsoft-Windows-Sysmon/Operational' "
            "-ErrorAction SilentlyContinue).OwningPublisher"
        )
        try:
            ver_result = await session.execute_ps(version_ps, timeout=10)
            if ver_result.success and ver_result.stdout.strip():
                # Sysmon logs its version in event metadata.
                pass
        except Exception:
            pass

        # Try getting version from Sysmon binary.
        ver_cmd = (
            "Get-ItemProperty "
            "'C:\\Windows\\Sysmon*' "
            "-ErrorAction SilentlyContinue "
            "| Select-Object -ExpandProperty VersionInfo "
            "| Select-Object -ExpandProperty FileVersion"
        )
        try:
            ver_result2 = await session.execute_ps(ver_cmd, timeout=10)
            if ver_result2.success and ver_result2.stdout.strip():
                version_str = ver_result2.stdout.strip().splitlines()[0]
                info.version = version_str
        except Exception:
            pass

        # Step 4: Get Sysmon configuration details.
        config_ps = (
            "try { "
            "$sysmon = (Get-ChildItem C:\\Windows\\Sysmon*.exe -ErrorAction Stop)[0].FullName; "
            "& $sysmon -c 2>&1 "
            "} catch { 'Sysmon config unavailable' }"
        )
        try:
            config_result = await session.execute_ps(config_ps, timeout=15)
            if config_result.success:
                config_output = config_result.stdout
                info.config_hash = self._extract_sysmon_config_hash(config_output)
                info.monitored_events = self._extract_sysmon_events(config_output)
                info.rules_count = self._count_sysmon_rules(config_output)
        except Exception as exc:
            logger.debug("Sysmon configuration query failed: %s", exc)

        # If we could not determine monitored events, assume all defaults.
        if not info.monitored_events:
            info.monitored_events = list(_SYSMON_EVENT_IDS)

        if not info.driver_name:
            info.driver_name = "SysmonDrv"

        logger.info("Sysmon detected: %s", info)
        return info

    @staticmethod
    def _extract_sysmon_config_hash(output: str) -> str | None:
        """Extract the configuration hash from Sysmon -c output."""
        match = re.search(
            r"(?:HashingAlgorithm|Rule|Configuration)\s*hash[:\s]+([a-fA-F0-9]{64})",
            output,
            re.IGNORECASE,
        )
        if match:
            return match.group(1).lower()
        # Alternate pattern: "SchemaVersion: X.XX, Hash = XXXX"
        match2 = re.search(r"Hash\s*=\s*([a-fA-F0-9]{64})", output, re.IGNORECASE)
        return match2.group(1).lower() if match2 else None

    @staticmethod
    def _extract_sysmon_events(output: str) -> list[int]:
        """Extract monitored event IDs from Sysmon -c configuration output."""
        events: list[int] = []
        # Look for lines like "  - EventID: 1" or "Event ID 1 : ProcessCreate"
        for match in re.finditer(r"Event\s*(?:ID)?[:\s]+(\d+)", output, re.IGNORECASE):
            try:
                eid = int(match.group(1))
                if 1 <= eid <= 29 and eid not in events:
                    events.append(eid)
            except ValueError:
                continue
        return sorted(events)

    @staticmethod
    def _count_sysmon_rules(output: str) -> int:
        """Count filtering rules in Sysmon configuration output."""
        rule_pattern = re.compile(
            r"<(?:Rule|EventFiltering|ProcessCreate|FileCreateTime|"
            r"NetworkConnect|ProcessTerminate|DriverLoad|ImageLoad|"
            r"CreateRemoteThread|RawAccessRead|ProcessAccess|FileCreate|"
            r"RegistryEvent|FileCreateStreamHash|PipeEvent|WmiEvent|"
            r"DnsQuery|FileDelete|ClipboardChange|ProcessTampering)\b",
            re.IGNORECASE,
        )
        return len(rule_pattern.findall(output))

    # ------------------------------------------------------------------
    # Windows Defender detection
    # ------------------------------------------------------------------

    async def detect_defender(self, session: Any) -> DefenderInfo | None:
        """Get detailed Windows Defender configuration and status.

        Queries Defender settings via PowerShell ``Get-MpPreference`` and
        ``Get-MpComputerStatus`` cmdlets.

        Parameters
        ----------
        session:
            An active session to the target host.

        Returns
        -------
        DefenderInfo or None
            Defender configuration details, or ``None`` if not present.
        """
        logger.debug("Querying Windows Defender configuration")

        info = DefenderInfo()

        # Check if Defender service is present.
        svc_result = await session.execute("sc query WinDefend 2>nul", timeout=10)
        if not svc_result.success or "SERVICE_NAME" not in svc_result.stdout:
            logger.debug("Windows Defender service not found")
            return None

        # Get Defender preferences (RTP, Cloud, Behavior, Tamper).
        pref_ps = (
            "try { "
            "$p = Get-MpPreference -ErrorAction Stop; "
            "$s = Get-MpComputerStatus -ErrorAction Stop; "
            "Write-Output \"RTP=$($p.DisableRealtimeMonitoring)\"; "
            "Write-Output \"CLOUD=$($p.MAPSReporting)\"; "
            "Write-Output \"BM=$($p.DisableBehaviorMonitoring)\"; "
            "Write-Output \"TP=$($s.IsTamperProtected)\"; "
            "Write-Output \"ENGINE=$($s.AMEngineVersion)\"; "
            "Write-Output \"DEFSDATE=$($s.AntivirusSignatureLastUpdated)\"; "
            "Write-Output \"EXCL_PATH=$($p.ExclusionPath -join '|')\"; "
            "Write-Output \"EXCL_EXT=$($p.ExclusionExtension -join '|')\"; "
            "Write-Output \"EXCL_PROC=$($p.ExclusionProcess -join '|')\"; "
            "} catch { Write-Output \"ERROR=$($_.Exception.Message)\" }"
        )

        try:
            pref_result = await session.execute_ps(pref_ps, timeout=15)
            if not pref_result.success:
                logger.debug("Defender preference query failed: %s", pref_result.stderr)
                return info

            for line in pref_result.stdout.splitlines():
                line = line.strip()
                if line.startswith("RTP="):
                    # DisableRealtimeMonitoring: True means RTP is OFF.
                    value = line.split("=", 1)[1].strip().lower()
                    info.real_time_protection = value not in {"true", "1"}
                elif line.startswith("CLOUD="):
                    # MAPSReporting: 0=Disabled, 1=Basic, 2=Advanced.
                    value = line.split("=", 1)[1].strip()
                    try:
                        info.cloud_protection = int(value) > 0
                    except ValueError:
                        info.cloud_protection = False
                elif line.startswith("BM="):
                    # DisableBehaviorMonitoring: True means BM is OFF.
                    value = line.split("=", 1)[1].strip().lower()
                    info.behavior_monitoring = value not in {"true", "1"}
                elif line.startswith("TP="):
                    value = line.split("=", 1)[1].strip().lower()
                    info.tamper_protection = value in {"true", "1"}
                elif line.startswith("ENGINE="):
                    info.engine_version = line.split("=", 1)[1].strip() or None
                elif line.startswith("DEFSDATE="):
                    info.definitions_date = line.split("=", 1)[1].strip() or None
                elif line.startswith("EXCL_PATH="):
                    paths = line.split("=", 1)[1].strip()
                    if paths:
                        info.exclusions.extend(
                            f"path:{p}" for p in paths.split("|") if p
                        )
                elif line.startswith("EXCL_EXT="):
                    exts = line.split("=", 1)[1].strip()
                    if exts:
                        info.exclusions.extend(
                            f"ext:{e}" for e in exts.split("|") if e
                        )
                elif line.startswith("EXCL_PROC="):
                    procs = line.split("=", 1)[1].strip()
                    if procs:
                        info.exclusions.extend(
                            f"proc:{p}" for p in procs.split("|") if p
                        )
                elif line.startswith("ERROR="):
                    logger.warning("Defender query error: %s", line)

        except Exception as exc:
            logger.warning("Defender configuration query failed: %s", exc)

        logger.info("Defender status: %s", info)
        return info

    # ------------------------------------------------------------------
    # Risk assessment
    # ------------------------------------------------------------------

    def _calculate_risk_score(
        self,
        products: list[SecurityProduct],
        sysmon: SysmonInfo | None,
        defender: DefenderInfo | None,
    ) -> int:
        """Calculate a numeric risk score based on detected security products.

        Higher scores indicate more security monitoring on the target,
        meaning higher risk for the operator.

        Parameters
        ----------
        products:
            All detected security products.
        sysmon:
            Sysmon detection results.
        defender:
            Defender configuration.

        Returns
        -------
        int
            Cumulative risk score.
        """
        score = 0

        for product in products:
            if product.status != "running":
                continue
            base_score = _PRODUCT_TYPE_SCORES.get(product.product_type, 2)
            score += base_score

        # Sysmon bonus -- significant monitoring capability.
        if sysmon and sysmon.installed:
            score += 5
            if len(sysmon.monitored_events) > 15:
                score += 3  # Extensive event coverage.

        # Defender bonus.
        if defender:
            if defender.real_time_protection:
                score += 3
            if defender.cloud_protection:
                score += 2
            if defender.behavior_monitoring:
                score += 2
            if defender.tamper_protection:
                score += 4  # Very significant -- blocks disabling.

        return score

    @staticmethod
    def _score_to_risk_level(score: int) -> str:
        """Convert a numeric risk score to a human-readable risk level.

        Parameters
        ----------
        score:
            The cumulative risk score.

        Returns
        -------
        str
            One of ``"minimal"``, ``"low"``, ``"moderate"``, ``"high"``,
            or ``"extreme"``.
        """
        if score >= _RISK_THRESHOLDS["extreme"]:
            return "extreme"
        if score >= _RISK_THRESHOLDS["high"]:
            return "high"
        if score >= _RISK_THRESHOLDS["moderate"]:
            return "moderate"
        if score >= _RISK_THRESHOLDS["low"]:
            return "low"
        return "minimal"

    @staticmethod
    def _generate_recommendations(
        products: list[SecurityProduct],
        sysmon: SysmonInfo | None,
        defender: DefenderInfo | None,
    ) -> list[str]:
        """Generate OPSEC recommendations based on detected security posture.

        These recommendations help operators avoid detection by tailoring
        their techniques to the specific security stack present.

        Parameters
        ----------
        products:
            All detected security products.
        sysmon:
            Sysmon detection results.
        defender:
            Defender configuration.

        Returns
        -------
        list[str]
            OPSEC recommendations.
        """
        recs: list[str] = []

        running_products = [p for p in products if p.status == "running"]
        edr_products = [p for p in running_products if p.product_type == "edr"]
        product_names_lower = {p.name.lower() for p in running_products}

        # EDR-specific recommendations.
        if edr_products:
            edr_names = ", ".join(p.name for p in edr_products)
            recs.append(
                f"EDR detected ({edr_names}). Avoid common LOLBins "
                "(powershell.exe, cmd.exe direct execution). "
                "Use indirect execution or proxy binaries."
            )
            recs.append(
                "Avoid process injection into monitored processes. "
                "Prefer hollowing of benign signed binaries."
            )
            recs.append(
                "Use encrypted/obfuscated payloads. "
                "Avoid dropping files to disk when possible."
            )

        # CrowdStrike-specific.
        if any("crowdstrike" in n for n in product_names_lower):
            recs.append(
                "CrowdStrike Falcon detected. Avoid named pipe creation "
                "patterns and userland hooking evasion. The kernel-mode "
                "sensor intercepts at syscall level."
            )

        # SentinelOne-specific.
        if any("sentinelone" in n for n in product_names_lower):
            recs.append(
                "SentinelOne detected. Be aware of the behavioral AI engine. "
                "Avoid rapid file encryption patterns and suspicious "
                "parent-child process relationships."
            )

        # Carbon Black-specific.
        if any("carbon black" in n for n in product_names_lower):
            recs.append(
                "Carbon Black detected. Avoid CBR-monitored API patterns. "
                "Consider timestomping and NTFS alternate data streams."
            )

        # Cortex XDR-specific.
        if any("cortex" in n for n in product_names_lower):
            recs.append(
                "Cortex XDR detected. The agent uses behavioral analytics "
                "and causality chains. Minimize parent-child process trees."
            )

        # Sysmon recommendations.
        if sysmon and sysmon.installed:
            recs.append(
                "Sysmon detected with kernel-mode driver. Process creation "
                "(event 1), network connections (event 3), and driver loads "
                "(event 6) are likely monitored."
            )
            if sysmon.monitored_events:
                if 8 in sysmon.monitored_events:
                    recs.append(
                        "Sysmon monitors CreateRemoteThread (event 8). "
                        "Avoid cross-process thread injection."
                    )
                if 10 in sysmon.monitored_events:
                    recs.append(
                        "Sysmon monitors ProcessAccess (event 10). "
                        "LSASS access will be logged. Use indirect "
                        "credential harvesting methods."
                    )
                if 22 in sysmon.monitored_events:
                    recs.append(
                        "Sysmon monitors DNS queries (event 22). "
                        "Consider using DNS-over-HTTPS or IP-based C2."
                    )

        # Defender recommendations.
        if defender:
            if defender.tamper_protection:
                recs.append(
                    "Defender Tamper Protection is ON. Cannot disable "
                    "Defender via registry or PowerShell without PPL bypass."
                )
            if defender.real_time_protection:
                recs.append(
                    "Defender Real-Time Protection is ON. Use AMSI bypass "
                    "before executing PowerShell payloads. Consider "
                    "in-memory execution to avoid on-disk scanning."
                )
            if defender.cloud_protection:
                recs.append(
                    "Defender Cloud Protection (MAPS) is enabled. "
                    "Novel payloads may be submitted for cloud analysis. "
                    "Prefer known-good signed binaries for execution."
                )
            if defender.exclusions:
                excl_paths = [
                    e.split(":", 1)[1]
                    for e in defender.exclusions
                    if e.startswith("path:")
                ]
                if excl_paths:
                    recs.append(
                        f"Defender path exclusions found: {', '.join(excl_paths[:5])}. "
                        "These directories are not scanned -- prefer staging "
                        "payloads in excluded paths."
                    )

        # General recommendations when no EDR but AV present.
        av_only = [
            p for p in running_products
            if p.product_type == "av"
        ]
        if av_only and not edr_products:
            recs.append(
                "Only AV (no EDR) detected. Signature evasion and AMSI bypass "
                "may be sufficient. On-disk evasion is the primary concern."
            )

        # No security products at all.
        if not running_products and not (sysmon and sysmon.installed):
            recs.append(
                "No active security products detected. Standard techniques "
                "should work without modification. Maintain general OPSEC."
            )

        return recs

    # ------------------------------------------------------------------
    # Public utility methods
    # ------------------------------------------------------------------

    @property
    def signature_count(self) -> int:
        """Return the number of loaded product signatures."""
        return len(self._signatures)

    def get_signature_names(self) -> list[str]:
        """Return the names of all loaded product signatures."""
        return [sig.name for sig in self._signatures]


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------

def _extract_vendor_from_name(product_name: str) -> str:
    """Attempt to extract a vendor name from a WMI product display name.

    For example, ``"Windows Defender"`` -> ``"Microsoft"``,
    ``"Kaspersky Endpoint Security"`` -> ``"Kaspersky"``.

    Parameters
    ----------
    product_name:
        The display name reported by WMI.

    Returns
    -------
    str
        Best-effort vendor name, or ``"Unknown"`` if unmatchable.
    """
    vendor_hints: dict[str, str] = {
        "windows defender": "Microsoft",
        "defender": "Microsoft",
        "microsoft": "Microsoft",
        "crowdstrike": "CrowdStrike",
        "sentinelone": "SentinelOne",
        "sentinel": "SentinelOne",
        "carbon black": "VMware",
        "carbonblack": "VMware",
        "sophos": "Sophos",
        "symantec": "Broadcom",
        "norton": "Gen Digital",
        "mcafee": "Trellix",
        "trellix": "Trellix",
        "kaspersky": "Kaspersky",
        "eset": "ESET",
        "trend micro": "Trend Micro",
        "bitdefender": "Bitdefender",
        "cortex": "Palo Alto Networks",
        "palo alto": "Palo Alto Networks",
        "elastic": "Elastic",
        "cylance": "BlackBerry",
        "fireeye": "Mandiant",
        "mandiant": "Mandiant",
        "malwarebytes": "Malwarebytes",
        "webroot": "Webroot",
        "avast": "Gen Digital",
        "avg": "Gen Digital",
        "f-secure": "WithSecure",
        "withsecure": "WithSecure",
        "cisco": "Cisco",
    }

    name_lower = product_name.lower()
    for keyword, vendor in vendor_hints.items():
        if keyword in name_lower:
            return vendor

    return "Unknown"
