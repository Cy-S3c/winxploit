"""
winxploit.opsec - Operational Security Package
===============================================

Provides security product detection, LOLDrivers (Bring Your Own
Vulnerable Driver) database integration, artifact tracking, automated
cleanup, OPSEC pre-flight assessment, and profile-driven risk management
for the Winxploit framework.

Key components:

* :class:`SecurityDetector` -- Detects AV, EDR, Sysmon, and other
  security products on a Windows target through multiple detection
  vectors (processes, services, drivers, registry, WMI).

* :class:`LOLDriversDB` -- Local database of vulnerable kernel drivers
  sourced from the `LOLDrivers <https://www.loldrivers.io>`_ project.

* :class:`DriverMatcher` -- Cross-references loaded drivers on a target
  against the LOLDrivers database to identify BYOVD exploitation
  candidates.

* :class:`ArtifactRegistry` -- In-memory registry that tracks every
  forensic artifact created by modules on target systems.

* :class:`CleanupEngine` -- Asynchronous engine that systematically
  removes artifacts from target systems in priority order.

* :class:`ArtifactReporter` -- Generates artifact reports in multiple
  formats (text, Markdown, CSV, JSON, Rich tables).

* :class:`OPSECEngine` -- Central decision engine that performs pre-flight
  risk assessment by cross-referencing module techniques against detected
  defenses and the active OPSEC profile.

* :class:`OPSECRecommender` -- Context-aware recommendation engine that
  suggests prerequisites, alternatives, and cautions for module execution.

* :class:`ConfirmationFlow` -- Operator-facing confirmation workflow that
  auto-approves, prompts, or blocks operations based on risk thresholds.

* :class:`OPSECProfile` -- Policy dataclass controlling OPSEC engine
  behaviour (max ratings, thresholds, technique block/allow lists).

* :class:`ProfileManager` -- Manages predefined and custom OPSEC profiles
  with YAML persistence support.

Usage::

    from winxploit.opsec import SecurityDetector, LOLDriversDB, DriverMatcher

    # Detect security products
    detector = SecurityDetector()
    posture = await detector.detect_all(session)

    # Check for vulnerable drivers
    db = LOLDriversDB()
    matcher = DriverMatcher(db)
    report = matcher.match(loaded_drivers)

    # Track and clean up artifacts
    from winxploit.opsec import ArtifactRegistry, CleanupEngine, ArtifactReporter
    registry = ArtifactRegistry(workspace="engagement_01")
    engine = CleanupEngine(registry)
    result = await engine.cleanup_host("10.0.0.5", session)

    # OPSEC pre-flight checks
    from winxploit.opsec import OPSECEngine, ProfileManager, ConfirmationFlow
    manager = ProfileManager()
    engine = OPSECEngine(
        security_detector=detector,
        profile=manager.get_profile("PROFESSIONAL"),
    )
    preflight = await engine.preflight_check(module, session=session)
    flow = ConfirmationFlow.from_profile(engine.get_profile())
    decision = await flow.evaluate(preflight)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

from winxploit.opsec.artifact_registry import (
    ArtifactRegistry,
    ArtifactStats,
    TrackedArtifact,
)
from winxploit.opsec.artifact_report import (
    ArtifactReport,
    ArtifactReporter,
    HostArtifactSummary,
)
from winxploit.opsec.cleanup_engine import (
    CleanupAttempt,
    CleanupEngine,
    CleanupResult,
)
from winxploit.opsec.confirmation import (
    ConfirmationDecision,
    ConfirmationFlow,
)
from winxploit.opsec.engine import (
    DetectionRisk,
    DetectionRiskScorer,
    OPSECEngine,
    PreflightResult,
)
from winxploit.opsec.loldrivers import (
    BYOVDCandidate,
    BYOVDReport,
    DriverMatcher,
    LOLDriver,
    LOLDriversDB,
)
from winxploit.opsec.profiles import (
    AGGRESSIVE,
    CTF,
    GHOST,
    PROFESSIONAL,
    PROFILES,
    OPSECProfile,
    ProfileManager,
)
from winxploit.opsec.recommendation import (
    OPSECRecommender,
    Recommendation,
)
from winxploit.opsec.security_detector import (
    DefenderInfo,
    SecurityDetector,
    SecurityPosture,
    SecurityProduct,
    SysmonInfo,
)

__all__: list[str] = [
    # Security detection
    "SecurityDetector",
    "SecurityProduct",
    "SecurityPosture",
    "SysmonInfo",
    "DefenderInfo",
    # LOLDrivers
    "LOLDriversDB",
    "LOLDriver",
    "DriverMatcher",
    "BYOVDCandidate",
    "BYOVDReport",
    # Artifact tracking
    "ArtifactRegistry",
    "TrackedArtifact",
    "ArtifactStats",
    # Cleanup engine
    "CleanupEngine",
    "CleanupResult",
    "CleanupAttempt",
    # Artifact reporting
    "ArtifactReporter",
    "ArtifactReport",
    "HostArtifactSummary",
    # OPSEC engine
    "OPSECEngine",
    "DetectionRiskScorer",
    "PreflightResult",
    "DetectionRisk",
    # OPSEC confirmation
    "ConfirmationFlow",
    "ConfirmationDecision",
    # OPSEC recommendations
    "OPSECRecommender",
    "Recommendation",
    # OPSEC profiles
    "OPSECProfile",
    "ProfileManager",
    "PROFILES",
    "GHOST",
    "PROFESSIONAL",
    "AGGRESSIVE",
    "CTF",
]
