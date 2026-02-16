"""
winxploit.opsec.recommendation - OPSEC Recommendation Engine
=============================================================

Generates context-aware recommendations for operators based on the
module they intend to run, the defenses detected on the target, and
the active OPSEC profile.  Recommendations include:

* **Prerequisites** -- modules to run *before* the target module to
  improve success probability (e.g. AMSI bypass before PowerShell).
* **Alternatives** -- lower-risk modules that achieve the same or
  similar objective.
* **Cautions** -- operational warnings about specific defense-module
  interactions.

Usage::

    from winxploit.opsec.recommendation import OPSECRecommender

    recommender = OPSECRecommender()
    recs = recommender.recommend(module, posture, profile)
    for rec in recs:
        print(f"[{rec.priority}] {rec.message}")

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from winxploit.core.module_base import OpsecRating

if TYPE_CHECKING:
    from winxploit.opsec.profiles.base import OPSECProfile
    from winxploit.opsec.security_detector import SecurityPosture

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Ordered OPSEC levels for comparison
# ---------------------------------------------------------------------------

_OPSEC_LEVEL_ORDER: dict[str, int] = {
    OpsecRating.STEALTH: 0,
    OpsecRating.LOW: 1,
    OpsecRating.MEDIUM: 2,
    OpsecRating.HIGH: 3,
    OpsecRating.LOUD: 4,
}


def _opsec_level_value(rating: str) -> int:
    """Return the numeric order of an OPSEC rating for comparison."""
    return _OPSEC_LEVEL_ORDER.get(rating, 2)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class Recommendation:
    """A single OPSEC recommendation for the operator.

    Attributes
    ----------
    priority:
        Urgency: ``"high"``, ``"medium"``, or ``"low"``.
    message:
        Human-readable recommendation text.
    action_module:
        If the recommendation suggests running another module, this is
        its module path (e.g. ``"evasion/amsi/patch_amsi"``).
        ``None`` when the recommendation is purely informational.
    category:
        Classification of the recommendation:
        ``"prerequisite"`` -- run this *before* the target module;
        ``"alternative"`` -- use this *instead of* the target module;
        ``"caution"`` -- operational warning (no action module).
    """

    priority: str = "medium"
    message: str = ""
    action_module: str | None = None
    category: str = "caution"

    def __str__(self) -> str:
        prefix = f"[{self.priority.upper()}]"
        cat_tag = f"({self.category})"
        mod_tag = f" -> {self.action_module}" if self.action_module else ""
        return f"{prefix} {cat_tag} {self.message}{mod_tag}"


# ---------------------------------------------------------------------------
# Recommendation rule definitions
# ---------------------------------------------------------------------------

# Each rule is a dict with:
#   "condition"  : callable(ctx) -> bool
#   "priority"   : "high" | "medium" | "low"
#   "message"    : str (may contain {placeholders})
#   "action_module" : str | None
#   "category"   : "prerequisite" | "alternative" | "caution"


def _build_rules() -> list[dict[str, Any]]:
    """Build the complete rule set for OPSEC recommendations.

    Each rule takes a *context* dict with the following keys:

    - ``module``: the BaseModule instance
    - ``techniques``: list[str] of MITRE IDs
    - ``opsec_rating``: the module's OPSEC rating string
    - ``has_edr``: bool
    - ``has_av``: bool
    - ``has_sysmon``: bool
    - ``has_defender``: bool
    - ``defender_rtp``: bool (real-time protection)
    - ``defender_tamper``: bool
    - ``defender_cloud``: bool
    - ``defender_behavior``: bool
    - ``edr_names``: list[str] of running EDR product names
    - ``product_names``: list[str] of all running product names
    - ``cleanup_supported``: bool
    - ``artifacts``: list[str]
    - ``profile``: OPSECProfile | None
    """
    rules: list[dict[str, Any]] = []

    # -- AMSI bypass recommendations ----------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1059.001" in ctx["techniques"]
            and (ctx["has_defender"] or ctx["has_av"])
        ),
        "priority": "high",
        "message": (
            "Run AMSI bypass before executing this PowerShell-based module. "
            "AMSI will inspect all PowerShell scriptblock content in-memory."
        ),
        "action_module": "evasion/amsi/patch_amsi",
        "category": "prerequisite",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1059.001" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "high",
        "message": (
            "EDR is present. Consider using PowerShell via the .NET "
            "System.Management.Automation namespace to avoid powershell.exe "
            "process creation telemetry."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- ETW blind recommendations ------------------------------------------

    rules.append({
        "condition": lambda ctx: (
            ctx["has_sysmon"]
            and any(t.startswith("T1003") for t in ctx["techniques"])
        ),
        "priority": "high",
        "message": (
            "Disable ETW tracing before credential dumping. Sysmon will "
            "generate ProcessAccess (event 10) telemetry for LSASS access."
        ),
        "action_module": "evasion/etw/patch_etw",
        "category": "prerequisite",
    })

    rules.append({
        "condition": lambda ctx: (
            ctx["has_sysmon"]
            and any(t.startswith("T1055") for t in ctx["techniques"])
        ),
        "priority": "high",
        "message": (
            "Sysmon monitors CreateRemoteThread (event 8) and ProcessAccess "
            "(event 10). Patch ETW or use direct syscalls to reduce telemetry."
        ),
        "action_module": "evasion/etw/patch_etw",
        "category": "prerequisite",
    })

    rules.append({
        "condition": lambda ctx: (
            ctx["has_sysmon"]
            and _opsec_level_value(ctx["opsec_rating"]) >= _opsec_level_value(OpsecRating.HIGH)
        ),
        "priority": "medium",
        "message": (
            "Sysmon is active and this module has a HIGH/LOUD OPSEC rating. "
            "Consider blinding Sysmon ETW provider before proceeding."
        ),
        "action_module": "evasion/etw/patch_etw",
        "category": "prerequisite",
    })

    # -- Credential dumping alternatives ------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1003.001" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "high",
        "message": (
            "Consider using nanodump with direct syscalls instead of "
            "mimikatz-style LSASS dumping. EDR hooks on NtReadVirtualMemory "
            "and OpenProcess make standard approaches high risk."
        ),
        "action_module": "credentials/dump/nanodump",
        "category": "alternative",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1003.001" in ctx["techniques"]
            and ctx["has_av"]
            and not ctx["has_edr"]
        ),
        "priority": "medium",
        "message": (
            "Consider using comsvcs.dll LOLBin (MiniDump) instead of "
            "mimikatz for LSASS credential dumping. This abuses a "
            "legitimate signed binary to create the memory dump."
        ),
        "action_module": "credentials/dump/comsvcs_minidump",
        "category": "alternative",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1003.001" in ctx["techniques"]
            and any("crowdstrike" in n.lower() for n in ctx["edr_names"])
        ),
        "priority": "high",
        "message": (
            "CrowdStrike Falcon has kernel-level LSASS protection. "
            "Standard userland dumping will fail. Use PPL bypass or "
            "kernel callback removal first."
        ),
        "action_module": "evasion/ppl/ppl_medic",
        "category": "prerequisite",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1003.001" in ctx["techniques"]
            and ctx["defender_rtp"]
        ),
        "priority": "medium",
        "message": (
            "Windows Defender Real-Time Protection will detect common "
            "LSASS dump patterns. Use direct syscalls or an unhooked "
            "ntdll copy."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- Lateral movement alternatives --------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1021.002" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "medium",
        "message": (
            "Consider WinRM lateral movement instead of PsExec/SMB. "
            "WinRM has a lower OPSEC cost as it does not create a new "
            "service on the remote host."
        ),
        "action_module": "lateral/winrm/winrm_exec",
        "category": "alternative",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1569.002" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "medium",
        "message": (
            "Service execution (PsExec-style) creates a new service on "
            "the remote host, generating significant telemetry. Consider "
            "WMI or DCOM lateral movement instead."
        ),
        "action_module": "lateral/wmi/wmi_exec",
        "category": "alternative",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1047" in ctx["techniques"]
            and ctx["has_sysmon"]
        ),
        "priority": "low",
        "message": (
            "WMI execution will be logged by Sysmon. Process creation "
            "will show WmiPrvSe.exe as the parent process, which is a "
            "well-known indicator."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- Process injection cautions -----------------------------------------

    rules.append({
        "condition": lambda ctx: (
            any(t.startswith("T1055") for t in ctx["techniques"])
            and ctx["has_edr"]
        ),
        "priority": "high",
        "message": (
            "Process injection against a target with EDR is high risk. "
            "Prefer module stomping or thread-name-based callbacks over "
            "standard CreateRemoteThread injection."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1055.012" in ctx["techniques"]
            and any("crowdstrike" in n.lower() for n in ctx["edr_names"])
        ),
        "priority": "high",
        "message": (
            "CrowdStrike detects process hollowing via kernel callbacks. "
            "Consider process doppelganging or transacted hollowing as "
            "alternatives."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- Persistence cautions -----------------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1547.001" in ctx["techniques"]
            and ctx["has_sysmon"]
        ),
        "priority": "medium",
        "message": (
            "Registry Run key persistence will be logged by Sysmon "
            "(events 12/13). Consider COM hijacking or scheduled task "
            "for lower visibility."
        ),
        "action_module": "persistence/com/com_hijack",
        "category": "alternative",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1053.005" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "medium",
        "message": (
            "Scheduled Task creation is monitored by EDR. Use XML import "
            "method (schtasks /XML) or direct registry manipulation "
            "instead of schtasks.exe."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- UAC bypass cautions ------------------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1548.002" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "medium",
        "message": (
            "UAC bypass techniques are well-signatured by EDR products. "
            "Ensure the bypass method is not in the EDR's known-bad list. "
            "Consider environment keying."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- Defense tampering cautions -----------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1562.001" in ctx["techniques"]
            and ctx["defender_tamper"]
        ),
        "priority": "high",
        "message": (
            "Tamper Protection is ON. Disabling Defender via registry or "
            "PowerShell will be blocked. A PPL bypass or BYOVD approach "
            "is required."
        ),
        "action_module": "evasion/ppl/ppl_medic",
        "category": "prerequisite",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1562.001" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "high",
        "message": (
            "Attempting to disable EDR will generate high-priority alerts. "
            "If EDR removal is required, use kernel callback manipulation "
            "via a BYOVD approach."
        ),
        "action_module": "evasion/edr/kernel_callback_remove",
        "category": "prerequisite",
    })

    # -- File-based operation cautions --------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1105" in ctx["techniques"]
            and ctx["defender_rtp"]
        ),
        "priority": "medium",
        "message": (
            "Defender Real-Time Protection will scan transferred files. "
            "Use in-memory delivery or stage in a Defender exclusion "
            "path if known."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1105" in ctx["techniques"]
            and ctx["defender_cloud"]
        ),
        "priority": "medium",
        "message": (
            "Defender Cloud Protection (MAPS) is enabled. Novel files "
            "may be uploaded for cloud detonation. Use signed or known-good "
            "binaries as proxies."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- Event log clearing cautions ----------------------------------------

    rules.append({
        "condition": lambda ctx: (
            "T1070.001" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "high",
        "message": (
            "Clearing Windows Event Logs while EDR is running will "
            "immediately generate a high-severity alert. The EDR likely "
            "has its own telemetry pipeline independent of event logs."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- Cleanup recommendations -------------------------------------------

    rules.append({
        "condition": lambda ctx: (
            ctx["cleanup_supported"]
            and len(ctx["artifacts"]) > 0
        ),
        "priority": "medium",
        "message": (
            "Module supports cleanup and creates artifacts. Run cleanup "
            "immediately after execution to minimize forensic footprint."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            not ctx["cleanup_supported"]
            and len(ctx["artifacts"]) > 3
        ),
        "priority": "high",
        "message": (
            "Module creates multiple artifacts and does NOT support "
            "automatic cleanup. Plan manual artifact removal."
        ),
        "action_module": None,
        "category": "caution",
    })

    # -- General OPSEC cautions --------------------------------------------

    rules.append({
        "condition": lambda ctx: (
            _opsec_level_value(ctx["opsec_rating"]) >= _opsec_level_value(OpsecRating.LOUD)
            and ctx["has_edr"]
        ),
        "priority": "high",
        "message": (
            "This module has a LOUD OPSEC rating and EDR is present. "
            "Expect immediate detection. Ensure you have alternative "
            "access methods established before running."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            _opsec_level_value(ctx["opsec_rating"]) >= _opsec_level_value(OpsecRating.HIGH)
            and ctx["has_sysmon"]
            and ctx["has_av"]
        ),
        "priority": "medium",
        "message": (
            "High OPSEC rating combined with Sysmon and AV. Operations "
            "will be heavily logged. Consider running timestomp on any "
            "dropped files."
        ),
        "action_module": "evasion/timestomp/timestomp",
        "category": "prerequisite",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1218.011" in ctx["techniques"]
            and ctx["has_sysmon"]
        ),
        "priority": "medium",
        "message": (
            "Rundll32 proxy execution is logged by Sysmon with full "
            "command-line. Consider using a less-monitored LOLBin such "
            "as mshta.exe or regsvr32.exe with a scrobj.dll scriptlet."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            any(t.startswith("T1071") for t in ctx["techniques"])
            and ctx["has_sysmon"]
        ),
        "priority": "low",
        "message": (
            "Sysmon monitors DNS queries (event 22) and network "
            "connections (event 3). Consider using DNS-over-HTTPS or "
            "domain fronting for C2 communications."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1574.001" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "medium",
        "message": (
            "DLL search order hijacking is monitored by EDR. Ensure the "
            "target application and DLL path are not in the EDR's watched "
            "locations."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1543.003" in ctx["techniques"]
            and ctx["has_edr"]
        ),
        "priority": "medium",
        "message": (
            "Windows Service creation will be logged and analysed by EDR. "
            "Use a legitimate service name and description. Avoid "
            "ServiceDll-based persistence on monitored hosts."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            ctx["has_defender"]
            and ctx["defender_behavior"]
            and any(t.startswith("T1055") for t in ctx["techniques"])
        ),
        "priority": "medium",
        "message": (
            "Defender Behavior Monitoring will flag suspicious process "
            "injection patterns. Consider using callback-based injection "
            "or APC queue injection with benign-looking contexts."
        ),
        "action_module": None,
        "category": "caution",
    })

    rules.append({
        "condition": lambda ctx: (
            "T1027" in ctx["techniques"]
            and ctx["defender_cloud"]
        ),
        "priority": "low",
        "message": (
            "Heavily obfuscated payloads may trigger Defender cloud "
            "analysis heuristics. Balance obfuscation with normalcy "
            "to avoid triggering the cloud sandbox."
        ),
        "action_module": None,
        "category": "caution",
    })

    return rules


# Cache the rules at module load time.
_RECOMMENDATION_RULES: list[dict[str, Any]] = _build_rules()


# ---------------------------------------------------------------------------
# OPSECRecommender
# ---------------------------------------------------------------------------


class OPSECRecommender:
    """Generates context-aware OPSEC recommendations.

    The recommender evaluates a rule set against the module, the detected
    defense posture, and the active OPSEC profile to produce a prioritised
    list of :class:`Recommendation` objects.

    Usage::

        recommender = OPSECRecommender()
        recs = recommender.recommend(module, posture, profile)
    """

    def __init__(self) -> None:
        self._rules: list[dict[str, Any]] = list(_RECOMMENDATION_RULES)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def recommend(
        self,
        module: Any,
        defense_posture: SecurityPosture | None = None,
        profile: OPSECProfile | None = None,
    ) -> list[Recommendation]:
        """Generate recommendations for a module given defenses and profile.

        Parameters
        ----------
        module:
            A :class:`~winxploit.core.module_base.BaseModule` instance.
        defense_posture:
            The target's detected security posture (``None`` if unknown).
        profile:
            The active OPSEC profile (``None`` if not set).

        Returns
        -------
        list[Recommendation]
            Prioritised list of recommendations (high-priority first).
        """
        ctx = self._build_context(module, defense_posture, profile)
        recommendations: list[Recommendation] = []

        for rule in self._rules:
            try:
                if rule["condition"](ctx):
                    rec = Recommendation(
                        priority=rule["priority"],
                        message=rule["message"],
                        action_module=rule.get("action_module"),
                        category=rule["category"],
                    )
                    recommendations.append(rec)
            except Exception as exc:
                logger.debug("Recommendation rule evaluation failed: %s", exc)
                continue

        # Sort: high > medium > low, then prerequisites before alternatives
        # before cautions.
        priority_order = {"high": 0, "medium": 1, "low": 2}
        category_order = {"prerequisite": 0, "alternative": 1, "caution": 2}
        recommendations.sort(
            key=lambda r: (
                priority_order.get(r.priority, 1),
                category_order.get(r.category, 2),
            )
        )

        logger.debug(
            "Generated %d recommendations for module '%s'",
            len(recommendations),
            getattr(module, "name", "<unknown>"),
        )

        return recommendations

    def get_alternatives(
        self,
        module: Any,
        available_modules: list[Any],
    ) -> list[Recommendation]:
        """Suggest lower-risk alternatives from a list of available modules.

        Finds modules that share at least one MITRE technique with the
        target module but have a lower OPSEC rating.

        Parameters
        ----------
        module:
            The module the operator intends to run.
        available_modules:
            All loaded modules to search for alternatives.

        Returns
        -------
        list[Recommendation]
            Alternative module recommendations sorted by OPSEC rating
            (stealthiest first).
        """
        target_techniques = set(getattr(module, "mitre_attack", []) or [])
        target_rating = _opsec_level_value(
            getattr(module, "opsec_rating", OpsecRating.MEDIUM)
        )
        target_name = getattr(module, "name", "")

        alternatives: list[Recommendation] = []

        for candidate in available_modules:
            cand_name = getattr(candidate, "name", "")
            if cand_name == target_name:
                continue

            cand_techniques = set(getattr(candidate, "mitre_attack", []) or [])
            cand_rating = _opsec_level_value(
                getattr(candidate, "opsec_rating", OpsecRating.MEDIUM)
            )

            # Must share at least one technique and be stealthier.
            shared = target_techniques & cand_techniques
            if shared and cand_rating < target_rating:
                cand_opsec_str = getattr(candidate, "opsec_rating", "medium")
                alternatives.append(
                    Recommendation(
                        priority="medium",
                        message=(
                            f"Consider '{cand_name}' as a lower-risk "
                            f"alternative (OPSEC: {cand_opsec_str}). "
                            f"Shared techniques: {', '.join(sorted(shared))}."
                        ),
                        action_module=cand_name,
                        category="alternative",
                    )
                )

        # Sort by the candidate's OPSEC level (ascending = stealthiest first).
        alternatives.sort(
            key=lambda r: _opsec_level_value(
                getattr(
                    next(
                        (m for m in available_modules
                         if getattr(m, "name", "") == r.action_module),
                        None,
                    ),
                    "opsec_rating",
                    OpsecRating.MEDIUM,
                )
            )
        )

        return alternatives

    def get_prerequisites(
        self,
        module: Any,
        defense_posture: SecurityPosture | None = None,
    ) -> list[Recommendation]:
        """Return only prerequisite recommendations.

        Filters the full recommendation set to include only entries
        categorised as ``"prerequisite"``.

        Parameters
        ----------
        module:
            The module the operator intends to run.
        defense_posture:
            The target's detected security posture.

        Returns
        -------
        list[Recommendation]
            Prerequisite module recommendations.
        """
        all_recs = self.recommend(module, defense_posture)
        return [r for r in all_recs if r.category == "prerequisite"]

    # ------------------------------------------------------------------
    # Context builder
    # ------------------------------------------------------------------

    @staticmethod
    def _build_context(
        module: Any,
        posture: SecurityPosture | None,
        profile: OPSECProfile | None,
    ) -> dict[str, Any]:
        """Build the context dictionary used by rule condition functions.

        Parameters
        ----------
        module:
            The module being evaluated.
        posture:
            Security posture (may be ``None``).
        profile:
            OPSEC profile (may be ``None``).

        Returns
        -------
        dict[str, Any]
            Context dictionary matching the keys expected by all rules.
        """
        techniques: list[str] = getattr(module, "mitre_attack", []) or []
        opsec_rating: str = getattr(module, "opsec_rating", OpsecRating.MEDIUM)
        artifacts: list[str] = getattr(module, "opsec_artifacts", []) or []
        cleanup_supported: bool = getattr(module, "cleanup_supported", False)

        has_edr = False
        has_av = False
        has_sysmon = False
        has_defender = False
        defender_rtp = False
        defender_tamper = False
        defender_cloud = False
        defender_behavior = False
        edr_names: list[str] = []
        product_names: list[str] = []

        if posture is not None:
            has_edr = posture.has_edr
            has_av = posture.has_av
            has_sysmon = posture.has_sysmon

            edr_names = [p.name for p in posture.edr_products]
            product_names = [p.name for p in posture.running_products]

            if posture.defender is not None:
                has_defender = True
                defender_rtp = posture.defender.real_time_protection
                defender_tamper = posture.defender.tamper_protection
                defender_cloud = posture.defender.cloud_protection
                defender_behavior = posture.defender.behavior_monitoring

        return {
            "module": module,
            "techniques": techniques,
            "opsec_rating": opsec_rating,
            "has_edr": has_edr,
            "has_av": has_av,
            "has_sysmon": has_sysmon,
            "has_defender": has_defender,
            "defender_rtp": defender_rtp,
            "defender_tamper": defender_tamper,
            "defender_cloud": defender_cloud,
            "defender_behavior": defender_behavior,
            "edr_names": edr_names,
            "product_names": product_names,
            "cleanup_supported": cleanup_supported,
            "artifacts": artifacts,
            "profile": profile,
        }
