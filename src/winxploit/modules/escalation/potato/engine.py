"""
winxploit.modules.escalation.potato.engine - Potato Variant Decision Engine
============================================================================

Implements :class:`PotatoEngine`, a decision engine that selects and ranks
applicable Potato privilege-escalation variants based on a comprehensive
target profile.  The engine evaluates OS version, build number, installed
patches, available token privileges, and detected security products to
produce a prioritised list of candidates.

Each candidate is scored on *confidence* (how likely the variant is to
succeed) and *OPSEC risk* (how noisy the technique is), allowing operators
to make informed decisions during engagements.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# OS version constants for readability
# ---------------------------------------------------------------------------

# Windows 10 build numbers (feature update thresholds)
_WIN10_1507 = 10240
_WIN10_1607 = 14393
_WIN10_1703 = 15063
_WIN10_1709 = 16299
_WIN10_1803 = 17134
_WIN10_1809 = 17763
_WIN10_1903 = 18362
_WIN10_1909 = 18363
_WIN10_2004 = 19041
_WIN10_20H2 = 19042
_WIN10_21H1 = 19043
_WIN10_21H2 = 19044
_WIN10_22H2 = 19045

# Windows 11
_WIN11_21H2 = 22000
_WIN11_22H2 = 22621
_WIN11_23H2 = 22631

# Windows Server
_SERVER_2016 = 14393
_SERVER_2019 = 17763
_SERVER_2022 = 20348


# ---------------------------------------------------------------------------
# Variant descriptor
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class _VariantSpec:
    """Internal specification for a single Potato variant."""

    name: str
    module_path: str
    opsec: str
    description: str
    requires_se_impersonate: bool = True
    requires_se_assign_primary: bool = False
    requires_domain_joined: bool = False
    requires_remote_ip: bool = False
    min_build: int | None = None
    max_build: int | None = None
    affected_builds: list[tuple[int, int]] | None = None
    blocked_by_patches: list[str] | None = None
    base_confidence: float = 0.7
    notes: str = ""


# ---------------------------------------------------------------------------
# Compatibility matrix
# ---------------------------------------------------------------------------

_VARIANTS: list[_VariantSpec] = [
    _VariantSpec(
        name="GodPotato",
        module_path="escalation/potato/god_potato",
        opsec="low",
        description=(
            "RPC-based impersonation via the RPCSS service.  Works on modern "
            "patched Windows systems including Server 2022 and Windows 11."
        ),
        min_build=_SERVER_2016,
        max_build=None,
        base_confidence=0.90,
        notes="Most broadly applicable modern variant; first choice on patched systems.",
    ),
    _VariantSpec(
        name="CoercedPotato",
        module_path="escalation/potato/coerced_potato",
        opsec="low",
        description=(
            "Named pipe impersonation triggered by RPC coercion.  Wide OS "
            "compatibility across modern Windows versions."
        ),
        min_build=_SERVER_2016,
        max_build=None,
        base_confidence=0.85,
        notes="Reliable on recent builds; good alternative to GodPotato.",
    ),
    _VariantSpec(
        name="S4UPotato",
        module_path="escalation/potato/s4u_potato",
        opsec="low",
        description=(
            "Kerberos S4U2Self ticket impersonation.  Requires a domain-joined "
            "machine to perform ticket-based delegation."
        ),
        requires_domain_joined=True,
        min_build=_SERVER_2016,
        max_build=None,
        base_confidence=0.80,
        notes="Domain-joined only; useful when pipe-based methods are blocked.",
    ),
    _VariantSpec(
        name="GenericPotato",
        module_path="escalation/potato/generic_potato",
        opsec="low",
        description=(
            "HTTP- and named-pipe-based NTLM impersonation.  Flexible trigger "
            "mechanism suitable for custom scenarios."
        ),
        min_build=_WIN10_1607,
        max_build=None,
        base_confidence=0.75,
        notes="Flexible but may require custom trigger configuration.",
    ),
    _VariantSpec(
        name="LocalPotato",
        module_path="escalation/potato/local_potato",
        opsec="low",
        description=(
            "CVE-2023-21746 local NTLM authentication relay.  Does not require "
            "SeImpersonatePrivilege; exploits local NTLM auth."
        ),
        requires_se_impersonate=False,
        min_build=_WIN10_1809,
        max_build=None,
        blocked_by_patches=["KB5022282", "KB5022286", "KB5022291", "KB5022303"],
        base_confidence=0.75,
        notes="Unique: works without SeImpersonate.  Patched January 2023.",
    ),
    _VariantSpec(
        name="SweetPotato",
        module_path="escalation/potato/sweet_potato",
        opsec="medium",
        description=(
            "Combined escalation using BeefPotato, PrintSpoofer, and EfsPotato "
            "techniques with automatic fallback."
        ),
        min_build=_WIN10_1607,
        max_build=None,
        base_confidence=0.80,
        notes="Combines multiple techniques; wider coverage but medium OPSEC.",
    ),
    _VariantSpec(
        name="EfsPotato",
        module_path="escalation/potato/ef_potato",
        opsec="medium",
        description=(
            "Abuses the Encrypting File System (EFS) RPC interface (MS-EFSR) "
            "to coerce NTLM authentication for impersonation."
        ),
        min_build=_WIN10_1607,
        max_build=None,
        base_confidence=0.75,
        notes="Effective before PetitPotam mitigations.  Partially patched.",
    ),
    _VariantSpec(
        name="SilverPotato",
        module_path="escalation/potato/silver_potato",
        opsec="medium",
        description=(
            "DCOM-based variant exploiting type 1 NTLM authentication in "
            "newer Windows builds."
        ),
        min_build=_WIN10_1809,
        max_build=None,
        base_confidence=0.70,
        notes="Newer variant; effectiveness may vary by build.",
    ),
    _VariantSpec(
        name="RoguePotato",
        module_path="escalation/potato/rogue_potato",
        opsec="medium",
        description=(
            "Remote DCOM OXID resolver abuse.  Requires a controlled remote IP "
            "to redirect OXID resolution."
        ),
        requires_remote_ip=True,
        min_build=_WIN10_1809,
        max_build=None,
        base_confidence=0.80,
        notes="Reliable but requires attacker-controlled remote host.",
    ),
    _VariantSpec(
        name="JuicyPotato",
        module_path="escalation/potato/juicy_potato",
        opsec="medium",
        description=(
            "DCOM CLSID abuse for NTLM reflection.  Extremely reliable on "
            "supported builds but blocked on Server 2019+ and Windows 10 1809+."
        ),
        min_build=_WIN10_1607,
        max_build=_WIN10_1809,
        base_confidence=0.90,
        notes="Legacy workhorse; blocked on 1809+ by DCOM hardening.",
    ),
    _VariantSpec(
        name="RottenPotato",
        module_path="escalation/potato/rotten_potato",
        opsec="high",
        description=(
            "Original NTLM reflection via DCOM OXID.  Superseded by JuicyPotato "
            "but still works on older unpatched systems."
        ),
        min_build=_WIN10_1507,
        max_build=_WIN10_1809,
        base_confidence=0.60,
        notes="Deprecated; use JuicyPotato or newer variant instead.",
    ),
    _VariantSpec(
        name="HotPotato",
        module_path="escalation/potato/hot_potato",
        opsec="loud",
        description=(
            "NBNS spoofing combined with WPAD abuse and NTLM relay (MS16-075).  "
            "Very noisy; only applicable on legacy systems."
        ),
        min_build=_WIN10_1507,
        max_build=_WIN10_1803,
        base_confidence=0.50,
        notes="Extremely loud (network broadcast spoofing); last resort only.",
    ),
]


# ---------------------------------------------------------------------------
# OPSEC score mapping
# ---------------------------------------------------------------------------

_OPSEC_SCORE: dict[str, int] = {
    "stealth": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "loud": 5,
}


# ---------------------------------------------------------------------------
# Security product impact mapping
# ---------------------------------------------------------------------------

_SECURITY_PRODUCT_PENALTIES: dict[str, dict[str, float]] = {
    "windows_defender": {
        "HotPotato": 0.40,
        "RottenPotato": 0.30,
        "JuicyPotato": 0.20,
        "SweetPotato": 0.15,
        "RoguePotato": 0.10,
        "EfsPotato": 0.10,
        "SilverPotato": 0.10,
        "GodPotato": 0.05,
        "CoercedPotato": 0.05,
        "GenericPotato": 0.10,
        "LocalPotato": 0.05,
        "S4UPotato": 0.05,
    },
    "crowdstrike": {
        "HotPotato": 0.50,
        "RottenPotato": 0.45,
        "JuicyPotato": 0.40,
        "SweetPotato": 0.35,
        "RoguePotato": 0.30,
        "EfsPotato": 0.25,
        "SilverPotato": 0.25,
        "GodPotato": 0.20,
        "CoercedPotato": 0.20,
        "GenericPotato": 0.25,
        "LocalPotato": 0.15,
        "S4UPotato": 0.15,
    },
    "sentinel_one": {
        "HotPotato": 0.50,
        "RottenPotato": 0.45,
        "JuicyPotato": 0.35,
        "SweetPotato": 0.30,
        "RoguePotato": 0.25,
        "EfsPotato": 0.20,
        "SilverPotato": 0.20,
        "GodPotato": 0.15,
        "CoercedPotato": 0.15,
        "GenericPotato": 0.20,
        "LocalPotato": 0.10,
        "S4UPotato": 0.10,
    },
    "carbon_black": {
        "HotPotato": 0.45,
        "RottenPotato": 0.40,
        "JuicyPotato": 0.30,
        "SweetPotato": 0.25,
        "RoguePotato": 0.20,
        "EfsPotato": 0.20,
        "SilverPotato": 0.15,
        "GodPotato": 0.10,
        "CoercedPotato": 0.10,
        "GenericPotato": 0.15,
        "LocalPotato": 0.10,
        "S4UPotato": 0.10,
    },
    "symantec_sep": {
        "HotPotato": 0.35,
        "RottenPotato": 0.30,
        "JuicyPotato": 0.20,
        "SweetPotato": 0.15,
        "RoguePotato": 0.10,
        "EfsPotato": 0.10,
        "SilverPotato": 0.10,
        "GodPotato": 0.05,
        "CoercedPotato": 0.05,
        "GenericPotato": 0.10,
        "LocalPotato": 0.05,
        "S4UPotato": 0.05,
    },
}


# ---------------------------------------------------------------------------
# PotatoEngine
# ---------------------------------------------------------------------------


class PotatoEngine:
    """Decision engine that evaluates a target profile and returns a ranked
    list of applicable Potato privilege-escalation variants.

    The engine considers:

    * **OS version and build number** -- each variant has a compatibility
      window defined by minimum/maximum Windows build thresholds.
    * **Installed patches** -- certain hotfixes block specific variants
      (e.g. KB5022282 blocks LocalPotato).
    * **Token privileges** -- most variants require ``SeImpersonatePrivilege``
      or ``SeAssignPrimaryTokenPrivilege`` to be present.
    * **Domain membership** -- some variants (S4UPotato) only work on
      domain-joined machines.
    * **Security products** -- detected EDR/AV products apply a confidence
      penalty proportional to their detection capability.

    Usage::

        engine = PotatoEngine()
        candidates = engine.select(target_profile)
        for c in candidates:
            print(f"{c['name']} -- confidence={c['confidence']:.0%}")
    """

    def __init__(self) -> None:
        self._variants: list[_VariantSpec] = list(_VARIANTS)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def select(self, target_profile: dict[str, Any]) -> list[dict[str, Any]]:
        """Evaluate the target profile and return a ranked list of Potato
        variant candidates.

        Args:
            target_profile: Dictionary describing the target system.  Expected
                keys (all optional, but more data yields better ranking):

                * ``os_build`` (int): Windows build number.
                * ``os_name`` (str): OS marketing name.
                * ``os_arch`` (str): Architecture (``"x64"`` or ``"x86"``).
                * ``privileges`` (list[str]): Token privileges held.
                * ``installed_patches`` (list[str]): Installed KB IDs.
                * ``security_products`` (list[str]): Detected AV/EDR names.
                * ``is_domain_joined`` (bool): Domain membership status.
                * ``has_remote_ip`` (bool): Whether a remote OXID host is
                  available for RoguePotato.

        Returns:
            List of dicts sorted by descending confidence, each containing:

            * ``name`` (str): Variant display name.
            * ``module_path`` (str): Winxploit module path.
            * ``confidence`` (float): Estimated success probability (0--1).
            * ``opsec`` (str): OPSEC noise rating.
            * ``reason`` (str): Human-readable justification.
            * ``requirements`` (list[str]): Unmet or notable requirements.
        """
        os_build = target_profile.get("os_build")
        privileges = [
            p.lower() for p in target_profile.get("privileges", [])
        ]
        patches = [
            p.upper() for p in target_profile.get("installed_patches", [])
        ]
        security_products = [
            self._normalise_product(p)
            for p in target_profile.get("security_products", [])
        ]
        is_domain_joined = target_profile.get("is_domain_joined", False)
        has_remote_ip = target_profile.get("has_remote_ip", False)

        has_impersonate = "seimpersonateprivilege" in privileges
        has_assign_primary = "seassignprimarytokenprivilege" in privileges

        candidates: list[dict[str, Any]] = []

        for variant in self._variants:
            reasons: list[str] = []
            requirements: list[str] = []
            confidence = variant.base_confidence

            # --- Privilege check ---
            if variant.requires_se_impersonate:
                if has_impersonate:
                    reasons.append("SeImpersonatePrivilege is present")
                elif has_assign_primary:
                    reasons.append(
                        "SeAssignPrimaryTokenPrivilege is present "
                        "(partial substitute for SeImpersonate)"
                    )
                    confidence -= 0.10
                else:
                    requirements.append(
                        "Requires SeImpersonatePrivilege or "
                        "SeAssignPrimaryTokenPrivilege"
                    )
                    confidence -= 0.60

            if variant.requires_se_assign_primary and not has_assign_primary:
                requirements.append("Requires SeAssignPrimaryTokenPrivilege")
                confidence -= 0.40

            # --- OS build check ---
            if os_build is not None:
                build_ok = self._check_build(variant, os_build)
                if build_ok:
                    reasons.append(
                        f"OS build {os_build} is within supported range"
                    )
                else:
                    requirements.append(
                        f"OS build {os_build} is outside supported range "
                        f"({variant.min_build}--{variant.max_build or 'latest'})"
                    )
                    confidence -= 0.50
            else:
                reasons.append("OS build unknown; assuming compatible")
                confidence -= 0.10

            # --- Patch check ---
            if variant.blocked_by_patches:
                blocking = set(variant.blocked_by_patches) & set(patches)
                if blocking:
                    kb_list = ", ".join(sorted(blocking))
                    requirements.append(
                        f"Likely patched by: {kb_list}"
                    )
                    confidence -= 0.45
                else:
                    reasons.append("No blocking patches detected")

            # --- Domain check ---
            if variant.requires_domain_joined:
                if is_domain_joined:
                    reasons.append("Machine is domain-joined")
                else:
                    requirements.append("Requires a domain-joined machine")
                    confidence -= 0.50

            # --- Remote IP check ---
            if variant.requires_remote_ip:
                if has_remote_ip:
                    reasons.append("Remote OXID resolver IP is available")
                else:
                    requirements.append(
                        "Requires a remote IP for OXID resolution"
                    )
                    confidence -= 0.30

            # --- Security product penalty ---
            for product in security_products:
                penalty = _SECURITY_PRODUCT_PENALTIES.get(
                    product, {}
                ).get(variant.name, 0.0)
                if penalty > 0:
                    confidence -= penalty
                    requirements.append(
                        f"Detection risk from {product} "
                        f"(confidence penalty: -{penalty:.0%})"
                    )

            # Clamp confidence
            confidence = max(0.0, min(1.0, confidence))

            # Build reason string
            reason_str = "; ".join(reasons) if reasons else "No specific positive indicators"

            if variant.notes:
                reason_str += f".  Note: {variant.notes}"

            # Build OPSEC justification explaining why this variant was
            # selected and what its OPSEC implications are.
            opsec_justification = self._build_opsec_justification(
                variant, confidence, requirements, security_products,
            )

            candidates.append({
                "name": variant.name,
                "module_path": variant.module_path,
                "confidence": round(confidence, 3),
                "opsec": variant.opsec,
                "opsec_score": _OPSEC_SCORE.get(variant.opsec, 3),
                "reason": reason_str,
                "requirements": requirements,
                "description": variant.description,
                "opsec_justification": opsec_justification,
            })

        # Sort: primary by confidence (descending), secondary by OPSEC score
        # (ascending = quieter first)
        candidates.sort(
            key=lambda c: (-c["confidence"], c["opsec_score"]),
        )

        return candidates

    def select_best(
        self,
        target_profile: dict[str, Any],
        *,
        max_opsec: str = "medium",
    ) -> dict[str, Any] | None:
        """Return the single best candidate within the given OPSEC threshold.

        Args:
            target_profile: Target profile dict (same as :meth:`select`).
            max_opsec: Maximum acceptable OPSEC level.  Candidates noisier
                than this threshold are excluded.

        Returns:
            The highest-confidence candidate dict, or ``None`` if no viable
            candidate exists.
        """
        max_score = _OPSEC_SCORE.get(max_opsec, 3)
        candidates = self.select(target_profile)
        for candidate in candidates:
            if candidate["opsec_score"] <= max_score and candidate["confidence"] > 0.2:
                return candidate
        return None

    def get_variant_info(self, name: str) -> dict[str, Any] | None:
        """Return static information about a specific Potato variant.

        Args:
            name: The variant name (case-insensitive).

        Returns:
            A dict with variant metadata, or ``None`` if not found.
        """
        name_lower = name.lower()
        for variant in self._variants:
            if variant.name.lower() == name_lower:
                return {
                    "name": variant.name,
                    "module_path": variant.module_path,
                    "opsec": variant.opsec,
                    "description": variant.description,
                    "requires_se_impersonate": variant.requires_se_impersonate,
                    "requires_domain_joined": variant.requires_domain_joined,
                    "requires_remote_ip": variant.requires_remote_ip,
                    "min_build": variant.min_build,
                    "max_build": variant.max_build,
                    "base_confidence": variant.base_confidence,
                    "notes": variant.notes,
                }
        return None

    def list_variants(self) -> list[str]:
        """Return the names of all registered Potato variants."""
        return [v.name for v in self._variants]

    # ------------------------------------------------------------------
    # Fallback execution
    # ------------------------------------------------------------------

    async def execute_with_fallback(
        self,
        session: Any,
        variants: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Try Potato variants in ranked order until one succeeds.

        Each variant is executed using the :meth:`BaseModule.safe_run`
        pattern, which wraps execution in try/except with guaranteed
        cleanup.  If a variant fails, the next one in the list is
        attempted.

        Args:
            session: Active session to the target host.
            variants: Ranked list of candidate dicts as returned by
                :meth:`select`.  Each must contain at least ``name``
                and ``module_path``.

        Returns:
            A dict with keys:

            * ``success`` (bool): Whether any variant succeeded.
            * ``variant_name`` (str): Name of the successful variant
              (or empty if all failed).
            * ``result``: The :class:`ModuleResult` from the successful
              variant, or the last failure result.
            * ``attempts`` (list[dict]): Log of all attempted variants
              with their outcomes.
        """
        attempts: list[dict[str, Any]] = []

        last_result = None
        for candidate in variants:
            variant_name = candidate["name"]
            module_path = candidate["module_path"]
            opsec_justification = candidate.get("opsec_justification", "")

            logger.info(
                "Attempting variant '%s' (confidence=%.1f%%, opsec=%s)",
                variant_name,
                candidate.get("confidence", 0) * 100,
                candidate.get("opsec", "unknown"),
            )
            if opsec_justification:
                logger.info("OPSEC justification: %s", opsec_justification)

            try:
                # Dynamically load and instantiate the module
                module = self._load_module(module_path)
                if module is None:
                    logger.warning(
                        "Could not load module for variant '%s' at path '%s'",
                        variant_name,
                        module_path,
                    )
                    attempts.append({
                        "variant": variant_name,
                        "success": False,
                        "error": "Module could not be loaded",
                    })
                    continue

                # Execute using safe_run (try/except with cleanup)
                result = await module.safe_run(session)
                last_result = result

                success = getattr(result, "success", False)
                attempts.append({
                    "variant": variant_name,
                    "success": success,
                    "error": getattr(result, "error", "") if not success else "",
                })

                if success:
                    logger.info(
                        "Variant '%s' succeeded", variant_name,
                    )
                    return {
                        "success": True,
                        "variant_name": variant_name,
                        "result": result,
                        "attempts": attempts,
                    }
                else:
                    logger.warning(
                        "Variant '%s' failed: %s",
                        variant_name,
                        getattr(result, "error", "unknown error"),
                    )

            except Exception as exc:
                logger.error(
                    "Variant '%s' raised exception: %s",
                    variant_name,
                    exc,
                )
                attempts.append({
                    "variant": variant_name,
                    "success": False,
                    "error": str(exc),
                })

        return {
            "success": False,
            "variant_name": "",
            "result": last_result,
            "attempts": attempts,
        }

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _load_module(module_path: str) -> Any | None:
        """Dynamically load a Potato variant module by its path.

        Args:
            module_path: Module path (e.g. ``"escalation/potato/god_potato"``).

        Returns:
            An instantiated module object, or ``None`` on failure.
        """
        try:
            # Convert module_path to Python import path
            # e.g. "escalation/potato/god_potato" -> "winxploit.modules.escalation.potato.god_potato"
            import importlib

            py_path = "winxploit.modules." + module_path.replace("/", ".")
            mod = importlib.import_module(py_path)

            # Find the first BaseModule subclass in the module
            for attr_name in dir(mod):
                attr = getattr(mod, attr_name)
                if (
                    isinstance(attr, type)
                    and attr_name != "PotatoModuleBase"
                    and hasattr(attr, "run")
                    and hasattr(attr, "check")
                ):
                    try:
                        return attr()
                    except Exception:
                        continue
            return None
        except Exception as exc:
            logger.debug("Failed to load module '%s': %s", module_path, exc)
            return None

    @staticmethod
    def _build_opsec_justification(
        variant: _VariantSpec,
        confidence: float,
        requirements: list[str],
        security_products: list[str],
    ) -> str:
        """Build a human-readable OPSEC justification for variant selection.

        Explains why this variant was chosen (or not) and its OPSEC
        implications, including detection risk from observed security
        products.

        Args:
            variant: The variant specification.
            confidence: Computed confidence score.
            requirements: List of unmet or notable requirements.
            security_products: Normalised list of detected security products.

        Returns:
            A multi-sentence OPSEC justification string.
        """
        parts: list[str] = []

        # OPSEC level explanation
        opsec_descriptions = {
            "stealth": "near-zero forensic footprint",
            "low": "minimal artifacts; unlikely to trigger alerts",
            "medium": "moderate artifacts; may trigger heuristic detections",
            "high": "significant artifacts; likely to trigger EDR alerts",
            "loud": "heavy network/system artifacts; very likely to be detected",
        }
        opsec_desc = opsec_descriptions.get(variant.opsec, "unknown impact")
        parts.append(
            f"{variant.name} has OPSEC rating '{variant.opsec}' ({opsec_desc})."
        )

        # Security product impact
        if security_products:
            parts.append(
                f"Active security products: {', '.join(security_products)}."
            )
            penalties = []
            for product in security_products:
                penalty = _SECURITY_PRODUCT_PENALTIES.get(
                    product, {}
                ).get(variant.name, 0.0)
                if penalty > 0:
                    penalties.append(f"{product} (-{penalty:.0%})")
            if penalties:
                parts.append(
                    f"Detection risk penalties: {'; '.join(penalties)}."
                )
        else:
            parts.append("No security products detected on target.")

        # Confidence assessment
        if confidence >= 0.8:
            parts.append("High confidence -- recommended for use.")
        elif confidence >= 0.5:
            parts.append("Moderate confidence -- viable but verify conditions.")
        elif confidence >= 0.2:
            parts.append("Low confidence -- consider alternatives first.")
        else:
            parts.append("Very low confidence -- not recommended.")

        # Unmet requirements
        if requirements:
            parts.append(
                f"Caveats: {'; '.join(requirements[:3])}"
                + (" ..." if len(requirements) > 3 else "") + "."
            )

        return " ".join(parts)

    @staticmethod
    def _check_build(variant: _VariantSpec, build: int) -> bool:
        """Check whether a Windows build number falls within the variant's
        supported range."""
        if variant.affected_builds:
            return any(lo <= build <= hi for lo, hi in variant.affected_builds)
        lo = variant.min_build or 0
        hi = variant.max_build or 999999
        return lo <= build <= hi

    @staticmethod
    def _normalise_product(name: str) -> str:
        """Normalise a security product name to a canonical key."""
        name_lower = name.lower().replace(" ", "_").replace("-", "_")
        aliases: dict[str, str] = {
            "defender": "windows_defender",
            "windows_defender": "windows_defender",
            "microsoft_defender": "windows_defender",
            "crowdstrike": "crowdstrike",
            "crowdstrike_falcon": "crowdstrike",
            "falcon": "crowdstrike",
            "sentinelone": "sentinel_one",
            "sentinel_one": "sentinel_one",
            "s1": "sentinel_one",
            "carbon_black": "carbon_black",
            "carbonblack": "carbon_black",
            "cb_defense": "carbon_black",
            "vmware_carbon_black": "carbon_black",
            "symantec": "symantec_sep",
            "symantec_sep": "symantec_sep",
            "symantec_endpoint_protection": "symantec_sep",
            "sep": "symantec_sep",
        }
        return aliases.get(name_lower, name_lower)
