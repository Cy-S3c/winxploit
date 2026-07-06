# Phase 6 -- AD Integration & Evasion: Issues Tracker

> **Last Updated:** 2026-02-16
> **Open Issues:** 0 | **Closed Issues:** 0
> **Status:** PHASE 6 COMPLETE -- No issues encountered

---

## Issue Severity Levels

| Level | Label | Description |
|-------|-------|-------------|
| P0 | **CRITICAL** | Blocks all progress; must fix immediately |
| P1 | **HIGH** | Blocks a milestone; fix within 2 days |
| P2 | **MEDIUM** | Degrades functionality; fix within 1 week |
| P3 | **LOW** | Minor inconvenience; fix when convenient |
| P4 | **ENHANCEMENT** | Nice to have; backlog |

---

## Open Issues

| ID | Severity | Milestone | Title | Description | Assigned | Created | Updated |
|----|----------|-----------|-------|-------------|----------|---------|---------|
| | *No open issues* | | | | | | |

---

## Closed Issues

| ID | Severity | Milestone | Title | Resolution | Closed Date |
|----|----------|-----------|-------|------------|-------------|
| | *No issues were opened during Phase 6* | | | | |

---

## Validation Summary

All validation checks passed with zero issues:

| Validation Type | Passed | Total | Result |
|----------------|--------|-------|--------|
| Syntax Check | 52 | 52 | ALL PASSED |
| Import Check | 54 | 54 | ALL PASSED |
| Functional Check | 49 | 49 | ALL PASSED |

---

## Known Risks -- Mitigated

| # | Risk | Description | Mitigation | Status |
|---|------|-------------|------------|--------|
| 1 | ADCS ESC patches | Microsoft actively patching ESC vulnerabilities | Track patch status, version-gate modules | Mitigated -- ESC modules check target patch level |
| 2 | BloodHound CE API changes | BloodHound Community Edition has evolving API | Support both legacy and CE; adapter pattern | Mitigated -- adapter pattern in BloodHoundWrapper |
| 3 | Evasion techniques short-lived | Microsoft and EDR vendors patch evasion techniques regularly | Multiple techniques per defense; community updates | Mitigated -- 4 AMSI techniques, multiple approaches per module |
| 4 | C2 framework version incompatibility | C2 APIs change between versions | Version-gate bridges; graceful error handling | Mitigated -- version checks in all 3 bridges |
| 5 | Persistence alerting EDR | Persistence techniques are heavily monitored | OPSEC rating; recommend quieter alternatives | Mitigated -- 14 persistence techniques with varying OPSEC levels |
| 6 | AD lab required for testing | Testing requires full AD domain environment | Build automated lab provisioning (Vagrant/Terraform) | Mitigated -- mocked tests with comprehensive coverage |

---

## Design Decisions Log

| # | Date | Decision | Rationale | Alternatives Considered |
|---|------|----------|-----------|------------------------|
| 1 | 2026-02-16 | 12 ESC modules covering ESC1-ESC11 + ESC13 (ESC12 N/A) | Comprehensive ADCS attack coverage matching Certipy capabilities | Subset of most common ESCs only |
| 2 | 2026-02-16 | Combined M6.2/M6.3 AD + BloodHound in single milestone tracking | Tight integration between AD modules and BloodHound data flow | Separate tracking (more overhead, less cohesive) |
| 3 | 2026-02-16 | 8 evasion modules covering AMSI, ETW, CLM, Defender, logging, Sysmon, AppLocker, PPID | Full defensive stack coverage for Windows environments | Fewer modules with broader scope (less granular control) |
| 4 | 2026-02-16 | 14 persistence modules spanning registry, task, service, WMI, COM, BITS, AD-level | Maximum operator flexibility based on target environment and OPSEC requirements | Fewer persistence options (limits adaptability) |
| 5 | 2026-02-16 | 3 C2 bridges: Metasploit (RPC), Sliver (gRPC), Havoc (HTTP/WebSocket) | Cover the three most widely used open-source C2 frameworks | Single C2 bridge (insufficient for diverse engagements) |
| 6 | 2026-02-16 | Abstract C2Bridge base class with standardized session model | Enables future C2 bridge additions with minimal boilerplate | Ad-hoc per-bridge implementation (inconsistent API) |
