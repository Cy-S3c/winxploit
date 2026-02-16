# Phase 4 -- Credential Harvesting & Lateral Movement: Issues Tracker

> **Last Updated:** 2026-02-16
> **Open Issues:** 0 | **Closed Issues:** 0
> **Status:** PHASE 4 COMPLETE -- No issues encountered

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
| | *No issues were opened during Phase 4* | | | | |

---

## Validation Summary

All 37 modules passed validation with zero issues:

| Check | Result |
|-------|--------|
| Syntax Validation | 37/37 passed |
| Import Validation | 37/37 passed |
| Functional Validation | 37/37 passed |
| Total Files | 44 |
| Total Lines | ~32,616 |

---

## Known Risks

| # | Risk | Description | Mitigation | Status |
|---|------|-------------|------------|--------|
| 1 | LSASS protection | Credential Guard, PPL, RunAsPPL block LSASS access | Detect protection; offer alternatives (secretsdump, DPAPI) | Mitigated -- multiple techniques implemented |
| 2 | EDR monitoring LSASS | EDR products heavily monitor LSASS access | Multiple techniques; indirect methods; Phase 6 evasion | Mitigated -- 5 LSASS techniques with varying OPSEC levels |
| 3 | Browser crypto changes | Browser credential storage changes between versions | Version detection; multiple decryption methods | Mitigated -- Chrome, Firefox, Edge all supported |
| 4 | Kerberos requires domain | Kerberos modules only work in domain environments | Validate prerequisites; clear error messages | Mitigated -- prerequisite checks implemented |
| 5 | Firewall blocks lateral | Firewalls may block lateral movement protocols | Port scan before attempting; suggest alternatives | Mitigated -- 12 lateral movement techniques available |

---

## Design Decisions Log

| # | Date | Decision | Rationale | Alternatives Considered |
|---|------|----------|-----------|------------------------|
| 1 | 2026-02-16 | Implemented 5 distinct LSASS dump techniques | Provides operator flexibility based on target defenses | Single technique approach |
| 2 | 2026-02-16 | OPSEC rating system per module | Enables operators to choose techniques appropriate for engagement rules | No rating system |
| 3 | 2026-02-16 | Auto-ingest credentials to central store | Streamlines workflow between credential harvesting and lateral movement | Manual credential management |
| 4 | 2026-02-16 | 12 lateral movement modules | Covers all common Windows protocols; provides fallback options | Fewer modules with broader scope |
| 5 | 2026-02-16 | Local hash cracking integration | Keeps full workflow within framework; imports cracked results automatically | External-only cracking workflow |
