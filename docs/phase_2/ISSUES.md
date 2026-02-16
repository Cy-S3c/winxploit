# Phase 2 -- Reconnaissance & Profiling: Issues Tracker

> **Last Updated:** 2026-02-16
> **Open Issues:** 0 | **Closed Issues:** 1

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
| P2-001 | P3 | M2.4 | DriverMatcher requires LOLDriversDB dependency | Expected — uses dependency injection pattern. `DriverMatcher(loldrivers_db)` is the correct constructor. | 2026-02-16 |

---

## Known Risks

| # | Risk | Description | Mitigation |
|---|------|-------------|------------|
| 1 | OPSEC of recon commands | Some recon commands (e.g., `wmic`, `net`) may trigger EDR alerts | Offer PowerShell and WMI alternatives; document OPSEC rating per module |
| 2 | WES-NG accuracy | WES-NG may produce false positives/negatives | Cross-reference multiple sources; allow manual override |
| 3 | AV database maintenance | AV/EDR process name list requires ongoing updates | Community contribution model; automated scraping |

---

## Design Decisions Log

| # | Date | Decision | Rationale | Alternatives Considered |
|---|------|----------|-----------|------------------------|
| 1 | 2026-02-16 | Module class naming: `Profiler`, `Services`, `Privileges`, `Patches`, `Software`, `DefenseEnumeration`, `NetworkEnumeration`, `ScheduledTaskEnumeration`, `DriverEnumeration` | Match module path semantics — shorter names for common modules, descriptive names for specialized modules | Uniform `XxxEnumerator` suffix for all |
| 2 | 2026-02-16 | DriverMatcher uses dependency injection (requires LOLDriversDB instance) | Decouples matcher logic from database loading; enables testing with mock databases | Singleton pattern, class method factory |
| 3 | 2026-02-16 | Recon modules inherit BaseModule with check/run/cleanup lifecycle | Consistent interface for all modules; enables module loader discovery and CLI integration | Standalone functions, separate abstract base |
| 4 | 2026-02-16 | CVE database as JSON file rather than SQLite | Simpler distribution, no migration needed, easy to update by replacing file | SQLite, YAML, embedded in Python |
| 5 | 2026-02-16 | Exploit mappings include privilege/service/registry/task/UAC/AD categories | Enables multi-vector suggestion — not just CVE-based but also misconfiguration-based | CVE-only mapping |
