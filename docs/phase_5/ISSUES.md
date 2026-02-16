# Phase 5 -- Attack Path Engine & OPSEC: Issues Tracker

> **Last Updated:** 2026-02-16
> **Open Issues:** 0 | **Closed Issues:** 0
> **Status:** PHASE COMPLETE -- No issues encountered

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
| | *No issues were encountered during Phase 5* | | | | |

---

## Validation Summary

All validation checks passed with zero issues:

| Validation Type | Passed | Total | Result |
|----------------|--------|-------|--------|
| Syntax Check | 17 | 17 | ALL PASSED |
| Import Check | 17 | 17 | ALL PASSED |
| Functional Check | 25 | 25 | ALL PASSED |

---

## Known Risks -- Mitigated

| # | Risk | Description | Mitigation | Status |
|---|------|-------------|------------|--------|
| 1 | Graph complexity | Large environments may produce overly complex graphs | Limit scope to per-host, introduce graph pruning | Mitigated in graph_builder.py |
| 2 | Scoring accuracy | Initial scoring may not reflect real-world success rates | Calibrate with real engagement data; allow manual override | Mitigated via 4 scoring presets in PathScorer |
| 3 | Fallback side effects | Failed techniques may alert defenses before fallback runs | OPSEC check between fallback attempts; pause option | Mitigated in ChainExecutor with pause/resume/cancel |
| 4 | Artifact tracking gaps | Custom module artifacts may not be tracked | Enforce artifact registration in module base class | Mitigated via ArtifactRegistry with UUID tracking |

---

## Design Decisions Log

| # | Date | Decision | Rationale | Alternatives Considered |
|---|------|----------|-----------|------------------------|
| 1 | 2026-02-16 | BFS/DFS/Dijkstra path algorithms in PathComputer | Cover breadth-first, depth-first, and weighted shortest path needs | A* (deferred -- Dijkstra sufficient for current graph sizes) |
| 2 | 2026-02-16 | 4 scoring presets (BALANCED/STEALTH_FIRST/SPEED_FIRST/RELIABILITY_FIRST) | Common engagement profiles with sensible defaults | Single configurable scorer (less user-friendly) |
| 3 | 2026-02-16 | 8 failure categories in FailureAnalyzer | Granular failure classification improves fallback selection | Simple pass/fail (too coarse for intelligent fallback) |
| 4 | 2026-02-16 | 100+ technique-defense mappings in DetectionRiskScorer | Comprehensive coverage of common defense tool detections | Manual per-module risk scores (less accurate) |
| 5 | 2026-02-16 | 4 OPSEC presets (GHOST/PROFESSIONAL/AGGRESSIVE/CTF) | Cover full spectrum from max stealth to unrestricted | Single profile with tunable parameters (less intuitive) |
| 6 | 2026-02-16 | UUID-based artifact tracking | Unique identification across hosts and sessions | Sequential IDs (collision risk in distributed scenarios) |
