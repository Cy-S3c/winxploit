# Phase 5 -- Attack Path Engine & OPSEC (Months 10-12)

> **Status:** Not Started
> **Start Date:** TBD (after Phase 4 completion)
> **Target Completion:** ~2027-03-16
> **Prerequisites:** Phase 1-4 complete

---

## Overview

Phase 5 introduces intelligence-driven automation to Winxploit. The Attack Path Engine uses graph algorithms to compute optimal privilege escalation paths. The OPSEC Engine evaluates the stealth profile of each operation before execution. Smart Fallback chains automatically try alternative techniques when primary methods fail. The Artifact Tracker ensures all dropped files and modifications are recorded and can be cleaned up.

This phase transforms Winxploit from a collection of modules into an intelligent framework that can autonomously plan and execute privilege escalation campaigns with configurable operational security.

---

## Milestones

### M5.1 -- Attack Graph

**Target:** Week 1-3 of Phase 5
**Owner:** TBD

#### Description
Build a NetworkX-based graph representing all possible privilege escalation paths on a target system. Nodes represent privilege states, edges represent escalation techniques.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Graph Builder | Construct attack graph from recon data. Nodes: privilege levels (guest, user, admin, SYSTEM). Edges: applicable escalation modules with prerequisites and success probability. |
| 2 | Path Computation | Compute all viable paths from current privilege to target privilege using graph traversal (BFS/DFS/Dijkstra). |
| 3 | Path Visualization | ASCII and optional HTML visualization of attack graph. Show current position, available paths, and recommended path. |
| 4 | Graph Persistence | Save/load attack graphs to database. Update graph as new information is discovered. |

#### Acceptance Criteria
- [x] Graph correctly represents all applicable escalation modules as edges
- [x] Path computation finds shortest and optimal paths
- [x] Graph updates when new recon data is added
- [x] Visualization clearly shows current state and available paths
- [x] Graph persists across sessions

---

### M5.2 -- Path Ranking

**Target:** Week 3-5 of Phase 5
**Owner:** TBD

#### Description
Implement a composite scoring algorithm that ranks privilege escalation paths by reliability, OPSEC cost, speed, and target impact.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Scoring Engine | Composite score per path: `reliability * opsec_weight - detection_risk + speed_bonus`. Weights configurable. |
| 2 | Reliability Scores | Per-module reliability rating based on OS version, patch level, environmental factors. Updated from community data. |
| 3 | OPSEC Cost Model | Per-module OPSEC cost: disk writes, network noise, event log entries, process creation. |
| 4 | Path Recommender | Recommend top-N paths ranked by composite score. Explain trade-offs to operator. |

#### Acceptance Criteria
- [x] Scoring produces consistent, sensible rankings
- [x] OPSEC-prioritized ranking differs from speed-prioritized ranking
- [x] Path recommender explains why each path is ranked as it is
- [x] Scoring weights are configurable per engagement

---

### M5.3 -- Smart Fallback

**Target:** Week 4-6 of Phase 5
**Owner:** TBD

#### Description
Implement automatic fallback chain execution. When a technique fails, the engine automatically tries the next-best alternative without operator intervention.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Fallback Chain Builder | Given ranked paths, construct ordered fallback chain of modules. |
| 2 | Chain Executor | Execute modules in chain order. On failure, log result, move to next. On success, stop and report. |
| 3 | Failure Analysis | Analyze why each technique failed: auth error, access denied, AV blocked, not vulnerable. Inform subsequent technique selection. |
| 4 | Chain Reporting | Report chain execution results: attempted techniques, results, final outcome. |

#### Acceptance Criteria
- [x] Fallback chain tries alternatives on failure
- [x] Failure analysis correctly categorizes failure reasons
- [x] Chain stops on first success
- [x] Chain respects OPSEC limits (don't try noisy techniques if in ghost mode)
- [x] Full chain report available after execution

---

### M5.4 -- OPSEC Engine

**Target:** Week 5-7 of Phase 5
**Owner:** TBD

#### Description
Build a pre-flight OPSEC assessment engine that evaluates the operational security impact of any module before execution.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Pre-flight Check | Before module execution: assess target defenses, check if technique is likely detected, warn operator. |
| 2 | Defense Posture Assessment | Use Phase 2 security detection data to evaluate which defenses are active. |
| 3 | Detection Risk Scorer | Per-module detection risk score based on active defenses. E.g., mimikatz + CrowdStrike = 95% detection risk. |
| 4 | OPSEC Recommendations | Suggest OPSEC improvements: "Consider AMSI bypass before running PowerShell module." |
| 5 | Confirmation Flow | Require operator confirmation before high-OPSEC-risk operations. Configurable auto-approve threshold. |

#### Acceptance Criteria
- [x] Pre-flight check runs before every module execution
- [x] Detection risk accurately reflects target defense posture
- [x] Recommendations are actionable and specific
- [x] Confirmation blocks high-risk operations until approved
- [x] Pre-flight can be disabled for CTF/aggressive profiles

---

### M5.5 -- OPSEC Profiles

**Target:** Week 7-8 of Phase 5
**Owner:** TBD

#### Description
Implement predefined OPSEC profiles that configure framework behavior for different engagement types.

#### Deliverables

| # | Profile | Description |
|---|---------|-------------|
| 1 | `ghost` | Maximum stealth. No disk writes, no process creation, LOLBins only, minimum network traffic. Blocks high-risk modules entirely. |
| 2 | `professional` | Balanced stealth. Careful artifact management, pre-flight checks enforced, cleanup required. Default profile. |
| 3 | `aggressive` | Fast execution. Minimal OPSEC checks, all modules available, operator assumes risk. |
| 4 | `ctf` | No restrictions. No pre-flight checks, no cleanup, no OPSEC warnings. For CTF/lab environments. |
| 5 | Custom Profiles | Allow operators to define custom profiles with granular control over each OPSEC parameter. |

#### Acceptance Criteria
- [x] Each profile correctly restricts/allows modules based on OPSEC rating
- [x] Profile switching updates all OPSEC checks immediately
- [x] Custom profiles can be saved and loaded
- [x] Profile is displayed in console prompt
- [x] Ghost profile blocks all high-risk modules

---

### M5.6 -- Artifact Tracking

**Target:** Week 8-10 of Phase 5
**Owner:** TBD

#### Description
Track every artifact (file, registry key, service, scheduled task) created or modified during an operation. Provide automated cleanup.

#### Deliverables

| # | Deliverable | Description |
|---|-------------|-------------|
| 1 | Artifact Registry | Database of all artifacts: type, path, host, session, module, created_at, cleaned_at. |
| 2 | Auto-Registration | Modules automatically register artifacts via base class helpers. |
| 3 | Cleanup Engine | `cleanup` command: iterate all artifacts and remove/restore. Per-host or global. |
| 4 | Cleanup Verification | Verify each artifact was successfully removed. Report failures. |
| 5 | Artifact Report | Generate report of all artifacts for engagement documentation. |

#### Acceptance Criteria
- [x] Every module-created artifact is registered automatically
- [x] Cleanup command removes all registered artifacts
- [x] Failed cleanups are reported with details
- [x] Artifact report lists all artifacts with timestamps
- [x] Artifacts are tracked per-workspace

---

## Dependencies

### New Python Packages (Phase 5)

| Package | Version | Purpose |
|---------|---------|---------|
| `networkx` | >=3.2 | Attack graph computation |

---

## Risk Assessment

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|------------|
| Attack graph doesn't scale for large networks | Medium | Medium | Limit graph to per-host initially, optimize later |
| Scoring algorithm produces poor rankings | Medium | High | Extensive testing with real engagement data |
| Smart fallback causes unintended escalation | Low | High | OPSEC profile enforcement, confirmation flow |
| Artifact cleanup misses items | Medium | High | Verification step, manual audit option |

---

## Definition of Done (Phase 5)

- [x] All 6 milestones pass acceptance criteria
- [x] Attack graph correctly models all Phase 3 escalation techniques
- [x] Path ranking produces sensible recommendations
- [x] Smart fallback successfully chains techniques
- [x] OPSEC profiles correctly restrict module availability
- [x] Artifact cleanup removes all tracked artifacts
- [x] All unit tests pass with 80%+ coverage
