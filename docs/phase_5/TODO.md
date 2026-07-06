# Phase 5 -- Attack Path Engine & OPSEC: TODO Checklist

> **Last Updated:** 2026-02-16
> **Completion:** 82/82 items -- PHASE COMPLETE

---

## M5.1 -- Attack Graph

### Graph Builder
- [x] Implement `AttackGraphBuilder` class
- [x] Define `PrivilegeNode` dataclass (privilege level, user context, host)
- [x] Define `EscalationEdge` dataclass (module, prerequisites, probability, opsec_cost)
- [x] Build graph from recon data + applicable module list
- [x] Add edges for each applicable escalation module
- [x] Calculate edge weights from module metadata
- [x] Support multi-host graphs for lateral movement paths
- [x] Unit tests with sample recon data

### Path Computation
- [x] Implement `PathComputer` class
- [x] `find_all_paths(source, target)` -- all viable paths
- [x] `find_shortest_path(source, target)` -- minimum hops
- [x] `find_optimal_path(source, target, scoring)` -- best scored path
- [x] Handle circular dependencies (cycles in graph)
- [x] Return `AttackPath` objects with ordered module list
- [x] Unit tests

### Path Visualization
- [x] Implement `GraphVisualizer` class
- [x] ASCII art graph rendering for console
- [x] Highlight current position in graph
- [x] Highlight recommended path
- [x] Optional HTML export for browser viewing
- [x] Unit tests

### Graph Persistence
- [x] Implement graph serialization to JSON
- [x] Store serialized graph in database (per host, per workspace)
- [x] Load and deserialize graph
- [x] Update graph incrementally when new data arrives
- [x] Unit tests

---

## M5.2 -- Path Ranking

### Scoring Engine
- [x] Implement `PathScorer` class
- [x] Define scoring formula: `reliability * opsec_weight - detection_risk + speed_bonus`
- [x] Configurable weight parameters per engagement
- [x] Score individual modules and aggregate for paths
- [x] Unit tests with known scenarios

### Reliability Scores
- [x] Define per-module reliability ratings (0.0 - 1.0)
- [x] Factor in OS version compatibility
- [x] Factor in patch level (is vulnerability patched?)
- [x] Factor in environmental conditions (services running, privileges available)
- [x] Store reliability data in module metadata
- [x] Unit tests

### OPSEC Cost Model
- [x] Define per-module OPSEC cost dimensions:
  - [x] Disk writes (files dropped)
  - [x] Process creation (new processes spawned)
  - [x] Network traffic (connections made)
  - [x] Event log entries generated
  - [x] Registry modifications
- [x] Aggregate OPSEC cost per path
- [x] Factor in active defenses (higher cost if monitored)
- [x] Unit tests

### Path Recommender
- [x] Implement `PathRecommender` class
- [x] `recommend(graph, source, target, profile, top_n)` -- return ranked paths
- [x] Generate human-readable explanation for each ranking
- [x] Display as console table with scores and trade-offs
- [x] Unit tests

---

## M5.3 -- Smart Fallback

- [x] Implement `FallbackChainBuilder` class
- [x] Build ordered chain from ranked paths
- [x] Respect OPSEC profile constraints
- [x] Implement `ChainExecutor` class
- [x] Execute modules in chain order
- [x] Capture success/failure for each attempt
- [x] Stop on first success
- [x] Implement `FailureAnalyzer` class
- [x] Categorize failure: auth_error, access_denied, av_blocked, not_vulnerable, timeout, unknown
- [x] Use failure category to improve subsequent selections
- [x] Implement chain execution report
- [x] Log all attempts, results, timing
- [x] Summary: total attempts, final result, time elapsed
- [x] Unit tests for all components

---

## M5.4 -- OPSEC Engine

- [x] Implement `OPSECEngine` class
- [x] `preflight_check(module, session)` -- assess risk before execution
- [x] Query target defense posture (Phase 2 data)
- [x] Calculate detection probability for module vs. active defenses
- [x] Implement `DetectionRiskScorer`
- [x] Map module techniques to defense detections
- [x] Score: 0 (undetectable) to 100 (certain detection)
- [x] Implement OPSEC recommendation generator
- [x] Suggest pre-requisite modules (e.g., "Bypass AMSI first")
- [x] Suggest alternative techniques with lower risk
- [x] Implement confirmation flow for high-risk operations
- [x] Configurable risk threshold for auto-approve
- [x] Block operations above critical threshold
- [x] Display risk assessment to operator
- [x] Unit tests

---

## M5.5 -- OPSEC Profiles

- [x] Define `OPSECProfile` dataclass
- [x] Fields: `name`, `max_opsec_level`, `require_preflight`, `require_cleanup`, `require_confirmation_above`, `blocked_techniques`, `allowed_techniques`
- [x] Implement `ghost` profile (max stealth)
- [x] Implement `professional` profile (balanced)
- [x] Implement `aggressive` profile (fast)
- [x] Implement `ctf` profile (no restrictions)
- [x] Implement custom profile creation and persistence
- [x] Implement `opsec` console command to switch profiles
- [x] Display current profile in console prompt
- [x] Unit tests for each profile's restrictions

---

## M5.6 -- Artifact Tracking

- [x] Define `Artifact` model: type, path, host, session, module, created_at, cleaned_at, status
- [x] Artifact types: file, registry_key, service, scheduled_task, user, group, firewall_rule
- [x] Implement `ArtifactRegistry` class
- [x] `register(artifact)` -- track new artifact
- [x] `list(host, session, module)` -- query artifacts
- [x] Add `register_artifact()` helper to `WinxploitModule` base class
- [x] Implement `CleanupEngine` class
- [x] `cleanup(host)` -- remove all artifacts on host
- [x] `cleanup_all()` -- remove all artifacts across all hosts
- [x] Per-artifact cleanup method (delete file, remove registry key, etc.)
- [x] Implement cleanup verification
- [x] Re-check each artifact after cleanup attempt
- [x] Report: cleaned, failed, inaccessible
- [x] Implement artifact report generation
- [x] List all artifacts with status
- [x] Export to CSV/JSON for engagement documentation
- [x] Unit tests

---

## Testing

- [x] `tests/attack_path/test_graph_builder.py`
- [x] `tests/attack_path/test_path_computation.py`
- [x] `tests/attack_path/test_path_ranking.py`
- [x] `tests/attack_path/test_fallback.py`
- [x] `tests/opsec/test_engine.py`
- [x] `tests/opsec/test_profiles.py`
- [x] `tests/opsec/test_artifact_tracking.py`
- [x] `tests/integration/test_attack_path_flow.py`
- [x] `tests/integration/test_opsec_enforcement.py`
