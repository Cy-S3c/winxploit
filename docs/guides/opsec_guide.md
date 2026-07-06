# OPSEC Guide

This guide explains how Winxploit's OPSEC (Operational Security) engine works,
how to choose and configure profiles, and best practices for minimizing
detection during authorized engagements.

---

## Table of Contents

1. [Understanding OPSEC in Winxploit](#understanding-opsec-in-winxploit)
2. [OPSEC Profiles](#opsec-profiles)
3. [Detection Risk Scoring](#detection-risk-scoring)
4. [Artifact Tracking and Cleanup](#artifact-tracking-and-cleanup)
5. [Best Practices](#best-practices)

---

## Understanding OPSEC in Winxploit

Every module in Winxploit has an OPSEC rating that describes its noise level
on the target system. The OPSEC engine sits between the operator and module
execution, evaluating risk and enforcing policy.

The engine considers:

- **Module OPSEC rating** -- intrinsic noise level of the technique
- **Active OPSEC profile** -- operator-selected policy
- **Target defenses** -- detected security products (EDR, AV, SIEM)
- **Artifact count** -- cumulative forensic footprint on the target
- **Technique restrictions** -- MITRE ATT&CK technique allow/block lists

When a module is about to execute, the engine:

1. Checks the module's OPSEC rating against the profile's maximum
2. Checks if the module or its techniques are blocked by the profile
3. Computes a composite risk score
4. Compares the score against auto-approve and block thresholds
5. Either auto-approves, requests confirmation, or blocks execution

---

## OPSEC Profiles

### GHOST

Maximum stealth. Designed for environments where detection means engagement
failure.

| Setting                     | Value                                  |
|-----------------------------|----------------------------------------|
| Max OPSEC level             | LOW                                    |
| Require preflight checks    | Yes                                    |
| Require cleanup             | Yes                                    |
| Auto-approve threshold      | 20                                     |
| Block threshold             | 60                                     |
| Max artifacts per module    | 2                                      |
| Log all operations          | Yes                                    |
| Confirm for loud modules    | Yes                                    |

**Blocked techniques:**

- T1003.001 -- LSASS Memory
- T1003.002 -- SAM
- T1003.003 -- NTDS
- T1003.004 -- LSA Secrets
- T1003.006 -- DCSync
- T1059.001 -- PowerShell
- T1059.003 -- Windows Command Shell (direct)
- T1055 -- Process Injection
- T1055.001 -- DLL Injection
- T1055.012 -- Process Hollowing
- T1562.001 -- Disable or Modify Tools
- T1070.001 -- Clear Event Logs
- T1569.002 -- Service Execution

**Use cases:** Red team engagements with strict stealth requirements, mature
SOC environments, long-duration engagements where persistence of access is
prioritized over speed.

### PROFESSIONAL

Standard red-team engagement profile. Balances capability with operational
security.

| Setting                     | Value                                  |
|-----------------------------|----------------------------------------|
| Max OPSEC level             | HIGH                                   |
| Require preflight checks    | Yes                                    |
| Require cleanup             | Yes                                    |
| Auto-approve threshold      | 50                                     |
| Block threshold             | 90                                     |
| Max artifacts per module    | 5                                      |
| Log all operations          | Yes                                    |
| Confirm for loud modules    | Yes                                    |

**No blocked techniques.** All techniques are available up to HIGH OPSEC
rating. LOUD modules require explicit confirmation.

**Use cases:** Standard penetration tests, red team assessments, compliance
testing where detection is undesirable but not catastrophic.

### AGGRESSIVE

Assumed-breach or purple-team profile. Speed and coverage prioritized over
stealth.

| Setting                     | Value                                  |
|-----------------------------|----------------------------------------|
| Max OPSEC level             | LOUD                                   |
| Require preflight checks    | No                                     |
| Require cleanup             | No                                     |
| Auto-approve threshold      | 80                                     |
| Block threshold             | 99                                     |
| Max artifacts per module    | Unlimited                              |
| Log all operations          | No                                     |
| Confirm for loud modules    | No                                     |

**No blocked techniques.** Nearly everything is auto-approved. Only extreme
risk scores trigger a block.

**Use cases:** Purple team exercises, assumed-breach scenarios, time-limited
assessments, environments where the blue team is actively monitoring and
expects activity.

### CTF

Lab and capture-the-flag profile. Nothing is blocked. No confirmations. No
restrictions.

| Setting                     | Value                                  |
|-----------------------------|----------------------------------------|
| Max OPSEC level             | LOUD                                   |
| Require preflight checks    | No                                     |
| Require cleanup             | No                                     |
| Auto-approve threshold      | 100                                    |
| Block threshold             | 100                                    |
| Max artifacts per module    | Unlimited                              |
| Log all operations          | No                                     |
| Confirm for loud modules    | No                                     |

**Use cases:** Hack The Box, TryHackMe, OSCP labs, internal training
environments, CTF competitions.

### Setting the Active Profile

From the console:

```
set profile GHOST
set profile PROFESSIONAL
set profile AGGRESSIVE
set profile CTF
```

### Creating Custom Profiles

```python
from winxploit.opsec.profiles.base import ProfileManager

manager = ProfileManager()

# Create a custom profile based on GHOST with relaxed artifact limits
custom = manager.create_custom(
    "INTERNAL_AUDIT",
    base="GHOST",
    max_artifacts=5,
    auto_approve_threshold=30,
    description="Internal audit -- moderate stealth with more flexibility",
)

# Save to YAML
manager.save_profile(custom, "~/.winxploit/profiles/internal_audit.yaml")

# Load a saved profile
loaded = manager.load_profile("~/.winxploit/profiles/internal_audit.yaml")
```

### Viewing Profile Details

From the console, the OPSEC profile info displays all settings, including
blocked techniques, thresholds, and restrictions in a formatted summary.

---

## Detection Risk Scoring

The OPSEC engine computes a risk score (0-100) for each module execution
attempt. The score considers:

### Factors

| Factor                      | Weight | Description                         |
|-----------------------------|--------|-------------------------------------|
| Module OPSEC rating         | 30%    | Intrinsic noise level               |
| Target security products    | 25%    | Detected EDR, AV, SIEM presence    |
| Cumulative artifact count   | 15%    | Total artifacts on target           |
| Technique detection history | 15%    | Known detection rates for technique |
| Time of day                 | 5%     | Business hours increase risk        |
| Recent activity density     | 10%    | Burst activity increases risk       |

### Score Interpretation

| Score Range | Interpretation                                      |
|-------------|-----------------------------------------------------|
| 0-20        | Very low risk -- safe for stealth operations        |
| 20-50       | Low to moderate risk -- standard operations         |
| 50-75       | Elevated risk -- caution advised                    |
| 75-90       | High risk -- significant detection probability      |
| 90-100      | Critical risk -- near-certain detection             |

### Profile Thresholds

The auto-approve and block thresholds determine how the score maps to action:

- **Below auto-approve** -- module executes without confirmation
- **Between thresholds** -- operator prompted for confirmation
- **At or above block** -- execution is denied with explanation

---

## Artifact Tracking and Cleanup

### What Are Artifacts?

Artifacts are forensic traces left on target systems during module execution:

| Type              | Examples                                       |
|-------------------|------------------------------------------------|
| Files             | Uploaded binaries, dropped payloads            |
| Services          | Created or modified Windows services           |
| Registry keys     | Modified registry values for persistence       |
| Scheduled tasks   | Created scheduled tasks                        |
| User accounts     | Created local or domain accounts               |
| Firewall rules    | Added firewall exceptions                      |
| WMI subscriptions | Created WMI event subscriptions                |
| Named pipes       | Created named pipes for communication          |

### Artifact Lifecycle

```
CREATED (module.run())
    |
    v
PENDING (tracked by artifact registry)
    |
    v
CLEANED (cleanup successful)
    or
FAILED (cleanup attempted but failed)
    or
SKIPPED (cleanup not attempted)
```

### Viewing Artifacts

```
show artifacts
```

### Cleanup Operations

Modules that set `cleanup_supported = True` can revert their artifacts.
Each artifact records a `cleanup_command` that the cleanup engine can execute.

When using the GHOST or PROFESSIONAL profiles, cleanup is mandatory. The
framework will remind you to run cleanup before closing sessions.

### Artifact Reporting

The artifact report shows:

- All artifacts created during the engagement
- Their current cleanup status (pending, cleaned, failed, skipped)
- Cleanup commands that can be re-run manually if automated cleanup fails
- Artifacts grouped by host and session

---

## Best Practices

### General Guidance

1. **Start with reconnaissance.** Understand the target environment before
   executing high-risk modules. Use `recon/defense` to identify security
   products before choosing techniques.

2. **Match your profile to the engagement.** If stealth is critical, use
   GHOST. If time is limited and detection is acceptable, use AGGRESSIVE.
   Never use CTF profile on a real engagement.

3. **Check before you run.** Always use `check` to verify a module is
   applicable before running it. This avoids unnecessary noise from
   failed exploitation attempts.

4. **Track your artifacts.** Review the artifact registry regularly. Know
   what you have left on target systems and clean up before disengaging.

5. **Use evasion chains.** Many modules declare an `evasion_chain` --
   a list of evasion modules to run beforehand (e.g., AMSI bypass before
   PowerShell execution). Follow these recommendations.

### Stealth Techniques

- Prefer read-only operations (WMI queries, registry reads) over writes
- Avoid touching LSASS when GHOST profile is active
- Use token manipulation over process injection when possible
- Prefer existing tools on the target (LOLBins) over uploaded binaries
- Time operations outside business hours when feasible
- Monitor the risk score and adjust technique selection accordingly

### Engagement Hygiene

- Create a dedicated workspace per engagement
- Enable operation logging (`log_all_operations: true`)
- Export artifacts and cleanup status for the engagement report
- Verify cleanup by re-checking artifact paths after cleanup runs
- Archive the workspace database after engagement completion

### Profile Selection Decision Tree

```
Is this a lab/CTF?
  Yes -> CTF profile
  No  -> Continue

Is stealth critical to the engagement objectives?
  Yes -> GHOST profile
  No  -> Continue

Is the blue team actively monitoring and expecting activity?
  Yes -> AGGRESSIVE profile
  No  -> PROFESSIONAL profile
```

---

## Further Reading

- [User Guide](user_guide.md) -- General framework usage
- [Module Development Guide](module_dev_guide.md) -- Writing OPSEC-aware modules
- [Architecture](architecture.md) -- OPSEC engine internals
