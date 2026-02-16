# Module Development Guide

This guide covers everything you need to write, test, and publish custom
Winxploit modules. Modules are the fundamental unit of functionality in the
framework -- every reconnaissance check, privilege escalation, credential
harvest, and lateral movement technique is implemented as a module.

---

## Table of Contents

1. [Module Architecture](#module-architecture)
2. [BaseModule Reference](#basemodule-reference)
3. [Module Lifecycle](#module-lifecycle)
4. [Options System](#options-system)
5. [Module Results](#module-results)
6. [Check Results](#check-results)
7. [Artifacts](#artifacts)
8. [Credentials](#credentials)
9. [Event Emission](#event-emission)
10. [OPSEC Ratings](#opsec-ratings)
11. [Module Categories](#module-categories)
12. [Complete Example](#complete-example)
13. [Testing Modules](#testing-modules)
14. [Publishing as a Plugin](#publishing-as-a-plugin)

---

## Module Architecture

Every module in Winxploit inherits from `BaseModule`, an abstract base class
defined in `winxploit.core.module_base`. A module is a self-contained unit
that declares its metadata, registers configurable options, and implements
three lifecycle methods: `check()`, `run()`, and `cleanup()`.

```
BaseModule (ABC)
 |
 +-- Metadata attributes (name, description, authors, opsec_rating, ...)
 +-- Options registry (dict[str, ModuleOption])
 +-- check(session) -> CheckResult
 +-- run(session) -> ModuleResult
 +-- cleanup(session) -> bool
```

### File Placement

Modules are organized by category under `src/winxploit/modules/`:

```
src/winxploit/modules/
  recon/           # Reconnaissance
  escalation/      # Privilege escalation
  credential/      # Credential harvesting
  lateral/         # Lateral movement
  evasion/         # Defense evasion
  persistence/     # Persistence mechanisms
  ad/              # Active Directory attacks
  auxiliary/       # Utilities (hash cracking, etc.)
```

Place your module file in the appropriate category directory. Use `snake_case`
for filenames.

---

## BaseModule Reference

### Class Attributes (Metadata)

Every module must set the following class-level attributes:

| Attribute             | Type          | Required | Description                            |
|-----------------------|---------------|----------|----------------------------------------|
| `name`                | `str`         | Yes      | Module path (e.g. `escalation/potato/godpotato`) |
| `description`         | `str`         | Yes      | One-line description                   |
| `authors`             | `list[str]`   | No       | Authors / contributors                 |
| `references`          | `list[str]`   | No       | URLs to advisories, papers, tools      |
| `mitre_attack`        | `list[str]`   | No       | MITRE ATT&CK technique IDs            |
| `target_os`           | `list[str]`   | No       | Target OS versions (empty = any)       |
| `required_privileges` | `list[str]`   | No       | Token privileges needed                |
| `required_access`     | `str`         | No       | Access type (see `RequiredAccess`)     |
| `opsec_rating`        | `str`         | No       | Noise level (see `OpsecRating`)        |
| `opsec_artifacts`     | `list[str]`   | No       | Human-readable artifact descriptions   |
| `reliability`         | `str`         | No       | Maturity (`stable`, `experimental`, `deprecated`) |
| `cleanup_supported`   | `bool`        | No       | Whether `cleanup()` is implemented     |
| `evasion_chain`       | `list[str]`   | No       | Suggested evasion modules to run first |

### RequiredAccess Enum

```python
class RequiredAccess(StrEnum):
    LOCAL_SHELL = "local_shell"
    REMOTE_SMB = "remote_smb"
    REMOTE_WINRM = "remote_winrm"
    REMOTE_WMI = "remote_wmi"
    REMOTE_DCOM = "remote_dcom"
    REMOTE_MSSQL = "remote_mssql"
    REMOTE_SSH = "remote_ssh"
    REMOTE_RDP = "remote_rdp"
    AGENT = "agent"
    NONE = "none"
```

### OpsecRating Enum

```python
class OpsecRating(StrEnum):
    STEALTH = "stealth"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    LOUD = "loud"
```

### Reliability Enum

```python
class Reliability(StrEnum):
    STABLE = "stable"
    EXPERIMENTAL = "experimental"
    DEPRECATED = "deprecated"
```

---

## Module Lifecycle

### check(session) -> CheckResult

The `check()` method probes the target to determine if the exploit or technique
is applicable. It **must not** make any persistent changes on the target.

```python
async def check(self, session: SessionProtocol) -> CheckResult:
    result = await session.execute("whoami /priv")
    if "SeImpersonatePrivilege" in result.stdout:
        return CheckResult.likely_vulnerable(
            confidence=0.95,
            details="SeImpersonatePrivilege is enabled"
        )
    return CheckResult.not_vulnerable("SeImpersonatePrivilege not found")
```

### run(session) -> ModuleResult

The `run()` method executes the module's primary action. It returns a
`ModuleResult` containing output, structured data, credentials, sessions,
artifacts, and MITRE technique mappings.

```python
async def run(self, session: SessionProtocol) -> ModuleResult:
    self.ensure_valid()  # Validate options before executing

    command = self.get_option("COMMAND")
    result = await session.execute(command)

    if result.return_code == 0:
        return ModuleResult.ok(
            output=result.stdout,
            structured_data={"exit_code": 0},
            mitre_techniques_used=["T1068"],
        )
    return ModuleResult.failure(
        error=f"Command failed: {result.stderr}",
        output=result.output,
    )
```

### cleanup(session) -> bool

The `cleanup()` method removes artifacts created during `run()`. The default
implementation returns `False`. Modules that set `cleanup_supported = True`
must override this.

```python
async def cleanup(self, session: SessionProtocol) -> bool:
    # Remove the uploaded binary
    result = await session.execute(
        f"del /f C:\\Windows\\Temp\\{self._uploaded_file}"
    )
    return result.return_code == 0
```

---

## Options System

### Registering Options

Override `_register_options()` to define module-specific configuration:

```python
def _register_options(self) -> None:
    self.register_option(
        name="RHOST",
        description="Target host IP address",
        option_type=OptionType.ADDRESS,
        required=True,
    )
    self.register_option(
        name="RPORT",
        description="Target port",
        option_type=OptionType.PORT,
        required=False,
        default=445,
    )
    self.register_option(
        name="COMMAND",
        description="Command to execute as SYSTEM",
        option_type=OptionType.STRING,
        required=True,
        default="whoami /all",
    )
    self.register_option(
        name="TECHNIQUE",
        description="Escalation technique to use",
        option_type=OptionType.ENUM,
        required=True,
        default="auto",
        choices=["auto", "token", "pipe", "rpc"],
    )
    self.register_option(
        name="VERBOSE",
        description="Enable verbose output",
        option_type=OptionType.BOOLEAN,
        required=False,
        default=False,
    )
```

### OptionType Enum

| Type      | Validation                                        |
|-----------|---------------------------------------------------|
| `STRING`  | Any string value                                  |
| `INTEGER` | Must parse as an integer                          |
| `FLOAT`   | Must parse as a float                             |
| `BOOLEAN` | true/false/yes/no/1/0                             |
| `PORT`    | Integer between 1 and 65535                       |
| `ADDRESS` | IP address or hostname                            |
| `PATH`    | Filesystem path                                   |
| `ENUM`    | Must be one of the specified `choices`            |

### Reading Options

```python
# In check() or run():
host = self.get_option("RHOST")      # Returns coerced value
port = self.get_option("RPORT")      # Returns int for PORT type
verbose = self.get_option("VERBOSE") # Returns bool for BOOLEAN type
```

### Validation

Call `self.ensure_valid()` at the start of `run()` to validate all required
options are set and have valid values. This raises `ModuleValidationError` if
any option fails validation.

```python
async def run(self, session):
    self.ensure_valid()  # Raises if options are invalid
    # ... proceed with execution
```

You can also call `self.validate_options()` to get a list of error strings
without raising an exception.

---

## Module Results

### ModuleResult

The `ModuleResult` dataclass is the comprehensive return type from `run()`.

#### Fields

| Field                    | Type                    | Description                     |
|--------------------------|-------------------------|---------------------------------|
| `success`                | `bool`                  | Overall success flag            |
| `output`                 | `str`                   | Human-readable textual output   |
| `structured_data`        | `dict[str, Any]`        | Machine-readable data           |
| `credentials_found`      | `list[CredentialInfo]`  | Harvested credentials           |
| `sessions_opened`        | `list[SessionInfo]`     | New sessions opened             |
| `artifacts_created`      | `list[Artifact]`        | Forensic artifacts created      |
| `mitre_techniques_used`  | `list[str]`             | MITRE ATT&CK technique IDs     |
| `next_recommended`       | `list[str]`             | Modules to run next             |
| `start_time`             | `datetime`              | Execution start (UTC)           |
| `end_time`               | `datetime`              | Execution end (UTC)             |
| `error`                  | `str`                   | Error message (on failure)      |

#### Factory Methods

```python
# Successful result
ModuleResult.ok(
    output="Privilege escalation successful",
    structured_data={"new_user": "SYSTEM"},
    credentials_found=[...],
    artifacts_created=[...],
    mitre_techniques_used=["T1068"],
    next_recommended=["credential/lsass/secretsdump"],
)

# Failed result
ModuleResult.failure(
    error="SeImpersonatePrivilege not available",
    output="Checked target -- privilege not enabled",
)
```

---

## Check Results

### CheckResult

The `CheckResult` dataclass is returned by `check()`.

| Field          | Type          | Description                           |
|----------------|---------------|---------------------------------------|
| `vulnerable`   | `bool`        | Whether the target appears exploitable|
| `confidence`   | `float`       | 0.0 (guess) to 1.0 (confirmed)       |
| `details`      | `str`         | Free-form explanation                 |
| `requirements` | `list[str]`   | Unmet requirements, if any            |

#### Factory Methods

```python
# Target is vulnerable
CheckResult.likely_vulnerable(
    confidence=0.90,
    details="SeImpersonatePrivilege enabled, Windows Server 2019"
)

# Target is not vulnerable
CheckResult.not_vulnerable(
    details="Required privilege not found"
)

# Manual construction
CheckResult(
    vulnerable=True,
    confidence=0.75,
    details="Service is writable but ACL check inconclusive",
    requirements=["SeRestorePrivilege"],
)
```

---

## Artifacts

### Artifact Dataclass

Modules must track forensic artifacts they create on target systems. The OPSEC
engine uses this information for risk scoring and cleanup.

```python
from winxploit.core.module_result import Artifact, ArtifactType, ArtifactAction

artifact = Artifact(
    artifact_type=ArtifactType.FILE,
    path="C:\\Windows\\Temp\\payload.exe",
    action=ArtifactAction.UPLOADED,
    cleanup_command="del /f C:\\Windows\\Temp\\payload.exe",
    description="Potato exploit binary",
)
```

### ArtifactType Enum

| Type                | Description                          |
|---------------------|--------------------------------------|
| `FILE`              | File created or modified             |
| `SERVICE`           | Windows service created or modified  |
| `REGISTRY`          | Registry key created or modified     |
| `SCHEDULED_TASK`    | Scheduled task created               |
| `USER`              | User account created                 |
| `FIREWALL_RULE`     | Firewall rule added                  |
| `WMI_SUBSCRIPTION`  | WMI event subscription created       |
| `NAMED_PIPE`        | Named pipe created                   |

### ArtifactAction Enum

| Action     | Description                    |
|------------|--------------------------------|
| `CREATED`  | New artifact created           |
| `MODIFIED` | Existing artifact modified     |
| `UPLOADED` | File uploaded to target        |
| `DELETED`  | Artifact deleted               |

### Including Artifacts in Results

```python
return ModuleResult.ok(
    output="Exploit successful",
    artifacts_created=[
        Artifact(
            artifact_type=ArtifactType.FILE,
            path="C:\\Windows\\Temp\\exploit.exe",
            action=ArtifactAction.UPLOADED,
            cleanup_command="del /f C:\\Windows\\Temp\\exploit.exe",
        ),
        Artifact(
            artifact_type=ArtifactType.SERVICE,
            path="WinxploitSvc",
            action=ArtifactAction.CREATED,
            cleanup_command="sc delete WinxploitSvc",
        ),
    ],
)
```

---

## Credentials

When a module discovers credentials, include them in the result using
`CredentialInfo`:

```python
from winxploit.core.module_result import CredentialInfo

return ModuleResult.ok(
    output="Credentials harvested from LSASS",
    credentials_found=[
        CredentialInfo(
            cred_type="plaintext",
            domain="ACME",
            username="administrator",
            value="P@ssw0rd!",
            source="lsass/secretsdump",
        ),
        CredentialInfo(
            cred_type="ntlm_hash",
            domain="ACME",
            username="svc_sql",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
            source="lsass/secretsdump",
        ),
    ],
)
```

The framework automatically stores these in the credential store with full
provenance (source module, session, host, timestamp).

---

## Event Emission

Modules can emit events through the global `EventBus` for real-time
notifications and cross-component communication.

### Well-Known Events

| Event Name              | Description                          |
|-------------------------|--------------------------------------|
| `module.started`        | Module execution began               |
| `module.completed`      | Module execution finished            |
| `module.failed`         | Module execution failed              |
| `credential.found`      | New credential discovered            |
| `session.opened`        | New session established              |
| `session.closed`        | Session closed                       |
| `artifact.created`      | Forensic artifact created on target  |
| `host.discovered`       | New host discovered                  |
| `service.discovered`    | New service discovered               |
| `opsec.warning`         | OPSEC threshold exceeded             |

### Emitting Events from a Module

If you have access to the event bus (passed via the module context or
dependency injection), you can publish events:

```python
from winxploit.core.event_bus import EventBus

# Assuming event_bus is available in the execution context
await event_bus.publish(
    "credential.found",
    data={
        "domain": "ACME",
        "username": "admin",
        "type": "ntlm_hash",
        "module": self.name,
    },
    source=self.name,
)
```

### Subscribing to Events

```python
async def on_credential(event):
    print(f"Credential found: {event.data}")

event_bus.subscribe("credential.found", on_credential)

# Wildcard subscriptions
event_bus.subscribe("module.*", handle_module_event)
event_bus.subscribe("*", log_everything)
```

---

## OPSEC Ratings

Every module declares an `opsec_rating` that describes how noisy it is on the
target system. The OPSEC engine uses this to enforce profile restrictions.

| Rating     | Description                                         |
|------------|-----------------------------------------------------|
| `STEALTH`  | Read-only operations, no artifacts, minimal logging  |
| `LOW`      | Minor footprint, easily cleaned up                  |
| `MEDIUM`   | Moderate footprint, may trigger basic monitoring     |
| `HIGH`     | Significant footprint, likely to trigger EDR/SIEM    |
| `LOUD`     | Maximum noise, likely to trigger immediate alerts    |

### Choosing the Right Rating

- **STEALTH**: Registry reads, WMI queries, SMB share enumeration
- **LOW**: File reads, non-invasive enumeration, whoami checks
- **MEDIUM**: File uploads, service queries, process listing
- **HIGH**: Process injection, service creation, credential dumping
- **LOUD**: LSASS memory access, kernel exploits, event log clearing

---

## Module Categories

| Category    | Path Prefix      | Typical Use                              |
|-------------|------------------|------------------------------------------|
| `recon`     | `recon/`         | System profiling, enumeration            |
| `escalation`| `escalation/`   | Local privilege escalation               |
| `credential`| `credential/`   | Credential harvesting and extraction     |
| `lateral`   | `lateral/`       | Lateral movement to other hosts          |
| `evasion`   | `evasion/`       | Defense evasion (AMSI, ETW, Defender)    |
| `persistence`| `persistence/`  | Persistence mechanisms                   |
| `ad`        | `ad/`            | Active Directory attacks (ADCS, Kerberos)|
| `auxiliary`  | `auxiliary/`     | Utilities (hash cracking, wordlists)     |

---

## Complete Example

Here is a complete module that exploits an unquoted service path:

```python
"""
winxploit.modules.escalation.service.unquoted_example
=====================================================

Example module demonstrating the full module development pattern.
"""

from winxploit.core.module_base import (
    BaseModule,
    OpsecRating,
    OptionType,
    Reliability,
    RequiredAccess,
    SessionProtocol,
)
from winxploit.core.module_result import (
    Artifact,
    ArtifactAction,
    ArtifactType,
    CheckResult,
    ModuleResult,
)


class UnquotedServicePath(BaseModule):
    """Exploit unquoted service paths for privilege escalation."""

    # -- Metadata --------------------------------------------------------

    name = "escalation/service/unquoted_example"
    description = "Exploit unquoted service path for local privilege escalation"
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1574/009/",
    ]
    mitre_attack = ["T1574.009"]
    target_os = ["Windows 7+", "Windows Server 2008+"]
    required_privileges = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.MEDIUM
    opsec_artifacts = ["Binary dropped in writable path segment"]
    reliability = Reliability.STABLE
    cleanup_supported = True
    evasion_chain = ["evasion/amsi", "evasion/defender"]

    def __init__(self) -> None:
        super().__init__()
        self._drop_path: str = ""

    # -- Options ---------------------------------------------------------

    def _register_options(self) -> None:
        self.register_option(
            name="SERVICE_NAME",
            description="Name of the vulnerable service",
            option_type=OptionType.STRING,
            required=True,
        )
        self.register_option(
            name="COMMAND",
            description="Command to execute as SYSTEM",
            option_type=OptionType.STRING,
            required=True,
            default="whoami /all",
        )
        self.register_option(
            name="PAYLOAD_PATH",
            description="Local path to the payload binary",
            option_type=OptionType.PATH,
            required=False,
        )

    # -- Lifecycle -------------------------------------------------------

    async def check(self, session: SessionProtocol) -> CheckResult:
        service = self.get_option("SERVICE_NAME")
        result = await session.execute(
            f'sc qc "{service}" | findstr "BINARY_PATH_NAME"'
        )

        if result.stdout and '"' not in result.stdout:
            path = result.stdout.strip().split(":", 1)[-1].strip()
            if " " in path:
                return CheckResult.likely_vulnerable(
                    confidence=0.90,
                    details=f"Service '{service}' has unquoted path: {path}",
                )

        return CheckResult.not_vulnerable(
            details=f"Service '{service}' path is properly quoted"
        )

    async def run(self, session: SessionProtocol) -> ModuleResult:
        self.ensure_valid()

        service = self.get_option("SERVICE_NAME")
        command = self.get_option("COMMAND")

        # 1. Find the writable path segment
        # 2. Drop payload
        # 3. Restart service
        # 4. Collect output

        # (Implementation details omitted for brevity)

        self._drop_path = "C:\\Program Files\\Vuln App\\Vuln.exe"

        return ModuleResult.ok(
            output=f"Exploited unquoted path in '{service}'",
            structured_data={"service": service, "drop_path": self._drop_path},
            artifacts_created=[
                Artifact(
                    artifact_type=ArtifactType.FILE,
                    path=self._drop_path,
                    action=ArtifactAction.CREATED,
                    cleanup_command=f'del /f "{self._drop_path}"',
                    description="Payload binary in unquoted path",
                ),
            ],
            mitre_techniques_used=["T1574.009"],
            next_recommended=["credential/lsass/secretsdump"],
        )

    async def cleanup(self, session: SessionProtocol) -> bool:
        if not self._drop_path:
            return True
        result = await session.execute(f'del /f "{self._drop_path}"')
        return result.return_code == 0
```

---

## Testing Modules

### Unit Tests

Write pytest tests for your module in `tests/modules/`:

```python
# tests/modules/test_unquoted_example.py
import pytest
from unittest.mock import AsyncMock

from winxploit.modules.escalation.service.unquoted_example import (
    UnquotedServicePath,
)


@pytest.fixture
def module():
    mod = UnquotedServicePath()
    mod.set_option("SERVICE_NAME", "VulnSvc")
    mod.set_option("COMMAND", "whoami")
    return mod


@pytest.fixture
def mock_session():
    session = AsyncMock()
    session.session_id = 1
    session.host = "10.10.10.50"
    session.transport = "smb"
    session.user_context = "ACME\\user"
    session.integrity_level = "Medium"
    return session


@pytest.mark.asyncio
async def test_check_vulnerable(module, mock_session):
    mock_session.execute.return_value = AsyncMock(
        stdout="BINARY_PATH_NAME: C:\\Program Files\\Vuln App\\service.exe",
        return_code=0,
    )
    result = await module.check(mock_session)
    assert result.vulnerable is True
    assert result.confidence >= 0.9


@pytest.mark.asyncio
async def test_check_not_vulnerable(module, mock_session):
    mock_session.execute.return_value = AsyncMock(
        stdout='BINARY_PATH_NAME: "C:\\Program Files\\Safe App\\service.exe"',
        return_code=0,
    )
    result = await module.check(mock_session)
    assert result.vulnerable is False


def test_options_validation(module):
    module.set_option("SERVICE_NAME", "")
    # SERVICE_NAME is required, but set to empty -- validation depends on type
    errors = module.validate_options()
    # Test that options are properly validated
    assert isinstance(errors, list)


def test_metadata():
    mod = UnquotedServicePath()
    assert mod.name == "escalation/service/unquoted_example"
    assert mod.opsec_rating == "medium"
    assert mod.cleanup_supported is True
```

### Running Tests

```bash
# Run all tests
pytest tests/ -x

# Run module-specific tests
pytest tests/modules/ -x -v

# Run with coverage
pytest tests/ --cov=src/winxploit --cov-report=html

# Run only unit tests
pytest tests/ -m unit

# Run only integration tests
pytest tests/ -m integration
```

### Test Markers

| Marker        | Description                                    |
|---------------|------------------------------------------------|
| `unit`        | Fast, isolated unit tests                      |
| `integration` | Requires network or external services          |
| `slow`        | Tests that take more than 10 seconds           |

---

## Publishing as a Plugin

Winxploit supports external module packages via Python entry points.

### Plugin Structure

```
winxploit-custom-modules/
  pyproject.toml
  src/
    winxploit_custom/
      __init__.py
      modules/
        escalation/
          my_exploit.py
```

### Plugin pyproject.toml

```toml
[project]
name = "winxploit-custom-modules"
version = "1.0.0"
dependencies = ["winxploit>=1.0.0"]

[project.entry-points."winxploit.plugins"]
custom_modules = "winxploit_custom:register"
```

### Plugin Registration

```python
# src/winxploit_custom/__init__.py
from winxploit.core.module_loader import ModuleLoader

def register(loader: ModuleLoader) -> None:
    """Called by Winxploit during startup to register plugin modules."""
    from winxploit_custom.modules.escalation.my_exploit import MyExploit
    loader.register_module(MyExploit)
```

### Installing the Plugin

```bash
pip install winxploit-custom-modules
```

The modules will be automatically discovered and loaded at framework startup.
