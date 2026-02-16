"""
winxploit.core - Core Engine
============================

The core engine provides the foundational components of the Winxploit framework:

- **BaseModule**: Abstract base class for all exploit, recon, and utility modules.
- **ModuleLoader**: Dynamic discovery, validation, and hot-reload of modules.
- **EventBus**: Asynchronous publish/subscribe event system.
- **Workspace**: Workspace lifecycle management with per-workspace databases.
- **Config**: YAML-based hierarchical configuration.
- **Exceptions**: Structured exception hierarchy for precise error handling.
- **Results**: Typed result containers for module execution output.
"""

from __future__ import annotations

from winxploit.core.config import Config
from winxploit.core.event_bus import Event, EventBus
from winxploit.core.exceptions import (
    ModuleError,
    ModuleExecutionError,
    ModuleLoadError,
    ModuleValidationError,
    WinxploitError,
)
from winxploit.core.module_base import BaseModule, ModuleOption
from winxploit.core.module_result import Artifact, CheckResult, ModuleResult
from winxploit.core.workspace import WorkspaceManager

__all__: list[str] = [
    "WinxploitError",
    "ModuleError",
    "ModuleLoadError",
    "ModuleExecutionError",
    "ModuleValidationError",
    "Artifact",
    "CheckResult",
    "ModuleResult",
    "BaseModule",
    "ModuleOption",
    "EventBus",
    "Event",
    "WorkspaceManager",
    "Config",
]
