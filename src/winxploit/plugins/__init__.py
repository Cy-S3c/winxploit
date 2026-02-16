"""
winxploit.plugins - Community Plugin System
=============================================

Provides the plugin management infrastructure for the Winxploit
framework.  Community-authored modules are packaged as plugins with
a ``manifest.json`` descriptor and installed into ``~/.winxploit/plugins/``.

Public API:

* :class:`PluginAPI`        -- Stable versioned API facade for plugins.
* :class:`PluginManager`    -- Install, remove, update, and list plugins.
* :class:`HookManager`      -- Register and emit lifecycle hooks.
* :class:`PluginValidator`  -- Safety validation for community plugins.
* :class:`ModuleTemplate`   -- Generate module skeleton from templates.
* :class:`PluginManifest`   -- Plugin metadata descriptor.
* :class:`PluginInfo`       -- Runtime plugin information.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.plugins.api import (
    API_VERSION,
    PluginAPI,
    PluginCategory,
    PluginDependency,
    PluginInfo,
    PluginManifest,
    PluginStatus,
)
from winxploit.plugins.hooks import (
    HookEmitResult,
    HookManager,
    HookPoint,
    HookRegistration,
    HookResult,
)
from winxploit.plugins.manager import (
    InstallResult,
    PluginManager,
    SearchResult,
)
from winxploit.plugins.template import (
    ModuleTemplate,
    TemplateResult,
)
from winxploit.plugins.validator import (
    PluginValidator,
    Severity,
    ValidationFinding,
    ValidationResult,
)

__all__ = [
    # API
    "API_VERSION",
    "PluginAPI",
    "PluginCategory",
    "PluginDependency",
    "PluginInfo",
    "PluginManifest",
    "PluginStatus",
    # Hooks
    "HookEmitResult",
    "HookManager",
    "HookPoint",
    "HookRegistration",
    "HookResult",
    # Manager
    "InstallResult",
    "PluginManager",
    "SearchResult",
    # Template
    "ModuleTemplate",
    "TemplateResult",
    # Validator
    "PluginValidator",
    "Severity",
    "ValidationFinding",
    "ValidationResult",
]
