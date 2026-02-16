"""
winxploit.scripting - Resource Script Engine
=============================================

Parse and execute ``.wxrc`` resource scripts that automate sequences
of Winxploit console commands.

Public API:

* :class:`ScriptEngine`   -- Execute scripts with variable substitution
                              and control flow.
* :class:`ScriptParser`   -- Parse ``.wxrc`` files into AST nodes.
* :class:`ScriptResult`   -- Result container from script execution.
* :class:`ScriptProgress` -- Live progress tracking during execution.
* :class:`ScriptLine`     -- A single parsed script line.
* :class:`ScriptBlock`    -- A parsed control-flow block (if/foreach).

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from winxploit.scripting.engine import (
    ScriptEngine,
    ScriptProgress,
    ScriptResult,
    ScriptStatus,
)
from winxploit.scripting.parser import (
    ComparisonOp,
    Condition,
    DirectiveType,
    IfBranch,
    OnErrorAction,
    ParseError,
    ParseResult,
    ScriptBlock,
    ScriptLine,
    ScriptParser,
)

__all__ = [
    # Engine
    "ScriptEngine",
    "ScriptProgress",
    "ScriptResult",
    "ScriptStatus",
    # Parser
    "ScriptParser",
    "ScriptLine",
    "ScriptBlock",
    "ParseResult",
    "ParseError",
    "Condition",
    "IfBranch",
    "DirectiveType",
    "OnErrorAction",
    "ComparisonOp",
]
