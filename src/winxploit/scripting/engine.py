"""
winxploit.scripting.engine - Resource Script Execution Engine
==============================================================

Executes ``.wxrc`` resource script files that automate sequences of
Winxploit commands.  Scripts are first parsed by
:class:`~winxploit.scripting.parser.ScriptParser` into an AST, then
the :class:`ScriptEngine` walks the tree and dispatches each command.

Features:

* Variable substitution (``${VAR_NAME}``).
* Built-in variables: ``RHOST``, ``RPORT``, ``SESSION``, ``WORKSPACE``,
  ``TIMESTAMP``, ``DATE``, ``USER``.
* Custom variables via ``set_var NAME value``.
* Conditional execution (``if`` / ``elif`` / ``else`` / ``endif``).
* Loop support (``foreach VAR in ${LIST}`` / ``endforeach``).
* Error handling directives (``on_error continue|stop|skip_module``).
* ``sleep``, ``echo``, and ``include`` directives.
* Progress tracking and structured logging.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import asyncio
import getpass
import logging
import os
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from winxploit.scripting.parser import (
    ComparisonOp,
    Condition,
    DirectiveType,
    IfBranch,
    OnErrorAction,
    ScriptBlock,
    ScriptLine,
    ScriptParser,
)

logger = logging.getLogger("winxploit.scripting.engine")

# Type alias for the command dispatcher callback.
CommandDispatcher = Callable[[str, list[str]], Awaitable[bool]]


# ---------------------------------------------------------------------------
# Enums / dataclasses
# ---------------------------------------------------------------------------


class ScriptStatus(StrEnum):
    """Overall script execution status."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(slots=True)
class ScriptProgress:
    """Tracks the progress of a script execution.

    Attributes:
        total_lines:      Total executable lines in the script.
        executed_lines:   Lines executed so far.
        current_line:     Line number currently being executed.
        current_command:  Text of the current command.
        status:           Execution status.
        start_time:       When execution began (UTC).
        end_time:         When execution ended (UTC), or ``None``.
        errors:           List of error messages encountered.
        skipped_lines:    Number of lines skipped (via conditions / errors).
    """

    total_lines: int = 0
    executed_lines: int = 0
    current_line: int = 0
    current_command: str = ""
    status: ScriptStatus = ScriptStatus.PENDING
    start_time: datetime | None = None
    end_time: datetime | None = None
    errors: list[str] = field(default_factory=list)
    skipped_lines: int = 0

    @property
    def elapsed_seconds(self) -> float:
        """Wall-clock seconds since execution started."""
        if self.start_time is None:
            return 0.0
        end = self.end_time or datetime.now(UTC)
        return (end - self.start_time).total_seconds()

    @property
    def percent_complete(self) -> float:
        """Approximate completion percentage."""
        if self.total_lines == 0:
            return 0.0
        return min(100.0, (self.executed_lines / self.total_lines) * 100.0)


@dataclass(slots=True)
class ScriptResult:
    """Final result of a script execution.

    Attributes:
        script_path:       Path to the executed script.
        status:            Final status.
        progress:          Final progress snapshot.
        variables:         Final state of all variables.
        commands_executed: Total commands dispatched.
        commands_failed:   Commands that returned failure.
        duration_seconds:  Wall-clock duration.
        output_lines:      Lines produced by ``echo`` directives.
        error:             Error message if execution failed.
    """

    script_path: str = ""
    status: ScriptStatus = ScriptStatus.COMPLETED
    progress: ScriptProgress = field(default_factory=ScriptProgress)
    variables: dict[str, str] = field(default_factory=dict)
    commands_executed: int = 0
    commands_failed: int = 0
    duration_seconds: float = 0.0
    output_lines: list[str] = field(default_factory=list)
    error: str = ""


# ---------------------------------------------------------------------------
# Variable reference regex (same as parser but used for substitution)
# ---------------------------------------------------------------------------

_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_LIST_SEPARATOR = re.compile(r"[,;\s]+")


# ---------------------------------------------------------------------------
# ScriptEngine
# ---------------------------------------------------------------------------


class ScriptEngine:
    """Parse and execute ``.wxrc`` resource scripts.

    The engine delegates actual command execution to a *dispatcher* callback
    with the signature ``async (command, args) -> bool``.  The dispatcher
    returns ``True`` on success, ``False`` on failure.  This abstraction
    keeps the engine decoupled from the console implementation.

    Args:
        dispatcher:    Async callback that executes a single command.
        output_fn:     Optional sync callback for ``echo`` output.
                       Defaults to :func:`print`.
        variables:     Initial variable dictionary.
        max_includes:  Maximum depth of ``include`` directives (to prevent
                       infinite recursion).

    Usage::

        async def dispatch(cmd: str, args: list[str]) -> bool:
            ...  # dispatch to console command handlers
            return True

        engine = ScriptEngine(dispatcher=dispatch)
        result = await engine.execute("scripts/full_recon.wxrc")
    """

    # Built-in variables that are automatically available in every script.
    BUILTIN_VARS: frozenset[str] = frozenset(
        {
            "RHOST",
            "RPORT",
            "SESSION",
            "WORKSPACE",
            "TIMESTAMP",
            "DATE",
            "USER",
        }
    )

    def __init__(
        self,
        dispatcher: CommandDispatcher,
        output_fn: Callable[[str], None] | None = None,
        variables: dict[str, str] | None = None,
        max_includes: int = 10,
    ) -> None:
        self._dispatcher = dispatcher
        self._output_fn = output_fn or print
        self._parser = ScriptParser()
        self._max_includes: int = max_includes

        # Variable store
        self._variables: dict[str, str] = {}
        if variables:
            self._variables.update(variables)

        # Execution state
        self._on_error: OnErrorAction = OnErrorAction.STOP
        self._progress = ScriptProgress()
        self._cancelled = False
        self._include_depth: int = 0
        self._output_lines: list[str] = []
        self._commands_executed: int = 0
        self._commands_failed: int = 0

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def variables(self) -> dict[str, str]:
        """Return the current variable dictionary (read-only view)."""
        return dict(self._variables)

    @property
    def progress(self) -> ScriptProgress:
        """Return the current progress tracker."""
        return self._progress

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def execute(
        self,
        script_path: str,
        variables: dict[str, str] | None = None,
    ) -> ScriptResult:
        """Parse and execute a resource script.

        Args:
            script_path: Filesystem path to the ``.wxrc`` file.
            variables:   Optional additional variables to merge before
                         execution.

        Returns:
            A :class:`ScriptResult` describing the outcome.
        """
        path = Path(script_path).resolve()
        logger.info("Executing script: %s", path)

        # Merge caller-supplied variables
        if variables:
            self._variables.update(variables)

        # Reset execution state
        self._cancelled = False
        self._on_error = OnErrorAction.STOP
        self._output_lines = []
        self._commands_executed = 0
        self._commands_failed = 0
        self._include_depth = 0

        # Populate built-in variables
        self._populate_builtins()

        # Parse
        try:
            parse_result = self._parser.parse(str(path))
        except FileNotFoundError as exc:
            return ScriptResult(
                script_path=str(path),
                status=ScriptStatus.FAILED,
                error=str(exc),
            )

        if not parse_result.is_valid:
            error_msgs = [str(e) for e in parse_result.errors]
            return ScriptResult(
                script_path=str(path),
                status=ScriptStatus.FAILED,
                error=(
                    f"Script has {len(error_msgs)} parse error(s):\n"
                    + "\n".join(error_msgs)
                ),
            )

        # Count executable lines for progress tracking
        total = self._count_executable(parse_result.nodes)
        self._progress = ScriptProgress(
            total_lines=total,
            status=ScriptStatus.RUNNING,
            start_time=datetime.now(UTC),
        )

        # Execute
        try:
            await self._execute_nodes(parse_result.nodes)
            self._progress.status = ScriptStatus.COMPLETED
        except _StopExecution as exc:
            self._progress.status = ScriptStatus.FAILED
            self._progress.errors.append(str(exc))
            logger.error("Script execution stopped: %s", exc)
        except _SkipModule:
            self._progress.status = ScriptStatus.COMPLETED
            logger.info("Module skipped by on_error directive")
        except asyncio.CancelledError:
            self._progress.status = ScriptStatus.CANCELLED
            logger.warning("Script execution cancelled")
        except Exception as exc:
            self._progress.status = ScriptStatus.FAILED
            self._progress.errors.append(f"Unhandled error: {exc}")
            logger.exception("Unhandled error during script execution")

        self._progress.end_time = datetime.now(UTC)

        return ScriptResult(
            script_path=str(path),
            status=self._progress.status,
            progress=self._progress,
            variables=dict(self._variables),
            commands_executed=self._commands_executed,
            commands_failed=self._commands_failed,
            duration_seconds=self._progress.elapsed_seconds,
            output_lines=list(self._output_lines),
            error=(
                "\n".join(self._progress.errors)
                if self._progress.errors
                else ""
            ),
        )

    async def execute_string(
        self,
        script_text: str,
        variables: dict[str, str] | None = None,
        source: str = "<string>",
    ) -> ScriptResult:
        """Execute a script from a raw string.

        Args:
            script_text: The script content.
            variables:   Optional variables.
            source:      Label for error messages.

        Returns:
            A :class:`ScriptResult`.
        """
        if variables:
            self._variables.update(variables)

        self._cancelled = False
        self._on_error = OnErrorAction.STOP
        self._output_lines = []
        self._commands_executed = 0
        self._commands_failed = 0
        self._include_depth = 0
        self._populate_builtins()

        parse_result = self._parser.parse_string(script_text, source=source)

        if not parse_result.is_valid:
            error_msgs = [str(e) for e in parse_result.errors]
            return ScriptResult(
                script_path=source,
                status=ScriptStatus.FAILED,
                error=(
                    f"Script has {len(error_msgs)} parse error(s):\n"
                    + "\n".join(error_msgs)
                ),
            )

        total = self._count_executable(parse_result.nodes)
        self._progress = ScriptProgress(
            total_lines=total,
            status=ScriptStatus.RUNNING,
            start_time=datetime.now(UTC),
        )

        try:
            await self._execute_nodes(parse_result.nodes)
            self._progress.status = ScriptStatus.COMPLETED
        except _StopExecution as exc:
            self._progress.status = ScriptStatus.FAILED
            self._progress.errors.append(str(exc))
        except _SkipModule:
            self._progress.status = ScriptStatus.COMPLETED
        except asyncio.CancelledError:
            self._progress.status = ScriptStatus.CANCELLED
        except Exception as exc:
            self._progress.status = ScriptStatus.FAILED
            self._progress.errors.append(f"Unhandled error: {exc}")

        self._progress.end_time = datetime.now(UTC)

        return ScriptResult(
            script_path=source,
            status=self._progress.status,
            progress=self._progress,
            variables=dict(self._variables),
            commands_executed=self._commands_executed,
            commands_failed=self._commands_failed,
            duration_seconds=self._progress.elapsed_seconds,
            output_lines=list(self._output_lines),
            error=(
                "\n".join(self._progress.errors)
                if self._progress.errors
                else ""
            ),
        )

    def cancel(self) -> None:
        """Request cancellation of the currently running script."""
        self._cancelled = True
        logger.info("Script cancellation requested")

    def set_variable(self, name: str, value: str) -> None:
        """Set a variable in the engine's variable store.

        Args:
            name:  Variable name (case-sensitive).
            value: Variable value (always stored as a string).
        """
        self._variables[name] = value

    def get_variable(self, name: str, default: str = "") -> str:
        """Get a variable value.

        Args:
            name:    Variable name.
            default: Value to return if the variable is not set.

        Returns:
            The variable value, or *default*.
        """
        return self._variables.get(name, default)

    # ------------------------------------------------------------------
    # Built-in variable population
    # ------------------------------------------------------------------

    def _populate_builtins(self) -> None:
        """Populate built-in variables with current values."""
        now = datetime.now(UTC)
        defaults = {
            "TIMESTAMP": str(int(now.timestamp())),
            "DATE": now.strftime("%Y-%m-%d"),
            "USER": getpass.getuser(),
        }
        for key, val in defaults.items():
            if key not in self._variables:
                self._variables[key] = val

        # Ensure placeholders exist for commonly referenced vars
        for var in ("RHOST", "RPORT", "SESSION", "WORKSPACE"):
            if var not in self._variables:
                self._variables[var] = ""

    # ------------------------------------------------------------------
    # Node execution
    # ------------------------------------------------------------------

    async def _execute_nodes(
        self, nodes: list[ScriptLine | ScriptBlock]
    ) -> None:
        """Execute a list of AST nodes sequentially."""
        for node in nodes:
            if self._cancelled:
                raise asyncio.CancelledError("Script cancelled by user")

            if isinstance(node, ScriptBlock):
                await self._execute_block(node)
            elif isinstance(node, ScriptLine):
                await self._execute_line(node)

    async def _execute_line(self, line: ScriptLine) -> None:
        """Execute a single :class:`ScriptLine`."""
        self._progress.current_line = line.line_number
        self._progress.current_command = line.raw_text.strip()

        match line.directive_type:
            case DirectiveType.BLANK | DirectiveType.COMMENT:
                return

            case DirectiveType.SET_VAR:
                await self._exec_set_var(line)

            case DirectiveType.ON_ERROR:
                await self._exec_on_error(line)

            case DirectiveType.SLEEP:
                await self._exec_sleep(line)

            case DirectiveType.ECHO:
                await self._exec_echo(line)

            case DirectiveType.INCLUDE:
                await self._exec_include(line)

            case DirectiveType.COMMAND:
                await self._exec_command(line)

            case _:
                logger.warning(
                    "Unexpected directive type %s at line %d",
                    line.directive_type,
                    line.line_number,
                )

        self._progress.executed_lines += 1

    async def _execute_block(self, block: ScriptBlock) -> None:
        """Execute a :class:`ScriptBlock` (if or foreach)."""
        if block.block_type == "if":
            await self._exec_if_block(block)
        elif block.block_type == "foreach":
            await self._exec_foreach_block(block)
        else:
            logger.warning("Unknown block type: %s", block.block_type)

    # ------------------------------------------------------------------
    # Directive handlers
    # ------------------------------------------------------------------

    async def _exec_set_var(self, line: ScriptLine) -> None:
        """Handle ``set_var NAME value``."""
        if len(line.args) < 2:
            self._handle_error(line.line_number, "set_var requires NAME and value")
            return

        name = line.args[0]
        value = self._substitute(line.args[1])
        self._variables[name] = value
        logger.debug("Variable set: %s = %r", name, value)

    async def _exec_on_error(self, line: ScriptLine) -> None:
        """Handle ``on_error <action>``."""
        if not line.args:
            self._handle_error(line.line_number, "on_error requires an action")
            return

        try:
            self._on_error = OnErrorAction(line.args[0].lower())
        except ValueError:
            self._handle_error(
                line.line_number,
                f"Invalid on_error action: {line.args[0]}. "
                "Must be: continue, stop, or skip_module",
            )

        logger.debug("on_error policy set to: %s", self._on_error.value)

    async def _exec_sleep(self, line: ScriptLine) -> None:
        """Handle ``sleep <seconds>``."""
        if not line.args:
            self._handle_error(line.line_number, "sleep requires a duration")
            return

        try:
            duration = float(self._substitute(line.args[0]))
        except ValueError:
            self._handle_error(
                line.line_number,
                f"Invalid sleep duration: {line.args[0]}",
            )
            return

        logger.info("Sleeping for %.1f seconds (line %d)", duration, line.line_number)
        await asyncio.sleep(duration)

    async def _exec_echo(self, line: ScriptLine) -> None:
        """Handle ``echo <message>``."""
        msg = "" if not line.args else self._substitute(line.args[0])

        self._output_lines.append(msg)
        self._output_fn(msg)
        logger.debug("echo: %s", msg)

    async def _exec_include(self, line: ScriptLine) -> None:
        """Handle ``include <file>``."""
        if not line.args:
            self._handle_error(line.line_number, "include requires a file path")
            return

        include_path_raw = self._substitute(line.args[0])

        # Resolve relative to the current script's directory
        if line.source_file and not os.path.isabs(include_path_raw):
            base_dir = os.path.dirname(line.source_file)
            include_path = os.path.join(base_dir, include_path_raw)
        else:
            include_path = include_path_raw

        include_path = str(Path(include_path).resolve())

        if self._include_depth >= self._max_includes:
            self._handle_error(
                line.line_number,
                f"Maximum include depth ({self._max_includes}) exceeded",
            )
            return

        if not os.path.isfile(include_path):
            self._handle_error(
                line.line_number,
                f"Included file not found: {include_path}",
            )
            return

        logger.info(
            "Including script: %s (depth %d)", include_path, self._include_depth
        )
        self._include_depth += 1

        try:
            parse_result = self._parser.parse(include_path)
            if not parse_result.is_valid:
                errors_str = "; ".join(str(e) for e in parse_result.errors)
                self._handle_error(
                    line.line_number,
                    f"Parse errors in included file {include_path}: {errors_str}",
                )
                return

            await self._execute_nodes(parse_result.nodes)
        finally:
            self._include_depth -= 1

    async def _exec_command(self, line: ScriptLine) -> None:
        """Dispatch a generic command to the external dispatcher."""
        command = self._substitute(line.command)
        args = [self._substitute(a) for a in line.args]

        logger.info(
            "Executing command (line %d): %s %s",
            line.line_number,
            command,
            " ".join(args),
        )

        self._commands_executed += 1

        try:
            success = await self._dispatcher(command, args)
        except Exception as exc:
            success = False
            logger.error(
                "Command raised exception at line %d: %s", line.line_number, exc
            )

        if not success:
            self._commands_failed += 1
            self._handle_error(
                line.line_number,
                f"Command failed: {command} {' '.join(args)}",
            )

    # ------------------------------------------------------------------
    # Control-flow execution
    # ------------------------------------------------------------------

    async def _exec_if_block(self, block: ScriptBlock) -> None:
        """Evaluate branches of an ``if`` block and execute the first match."""
        for branch in block.branches:
            # ``else`` branch (condition is None)
            if branch.condition is None:
                await self._execute_nodes(branch.body)
                return

            if self._evaluate_condition(branch.condition):
                await self._execute_nodes(branch.body)
                return

        # No branch matched -- nothing to execute
        self._progress.skipped_lines += self._count_executable_in_branches(
            block.branches
        )

    async def _exec_foreach_block(self, block: ScriptBlock) -> None:
        """Iterate over a list and execute the loop body for each element."""
        source_value = self._substitute(block.loop_source)

        # Split the source into individual elements
        items = self._parse_list_value(source_value)

        if not items:
            logger.debug(
                "foreach %s: source is empty, skipping loop", block.loop_var
            )
            self._progress.skipped_lines += self._count_executable(block.body)
            return

        logger.info(
            "foreach %s: iterating over %d item(s)", block.loop_var, len(items)
        )

        for idx, item in enumerate(items):
            if self._cancelled:
                raise asyncio.CancelledError("Script cancelled by user")

            self._variables[block.loop_var] = item
            # Also set a convenience INDEX variable
            self._variables[f"{block.loop_var}_INDEX"] = str(idx)
            self._variables[f"{block.loop_var}_COUNT"] = str(len(items))

            logger.debug(
                "foreach iteration %d/%d: %s = %r",
                idx + 1,
                len(items),
                block.loop_var,
                item,
            )

            await self._execute_nodes(block.body)

    # ------------------------------------------------------------------
    # Condition evaluation
    # ------------------------------------------------------------------

    def _evaluate_condition(self, condition: Condition) -> bool:
        """Evaluate a single :class:`Condition` and return the boolean result."""
        left = self._substitute(condition.left).strip()
        right = self._substitute(condition.right).strip()

        match condition.operator:
            case ComparisonOp.EQ:
                return left == right
            case ComparisonOp.NEQ:
                return left != right
            case ComparisonOp.CONTAINS:
                return right in left
            case ComparisonOp.STARTSWITH:
                return left.startswith(right)
            case ComparisonOp.ENDSWITH:
                return left.endswith(right)
            case ComparisonOp.GT:
                return self._numeric_compare(left, right, ">")
            case ComparisonOp.LT:
                return self._numeric_compare(left, right, "<")
            case ComparisonOp.GE:
                return self._numeric_compare(left, right, ">=")
            case ComparisonOp.LE:
                return self._numeric_compare(left, right, "<=")
            case _:
                logger.warning("Unknown operator: %s", condition.operator)
                return False

    @staticmethod
    def _numeric_compare(left: str, right: str, op: str) -> bool:
        """Attempt numeric comparison, falling back to string comparison."""
        try:
            lv = float(left)
            rv = float(right)
        except ValueError:
            # Fall back to lexicographic
            lv = left  # type: ignore[assignment]
            rv = right  # type: ignore[assignment]

        match op:
            case ">":
                return lv > rv  # type: ignore[operator]
            case "<":
                return lv < rv  # type: ignore[operator]
            case ">=":
                return lv >= rv  # type: ignore[operator]
            case "<=":
                return lv <= rv  # type: ignore[operator]
            case _:
                return False

    # ------------------------------------------------------------------
    # Variable substitution
    # ------------------------------------------------------------------

    def _substitute(self, text: str) -> str:
        """Replace all ``${VAR_NAME}`` references with their values.

        Unknown variables are replaced with an empty string.
        """
        def _replacer(match: re.Match[str]) -> str:
            var_name = match.group(1)
            value = self._variables.get(var_name, "")
            return value

        return _VAR_REF.sub(_replacer, text)

    # ------------------------------------------------------------------
    # List parsing
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_list_value(value: str) -> list[str]:
        """Parse a variable value into a list of items.

        Supports comma-separated, semicolon-separated, or
        whitespace-separated values.  Blank items are discarded.
        """
        if not value.strip():
            return []
        items = _LIST_SEPARATOR.split(value.strip())
        return [item.strip() for item in items if item.strip()]

    # ------------------------------------------------------------------
    # Error handling
    # ------------------------------------------------------------------

    def _handle_error(self, line_number: int, message: str) -> None:
        """Handle a runtime error according to the current ``on_error`` policy."""
        full_msg = f"Line {line_number}: {message}"
        self._progress.errors.append(full_msg)
        logger.error("Script error: %s", full_msg)

        match self._on_error:
            case OnErrorAction.CONTINUE:
                logger.info("on_error=continue -- continuing execution")
            case OnErrorAction.STOP:
                raise _StopExecution(full_msg)
            case OnErrorAction.SKIP_MODULE:
                raise _SkipModule(full_msg)

    # ------------------------------------------------------------------
    # Progress counting helpers
    # ------------------------------------------------------------------

    def _count_executable(
        self, nodes: list[ScriptLine | ScriptBlock]
    ) -> int:
        """Count the number of executable statements in a node list."""
        count = 0
        for node in nodes:
            if isinstance(node, ScriptLine):
                if node.directive_type not in (
                    DirectiveType.BLANK,
                    DirectiveType.COMMENT,
                ):
                    count += 1
            elif isinstance(node, ScriptBlock):
                if node.block_type == "if":
                    for branch in node.branches:
                        count += self._count_executable(branch.body)
                    count += 1  # The if statement itself
                elif node.block_type == "foreach":
                    count += self._count_executable(node.body)
                    count += 1  # The foreach statement itself
        return count

    def _count_executable_in_branches(
        self, branches: list[IfBranch]
    ) -> int:
        """Count executable lines across all branches."""
        count = 0
        for branch in branches:
            count += self._count_executable(branch.body)
        return count

    # ------------------------------------------------------------------
    # Utility: format variables for display
    # ------------------------------------------------------------------

    def format_variables_table(self) -> str:
        """Return a human-readable table of all current variables."""
        if not self._variables:
            return "  (no variables set)"
        lines: list[str] = []
        max_name_len = max(len(k) for k in self._variables)
        for name in sorted(self._variables):
            value = self._variables[name]
            display_val = value if len(value) <= 60 else value[:57] + "..."
            lines.append(f"  {name:<{max_name_len}}  {display_val}")
        return "\n".join(lines)

    def get_progress_summary(self) -> str:
        """Return a one-line progress summary."""
        p = self._progress
        return (
            f"[{p.status.value}] {p.executed_lines}/{p.total_lines} lines "
            f"({p.percent_complete:.0f}%) | "
            f"errors: {len(p.errors)} | "
            f"elapsed: {p.elapsed_seconds:.1f}s"
        )


# ---------------------------------------------------------------------------
# Internal control-flow exceptions
# ---------------------------------------------------------------------------


class _StopExecution(Exception):
    """Raised to halt script execution (``on_error stop``)."""


class _SkipModule(Exception):
    """Raised to skip the current module (``on_error skip_module``)."""
