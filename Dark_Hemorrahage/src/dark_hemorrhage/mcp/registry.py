"""MCP tool registry — decorator-based tool registration system."""

from __future__ import annotations

import asyncio
import functools
import inspect
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class ToolDefinition:
    """Metadata for a registered MCP tool."""

    name: str
    description: str
    timeout: int
    func: Callable
    parameters: Dict[str, Any] = field(default_factory=dict)


class ToolRegistry:
    """Central registry for MCP tools.

    Usage::

        registry = ToolRegistry()

        @registry.tool(name="my_tool", description="Does a thing", timeout=30)
        async def my_tool(target: str) -> dict:
            return {"status": "success"}
    """

    def __init__(self) -> None:
        self._tools: Dict[str, ToolDefinition] = {}

    # ------------------------------------------------------------------
    # Decorator
    # ------------------------------------------------------------------
    def tool(
        self,
        name: str,
        description: str = "",
        timeout: int = 60,
    ) -> Callable:
        """Register an async function as an MCP tool."""

        def decorator(func: Callable) -> Callable:
            if not asyncio.iscoroutinefunction(func):
                raise TypeError(f"Tool '{name}' must be an async function")

            sig = inspect.signature(func)
            params: Dict[str, Any] = {}
            for pname, param in sig.parameters.items():
                params[pname] = {
                    "annotation": param.annotation,
                    "default": (
                        param.default
                        if param.default is not inspect.Parameter.empty
                        else None
                    ),
                    "required": param.default is inspect.Parameter.empty,
                }

            tool_def = ToolDefinition(
                name=name,
                description=description or func.__doc__ or "",
                timeout=timeout,
                func=func,
                parameters=params,
            )
            self._tools[name] = tool_def

            @functools.wraps(func)
            async def wrapper(*args: Any, **kwargs: Any) -> Any:
                return await asyncio.wait_for(
                    func(*args, **kwargs), timeout=timeout
                )

            wrapper._tool_definition = tool_def  # type: ignore[attr-defined]
            return wrapper

        return decorator

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------
    def get(self, name: str) -> Optional[ToolDefinition]:
        """Return tool definition by name, or None."""
        return self._tools.get(name)

    def list_tools(self) -> List[ToolDefinition]:
        """Return all registered tools."""
        return list(self._tools.values())

    @property
    def tool_names(self) -> List[str]:
        return list(self._tools.keys())

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)


# Global singleton
registry = ToolRegistry()
