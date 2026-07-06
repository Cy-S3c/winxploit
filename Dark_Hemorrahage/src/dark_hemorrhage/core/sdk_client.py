"""Claude SDK client for agent orchestration."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ConversationMessage:
    """A single message in a conversation."""

    role: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ConversationResult:
    """Result from an SDK conversation turn."""

    content: str
    messages: list[ConversationMessage] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)
    stop_reason: str = "end_turn"


class ClaudeSDKClient:
    """Client wrapper for Claude API interactions used by agents."""

    def __init__(self, api_key: str | None = None, base_url: str | None = None):
        self.api_key = api_key or ""
        self.base_url = base_url or "https://api.anthropic.com"
        self._conversation_history: list[ConversationMessage] = []

    async def send_message(
        self,
        model: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        max_tokens: int = 4096,
        temperature: float = 0.0,
    ) -> ConversationResult:
        """Send a message to Claude and get a response.

        In production, this calls the Anthropic API. For testing,
        this method should be mocked.
        """
        raise NotImplementedError(
            "ClaudeSDKClient.send_message requires API key and network access. "
            "Mock this method in tests."
        )

    async def analyze_with_tools(
        self,
        model: str,
        system_prompt: str,
        user_message: str,
        tools: list[dict[str, Any]],
        max_tokens: int = 4096,
    ) -> ConversationResult:
        """Send a message with tool definitions for structured analysis."""
        raise NotImplementedError(
            "ClaudeSDKClient.analyze_with_tools requires API key and network access. "
            "Mock this method in tests."
        )

    def clear_history(self) -> None:
        """Clear conversation history."""
        self._conversation_history.clear()
