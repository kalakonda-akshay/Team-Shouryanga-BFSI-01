"""Base interface and report model for governance agents."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class AgentReport:
    """Structured output returned by a single agent run."""

    agent_name: str
    status: str  # "ok" | "warning" | "alert"
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    ran_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class BaseAgent(ABC):
    """Abstract base class for autonomous governance and verification agents."""

    name: str = "BaseAgent"

    @abstractmethod
    def run(self) -> AgentReport:
        """Execute the agent's task and return an AgentReport."""
