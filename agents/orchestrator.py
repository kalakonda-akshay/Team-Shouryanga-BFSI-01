"""Orchestrator that runs all governance, red-team, audit, and steward agents."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from adapters.base import DatabaseAdapter
from agents.audit_watcher_agent import AuditWatcherAgent
from agents.base import AgentReport
from agents.discovery_agent import DiscoveryAgent
from agents.redteam_agent import RedTeamAgent
from agents.steward_agent import PolicyStewardAgent
from audit.logger import AuditLogger
from policy.policy_loader import Policy


class AgentOrchestrator:
    """Coordinates all 4 autonomous agents around the deterministic MaskingGateway."""

    def __init__(
        self,
        adapter: DatabaseAdapter,
        catalog: dict[str, Any],
        policy: Policy,
        audit_logger: AuditLogger,
        sample_limit: int = 10,
    ) -> None:
        self.agents = [
            DiscoveryAgent(adapter, catalog),
            PolicyStewardAgent(catalog, policy),
            RedTeamAgent(adapter, catalog, policy, audit_logger, sample_limit=sample_limit),
            AuditWatcherAgent(audit_logger),
        ]

    def run_all(self) -> dict[str, Any]:
        """Run every agent and return a consolidated status summary."""
        reports: list[AgentReport] = [agent.run() for agent in self.agents]
        statuses = {r.status for r in reports}
        overall = "alert" if "alert" in statuses else ("warning" if "warning" in statuses else "ok")
        return {
            "overall_status": overall,
            "agents": [asdict(r) for r in reports],
        }
