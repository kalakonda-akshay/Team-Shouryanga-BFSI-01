"""Audit & Break-Glass Watcher Agent: verifies hash chain and monitors anomalies."""

from __future__ import annotations

from collections import Counter
from typing import Any

from agents.base import AgentReport, BaseAgent
from audit.logger import AuditLogger
from policy.break_glass import BreakGlassStore


class AuditWatcherAgent(BaseAgent):
    """Verifies tamper-evident audit chain, flags repeated rejections, and tracks break-glass."""

    name = "Audit & Break-Glass Watcher Agent"

    def __init__(
        self,
        audit_logger: AuditLogger,
        break_glass_store: BreakGlassStore | None = None,
        rejection_threshold: int = 3,
    ) -> None:
        self.audit_logger = audit_logger
        self.break_glass_store = break_glass_store or BreakGlassStore()
        self.rejection_threshold = rejection_threshold

    def run(self) -> AgentReport:
        chain = self.audit_logger.verify_chain()
        recent = self.audit_logger.read_recent(limit=200)
        rej_counts = Counter(
            rec.get("user", "unknown")
            for rec in recent
            if rec.get("status") == "rejected"
        )
        flagged_users = {u: c for u, c in rej_counts.items() if c >= self.rejection_threshold}

        if not chain["valid"]:
            return AgentReport(
                agent_name=self.name,
                status="alert",
                summary=f"Audit tamper detected at entry #{chain['broken_index']}: {chain['reason']}",
                details={"chain": chain, "flagged_users": flagged_users},
            )
        if flagged_users:
            return AgentReport(
                agent_name=self.name,
                status="warning",
                summary=f"Chain intact ({chain['total_entries']} entries), {len(flagged_users)} user(s) with >={self.rejection_threshold} blocked attempts.",
                details={"chain": chain, "flagged_users": flagged_users},
            )
        return AgentReport(
            agent_name=self.name,
            status="ok",
            summary=f"Audit chain intact ({chain['total_entries']} entries); no anomalous user spikes.",
            details={"chain": chain, "flagged_users": {}},
        )
