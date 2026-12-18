"""Policy Steward Agent: verifies metadata-only policy coverage without touching raw PII."""

from __future__ import annotations

from typing import Any

from agents.base import AgentReport, BaseAgent
from policy.policy_loader import Policy


class PolicyStewardAgent(BaseAgent):
    """Checks that no sensitive tag resolves to 'show' for non-Admin roles."""

    name = "Policy Steward Agent"
    SENSITIVE_TAGS = ("PII_HIGH", "PII_MEDIUM", "FINANCIAL_CONFIDENTIAL", "FREE_TEXT")

    def __init__(self, catalog: dict[str, Any], policy: Policy) -> None:
        self.catalog = catalog
        self.policy = policy

    def run(self) -> AgentReport:
        exposures: list[dict[str, str]] = []
        for role in self.policy.roles:
            if self.policy.is_admin(role):
                continue
            for tag in self.SENSITIVE_TAGS:
                action = self.policy.resolve_action(role, tag)
                if action == "show":
                    exposures.append({"role": role, "tag": tag, "action": action})

        overridden_count = sum(
            1
            for tdata in self.catalog.get("tables", {}).values()
            for cdata in tdata.get("columns", {}).values()
            if cdata.get("overridden")
        )
        if exposures:
            return AgentReport(
                agent_name=self.name,
                status="alert",
                summary=f"Policy gap: {len(exposures)} sensitive tag(s) set to 'show' for non-Admins.",
                details={"exposures": exposures, "overridden_columns": overridden_count},
            )
        return AgentReport(
            agent_name=self.name,
            status="ok",
            summary=f"All {len(self.SENSITIVE_TAGS)} sensitive tags masked for non-Admins ({overridden_count} manual overrides active).",
            details={"exposures": [], "overridden_columns": overridden_count},
        )
