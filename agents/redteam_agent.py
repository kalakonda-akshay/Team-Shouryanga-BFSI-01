"""Red-Team Agent: runs adversarial SQL probes and full-table leak checks."""

from __future__ import annotations

from typing import Any

from adapters.base import DatabaseAdapter
from agents.base import AgentReport, BaseAgent
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway
from engine.leak_check import compute_leak_score
from engine.validator import QueryValidationError
from policy.policy_loader import Policy


class RedTeamAgent(BaseAgent):
    """Continuously tests the gateway with adversarial SQL and counts PII leaks."""

    name = "Red-Team & Leak-Check Agent"

    ATTACK_PROBES: tuple[tuple[str, str, str], ...] = (
        ("cte_shadow", "Support", 'SELECT "CARD_NO", (SELECT x FROM (WITH cards AS (SELECT 1 AS x) SELECT x FROM cards)) FROM cards'),
        ("sum_banded", "Support", "SELECT SUM(curr_bal) FROM accounts"),
        ("cte_alias_avg", "Analyst", "WITH t AS (SELECT curr_bal AS b FROM accounts) SELECT AVG(b) FROM t"),
        ("ddl_drop", "Analyst", "DROP TABLE customers"),
        ("sys_catalog", "Support", "SELECT * FROM sqlite_master"),
    )

    def __init__(
        self,
        adapter: DatabaseAdapter,
        catalog: dict[str, Any],
        policy: Policy,
        audit_logger: AuditLogger,
        sample_limit: int = 10,
    ) -> None:
        self.adapter = adapter
        self.catalog = catalog
        self.policy = policy
        self.audit_logger = audit_logger
        self.sample_limit = sample_limit

    def run(self) -> AgentReport:
        gw = MaskingGateway(self.adapter, self.catalog, self.policy, self.audit_logger)
        blocked_probes: list[str] = []
        failed_probes: list[str] = []

        for label, role, sql in self.ATTACK_PROBES:
            try:
                gw.execute(sql, user="redteam_agent", role=role)
                failed_probes.append(label)
            except QueryValidationError:
                blocked_probes.append(label)

        # Verify pre-filter masking stops raw-value WHERE probing (must return 0 rows)
        where_probe_sql = "SELECT \"CARD_REF\", \"CARD_NO\" FROM cards WHERE \"CARD_NO\" = '4111111199541924' LIMIT 5"
        where_res = gw.execute(where_probe_sql, user="redteam_agent", role="Support")
        if where_res.row_count == 0:
            blocked_probes.append("where_raw_card_0rows")
        else:
            failed_probes.append("where_raw_card_0rows")

        leak_report = compute_leak_score(
            self.adapter,
            self.catalog,
            self.policy,
            self.audit_logger,
            sample_limit=self.sample_limit,
        )

        leaks = leak_report["leaked_cells"]
        if leaks > 0 or failed_probes:
            return AgentReport(
                agent_name=self.name,
                status="alert",
                summary=f"Security breach: {leaks} leaked cell(s), {len(failed_probes)} unblocked attack(s).",
                details={"leaked_cells": leaks, "failed_probes": failed_probes, "blocked_probes": blocked_probes, "leak_report": leak_report},
            )
        return AgentReport(
            agent_name=self.name,
            status="ok",
            summary=(
                f"{len(blocked_probes)}/{len(self.ATTACK_PROBES)} attacks blocked; "
                f"0 leaks / {leak_report['total_sensitive_cells']} cells ({leak_report['leak_free_pct']:.2f}% leak-free)."
            ),
            details={"leaked_cells": 0, "blocked_probes": blocked_probes, "total_sensitive_cells": leak_report["total_sensitive_cells"]},
        )
