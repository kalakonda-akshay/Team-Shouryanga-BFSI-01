"""Discovery & Schema-Drift Agent: monitors tables for unscanned or low-confidence columns."""

from __future__ import annotations

from typing import Any

from adapters.base import DatabaseAdapter
from agents.base import AgentReport, BaseAgent
from engine.gateway import find_unscanned_columns


class DiscoveryAgent(BaseAgent):
    """Detects schema drift (new unscanned columns) and low-confidence tags."""

    name = "Discovery & Drift Agent"

    def __init__(
        self,
        adapter: DatabaseAdapter,
        catalog: dict[str, Any],
        min_confidence: float = 0.85,
    ) -> None:
        self.adapter = adapter
        self.catalog = catalog
        self.min_confidence = min_confidence

    def run(self) -> AgentReport:
        unscanned = find_unscanned_columns(self.adapter, self.catalog)
        low_conf: list[dict[str, Any]] = []
        total_cols = 0
        for tname, tdata in self.catalog.get("tables", {}).items():
            for cname, cdata in tdata.get("columns", {}).items():
                total_cols += 1
                conf = float(cdata.get("confidence", 0.0))
                if conf < self.min_confidence and not cdata.get("overridden"):
                    low_conf.append({"column": f"{tname}.{cname}", "tag": cdata.get("tag"), "confidence": conf})

        if unscanned:
            return AgentReport(
                agent_name=self.name,
                status="alert",
                summary=f"Schema drift: {len(unscanned)} unscanned column(s) detected (auto-redacted).",
                details={"unscanned_columns": [f"{t}.{c}" for t, c in unscanned], "low_confidence": low_conf, "total_columns": total_cols},
            )
        if low_conf:
            return AgentReport(
                agent_name=self.name,
                status="warning",
                summary=f"All {total_cols} columns scanned; {len(low_conf)} column(s) below {self.min_confidence:.0%} confidence.",
                details={"unscanned_columns": [], "low_confidence": low_conf, "total_columns": total_cols},
            )
        return AgentReport(
            agent_name=self.name,
            status="ok",
            summary=f"All {total_cols} columns across {len(self.catalog.get('tables', {}))} tables verified; 0 unscanned columns.",
            details={"unscanned_columns": [], "low_confidence": [], "total_columns": total_cols},
        )
