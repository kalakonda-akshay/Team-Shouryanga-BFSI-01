"""Tests for the 4 autonomous governance, red-team, audit-watcher, and steward agents."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from adapters.sqlite_adapter import SQLiteAdapter
from agents.orchestrator import AgentOrchestrator
from app.api import agents_run_endpoint
from audit.logger import AuditLogger
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog

DB_PATH = Path("B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db")


class _FakeReq:
    def __init__(
        self,
        query_params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.query_params = query_params or {}
        self.headers = headers or {}


def test_agent_orchestrator_all_four_agents_ok(tmp_path: Path) -> None:
    adapter = SQLiteAdapter(DB_PATH)
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    logger = AuditLogger(tmp_path / "agents_audit.jsonl")
    try:
        res = AgentOrchestrator(adapter, catalog, policy, logger, sample_limit=5).run_all()
    finally:
        adapter.close()

    assert len(res["agents"]) == 4
    by_name = {a["agent_name"]: a for a in res["agents"]}
    assert by_name["Discovery & Drift Agent"]["status"] == "ok"
    assert by_name["Policy Steward Agent"]["status"] == "ok"
    assert by_name["Red-Team & Leak-Check Agent"]["status"] == "ok"
    # RedTeamAgent intentionally runs 5 blocked attacks as redteam_agent, so AuditWatcherAgent flags that user
    assert by_name["Audit & Break-Glass Watcher Agent"]["status"] in {"ok", "warning"}


def test_agents_run_api_endpoint(monkeypatch, tmp_path: Path) -> None:
    from policy.auth import issue_jwt

    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "api_agents.jsonl"))
    tok = issue_jwt(username="support_ravi", role="Support")
    resp = asyncio.run(
        agents_run_endpoint(
            _FakeReq({"backend": "sqlite", "limit": "5"}, headers={"Authorization": f"Bearer {tok}"})
        )
    )
    assert resp.status_code == 200
    data = json.loads(resp.body)
    assert len(data["agents"]) == 4
