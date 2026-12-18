"""Tests for JWT auth, break-glass elevation, row-level scoping, MySQL dialect, and LIMIT pushdown."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import sqlglot

from adapters.sqlite_adapter import SQLiteAdapter
from app.api import break_glass_endpoint, login_endpoint, query_endpoint
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway
from engine.rewriter import rewrite_query
from engine.validator import validate_query
from policy.auth import AuthError, issue_jwt, verify_jwt
from policy.break_glass import BreakGlassStore
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog

DB_PATH = Path("B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db")


class _FakeReq:
    def __init__(self, body: dict | None = None, headers: dict | None = None) -> None:
        self._body = body or {}
        self.headers = headers or {}
        self.query_params: dict[str, str] = {}

    async def json(self) -> dict:
        return self._body


def test_jwt_issue_verify_and_attack_defenses() -> None:
    tok = issue_jwt(username="support_ravi", role="Support", allowed_branch="BR001", ttl_seconds=60)
    claims = verify_jwt(tok)
    assert claims["sub"] == "support_ravi"
    assert claims["role"] == "Support"
    assert claims["branch"] == "BR001"

    # Tampered signature rejected
    parts = tok.split(".")
    bad_tok = f"{parts[0]}.{parts[1]}.tampered_sig"
    with pytest.raises(AuthError):
        verify_jwt(bad_tok)

    # Expired token rejected
    expired = issue_jwt(username="support_ravi", role="Support", ttl_seconds=-10)
    with pytest.raises(AuthError, match="expired"):
        verify_jwt(expired)


def test_break_glass_elevation_and_expiry(tmp_path: Path) -> None:
    store = BreakGlassStore(tmp_path / "bg.json")
    assert store.effective_role("support_ravi", "Support") == "Support"

    rec = store.grant(user="support_ravi", ticket_id="INC-99", reason="Urgent fraud", ttl_minutes=10)
    assert rec["ticket_id"] == "INC-99"
    assert store.effective_role("support_ravi", "Support") == "Admin"

    # Force expiry in JSON and confirm automatic revert
    data = json.loads((tmp_path / "bg.json").read_text(encoding="utf-8"))
    data["support_ravi"]["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    (tmp_path / "bg.json").write_text(json.dumps(data), encoding="utf-8")
    assert store.effective_role("support_ravi", "Support") == "Support"


def test_api_login_and_jwt_query_with_break_glass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))

    from policy.auth import issue_jwt

    owner_headers = {"Authorization": f"Bearer {issue_jwt(username='akshay', role='Owner')}"}
    login_resp = asyncio.run(login_endpoint(_FakeReq({"username": "support_ravi"}, headers=owner_headers)))
    assert login_resp.status_code == 200
    token = json.loads(login_resp.body)["access_token"]

    # Authenticated query uses Support role from JWT
    q_resp = asyncio.run(
        query_endpoint(
            _FakeReq(
                {"sql": 'SELECT "CARD_NO" FROM cards LIMIT 1'},
                headers={"Authorization": f"Bearer {token}"},
            )
        )
    )
    assert q_resp.status_code == 200
    assert "XXXX-XXXX" in json.loads(q_resp.body)["rows"][0][0]

    # Invalid JWT returns 401
    bad_resp = asyncio.run(
        query_endpoint(
            _FakeReq(
                {"sql": 'SELECT "CARD_NO" FROM cards LIMIT 1'},
                headers={"Authorization": "Bearer invalid.jwt.token"},
            )
        )
    )
    assert bad_resp.status_code == 401


def test_row_level_branch_scoping(tmp_path: Path) -> None:
    adapter = SQLiteAdapter(DB_PATH)
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    gw = MaskingGateway(adapter, catalog, policy, AuditLogger(tmp_path / "a.jsonl"))
    try:
        branch = adapter.execute_readonly("SELECT branch_code FROM branches LIMIT 1")[1][0][0]
        res = gw.execute(
            "SELECT customer_id, home_branch FROM customers LIMIT 10",
            user="branch_mgr",
            role="Support",
            row_filter={"branch": branch},
        )
        assert res.row_count > 0
        assert all(row[1] == branch for row in res.rows)
    finally:
        adapter.close()


@pytest.mark.parametrize("role", ["Admin", "Support", "Analyst"])
def test_mysql_dialect_rewriter(role: str) -> None:
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    sql = 'SELECT c.customer_id, c.cust_nm, k."CARD_NO" FROM customers c JOIN cards k ON c.customer_id = k."CUSTOMER_ID" LIMIT 5'
    validated = validate_query(sql, catalog, dialect="mysql")
    rewritten = rewrite_query(
        validated.ast,
        validated.cte_names,
        catalog,
        policy,
        role=role,
        dialect="mysql",
    )
    parsed = sqlglot.parse_one(rewritten, read="mysql")
    assert parsed is not None
    if role == "Analyst":
        assert "SHA2" in rewritten.upper()


def test_single_table_limit_pushdown_on_100k_transactions(tmp_path: Path) -> None:
    adapter = SQLiteAdapter(DB_PATH)
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    gw = MaskingGateway(adapter, catalog, policy, AuditLogger(tmp_path / "a.jsonl"))
    try:
        res = gw.execute(
            "SELECT txn_id, account_no, amount_inr FROM transactions LIMIT 10",
            user="analyst_kavya",
            role="Analyst",
        )
        assert res.row_count == 10
        assert "LIMIT 10" in res.rewritten_sql.split("AS \"transactions\"")[0]
        assert res.latency_ms < 200.0
    finally:
        adapter.close()
