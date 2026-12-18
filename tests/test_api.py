"""Tests for the thin REST API over MaskingGateway."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from app.api import (
    audit_verify_endpoint,
    break_glass_endpoint,
    health,
    leak_score_endpoint,
    login_endpoint,
    query_endpoint,
)


class _FakeRequest:
    def __init__(
        self,
        body: dict[str, Any] | None = None,
        query_params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._body = body or {}
        self.query_params = query_params or {}
        self.headers = headers or {}

    async def json(self) -> dict[str, Any]:
        return self._body


def test_api_health_and_query_masking_and_rejection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "api_audit.jsonl"))

    h_resp = asyncio.run(health(_FakeRequest()))
    assert h_resp.status_code == 200
    assert json.loads(h_resp.body)["status"] == "ok"

    # Unauthenticated query must be rejected (401)
    unauth = asyncio.run(
        query_endpoint(_FakeRequest({"sql": 'SELECT "CARD_NO" FROM cards LIMIT 1'}))
    )
    assert unauth.status_code == 401

    sup_tok = json.loads(
        asyncio.run(login_endpoint(_FakeReq_or := _FakeRequest({"username": "support_ravi"}))).body
    )["access_token"]
    ana_tok = json.loads(
        asyncio.run(login_endpoint(_FakeRequest({"username": "analyst_kavya"}))).body
    )["access_token"]

    # Support gets masked card
    ok_resp = asyncio.run(
        query_endpoint(
            _FakeRequest(
                {"sql": 'SELECT "CARD_REF", "CARD_NO" FROM cards LIMIT 2'},
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
        )
    )
    assert ok_resp.status_code == 200
    data = json.loads(ok_resp.body)
    assert data["row_count"] == 2
    assert "XXXX-XXXX" in data["rows"][0][1]

    # Analyst SUM on banded column is rejected (400)
    bad_resp = asyncio.run(
        query_endpoint(
            _FakeRequest(
                {"sql": "SELECT SUM(curr_bal) FROM accounts"},
                headers={"Authorization": f"Bearer {ana_tok}"},
            )
        )
    )
    assert bad_resp.status_code == 400
    assert "not allowed" in json.loads(bad_resp.body)["error"]

    # Audit chain verifies intact
    ver_resp = asyncio.run(audit_verify_endpoint(_FakeRequest()))
    assert json.loads(ver_resp.body)["valid"] is True

    # Leak score via API is 0 leaks
    leak_resp = asyncio.run(leak_score_endpoint(_FakeRequest(query_params={"limit": "5"})))
    assert json.loads(leak_resp.body)["leaked_cells"] == 0

    # Input bounds validation: invalid backend, oversized SQL, out-of-range TTL / limit
    bad_backend = asyncio.run(
        query_endpoint(
            _FakeRequest(
                {"sql": "SELECT branch_code FROM branches LIMIT 1", "backend": "oracle"},
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
        )
    )
    assert bad_backend.status_code == 400

    too_long = asyncio.run(
        query_endpoint(
            _FakeRequest(
                {"sql": "SELECT " + ("1," * 6000) + "1"},
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
        )
    )
    assert too_long.status_code == 400

    bad_ttl = asyncio.run(
        break_glass_endpoint(
            _FakeRequest(
                {"ticket_id": "INC-1", "reason": "test", "ttl_minutes": 999},
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
        )
    )
    assert bad_ttl.status_code == 400

    bad_limit = asyncio.run(leak_score_endpoint(_FakeRequest(query_params={"limit": "500"})))
    assert bad_limit.status_code == 400
