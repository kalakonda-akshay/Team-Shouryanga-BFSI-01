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

    from policy.auth import issue_jwt

    owner_headers = {"Authorization": f"Bearer {issue_jwt(username='akshay', role='Owner')}"}

    sup_tok = json.loads(
        asyncio.run(login_endpoint(_FakeRequest({"username": "support_ravi"}, headers=owner_headers))).body
    )["access_token"]
    ana_tok = json.loads(
        asyncio.run(login_endpoint(_FakeRequest({"username": "analyst_kavya"}, headers=owner_headers))).body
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

    # Audit chain verifies intact (authenticated)
    auth_sup = {"Authorization": f"Bearer {sup_tok}"}
    ver_resp = asyncio.run(audit_verify_endpoint(_FakeRequest(headers=auth_sup)))
    assert json.loads(ver_resp.body)["valid"] is True

    # Leak score via API is 0 leaks (authenticated)
    leak_resp = asyncio.run(leak_score_endpoint(_FakeRequest(query_params={"limit": "5"}, headers=auth_sup)))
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
                headers=owner_headers,
            )
        )
    )
    assert bad_ttl.status_code == 400

    bad_limit = asyncio.run(
        leak_score_endpoint(_FakeRequest(query_params={"limit": "500"}, headers=auth_sup))
    )
    assert bad_limit.status_code == 400


def test_api_security_hardening() -> None:
    from types import SimpleNamespace
    from starlette.responses import JSONResponse

    from app.api import _RateLimitAndBodySizeMiddleware, _SecurityHeadersMiddleware

    # Malformed JSON returns 400 instead of 500
    class _BadJsonRequest(_FakeRequest):
        async def json(self) -> dict[str, Any]:
            raise json.JSONDecodeError("bad", "{not-json", 0)

    bad_json = asyncio.run(login_endpoint(_BadJsonRequest()))
    assert bad_json.status_code == 400

    # Branch scope injection attempt is rejected with 400
    bad_branch = asyncio.run(
        login_endpoint(_FakeRequest({"username": "support_ravi", "branch": "BR001' OR '1'='1"}))
    )
    assert bad_branch.status_code == 400

    # OWASP security headers present on middleware responses
    sec_mw = _SecurityHeadersMiddleware(app=lambda s, r, se: None)

    async def _ok_next(_req: Any) -> JSONResponse:
        return JSONResponse({"ok": True})

    sec_resp = asyncio.run(sec_mw.dispatch(_FakeRequest(), _ok_next))
    assert sec_resp.headers.get("x-content-type-options") == "nosniff"
    assert sec_resp.headers.get("x-frame-options") == "DENY"
    assert sec_resp.headers.get("cache-control") == "no-store"
    assert "max-age=31536000" in sec_resp.headers.get("strict-transport-security", "")
    assert "default-src 'self'" in sec_resp.headers.get("content-security-policy", "")
    assert sec_resp.headers.get("referrer-policy") == "no-referrer"
    assert "geolocation=()" in sec_resp.headers.get("permissions-policy", "")

    # Oversized payload (> 64 KB) rejected with 413
    rl_mw = _RateLimitAndBodySizeMiddleware(app=lambda s, r, se: None)
    oversized_req = SimpleNamespace(
        headers={"content-length": "999999"},
        url=SimpleNamespace(path="/auth/login"),
        client=SimpleNamespace(host="203.0.113.10"),
    )
    oversized_resp = asyncio.run(rl_mw.dispatch(oversized_req, _ok_next))
    assert oversized_resp.status_code == 413

    # Sensitive endpoint rate limiting triggers 429 after 20 requests
    rl_req = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.99"},
        url=SimpleNamespace(path="/auth/login"),
        client=SimpleNamespace(host="203.0.113.99"),
    )
    statuses = [asyncio.run(rl_mw.dispatch(rl_req, _ok_next)).status_code for _ in range(22)]
    assert statuses.count(200) == 20
    assert statuses.count(429) == 2


def test_api_new_governance_endpoints(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import app.api as api_mod

    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "gov_audit.jsonl"))
    monkeypatch.setattr(api_mod, "CATALOG_PATH", tmp_path / "catalog.yaml")

    from policy.auth import issue_jwt

    owner_headers = {"Authorization": f"Bearer {issue_jwt(username='akshay', role='Owner')}"}
    tok = json.loads(
        asyncio.run(login_endpoint(_FakeRequest({"username": "support_ravi"}, headers=owner_headers))).body
    )["access_token"]
    auth_headers = {"Authorization": f"Bearer {tok}"}

    # Unauthenticated governance routes must reject with 401
    assert asyncio.run(api_mod.local_policy_endpoint(_FakeRequest())).status_code == 401
    assert asyncio.run(api_mod.audit_logs_endpoint(_FakeRequest())).status_code == 401
    assert asyncio.run(api_mod.agents_run_endpoint(_FakeRequest())).status_code == 401
    assert asyncio.run(api_mod.catalog_endpoint(_FakeRequest())).status_code == 401

    # Policy endpoint returns roles
    pol_resp = asyncio.run(api_mod.local_policy_endpoint(_FakeRequest(headers=auth_headers)))
    assert pol_resp.status_code == 200
    assert "roles" in json.loads(pol_resp.body)

    # Break-glass grant -> revoke lifecycle (Owner-authorized)
    grant_resp = asyncio.run(
        break_glass_endpoint(
            _FakeRequest(
                {"ticket_id": "INC-99", "reason": "Judge demo", "ttl_minutes": 10, "target_user": "support_ravi"},
                headers=owner_headers,
            )
        )
    )
    assert grant_resp.status_code == 200
    revoke_resp = asyncio.run(
        api_mod.break_glass_revoke_endpoint(_FakeRequest({"target_user": "support_ravi"}, headers=owner_headers))
    )
    assert revoke_resp.status_code == 200
    assert json.loads(revoke_resp.body)["revoked"] is True

    # Catalog rescan writes catalog to temp path cleanly (Owner-authorized)
    rescan_resp = asyncio.run(
        api_mod.catalog_rescan_endpoint(
            _FakeRequest(query_params={"backend": "sqlite"}, headers=owner_headers)
        )
    )
    assert rescan_resp.status_code == 200
    assert json.loads(rescan_resp.body)["tables_scanned"] == 9

    # Audit logs endpoint returns recent entries
    logs_resp = asyncio.run(api_mod.audit_logs_endpoint(_FakeRequest(query_params={"limit": "10"}, headers=auth_headers)))
    assert logs_resp.status_code == 200
    assert len(json.loads(logs_resp.body)["entries"]) >= 2

    # Agents run endpoint returns all 4 agents
    agents_resp = asyncio.run(
        api_mod.agents_run_endpoint(_FakeRequest(query_params={"backend": "sqlite", "limit": "5"}, headers=auth_headers))
    )
    assert agents_resp.status_code == 200
    agents_data = json.loads(agents_resp.body)
    assert len(agents_data["agents"]) == 4


def test_api_akshay_owner_login(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import app.api as api_mod

    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "akshay_audit.jsonl"))

    # Missing AKSHAY_PASSWORD fails closed with 503
    monkeypatch.delenv("AKSHAY_PASSWORD", raising=False)
    unconf = asyncio.run(
        api_mod.akshay_login_endpoint(_FakeRequest({"username": "akshay", "password": "x"}))
    )
    assert unconf.status_code == 503

    monkeypatch.setenv("AKSHAY_PASSWORD", "test_akshay_secret_99")

    # Wrong username rejected (401)
    bad_user = asyncio.run(
        api_mod.akshay_login_endpoint(
            _FakeRequest({"username": "admin_anita", "password": "test_akshay_secret_99"})
        )
    )
    assert bad_user.status_code == 401

    # Wrong password rejected (401)
    bad_pw = asyncio.run(
        api_mod.akshay_login_endpoint(_FakeRequest({"username": "akshay", "password": "wrong"}))
    )
    assert bad_pw.status_code == 401

    # Valid akshay credentials issue real HS256 JWT
    ok = asyncio.run(
        api_mod.akshay_login_endpoint(
            _FakeRequest({"username": "akshay", "password": "test_akshay_secret_99"})
        )
    )
    assert ok.status_code == 200
    tok = json.loads(ok.body)["access_token"]

    ver = asyncio.run(
        api_mod.akshay_verify_endpoint(_FakeRequest(headers={"Authorization": f"Bearer {tok}"}))
    )
    assert ver.status_code == 200
    assert json.loads(ver.body)["username"] == "akshay"

    # Other users' JWTs are forbidden on /auth/akshay/verify (403)
    owner_headers = {"Authorization": f"Bearer {tok}"}
    other_tok = json.loads(
        asyncio.run(login_endpoint(_FakeRequest({"username": "support_ravi"}, headers=owner_headers))).body
    )["access_token"]
    forbid = asyncio.run(
        api_mod.akshay_verify_endpoint(
            _FakeRequest(headers={"Authorization": f"Bearer {other_tok}"})
        )
    )
    assert forbid.status_code == 403


def test_api_mysql_fallback_and_catalog_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import app.api as api_mod

    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "ov_audit.jsonl"))
    tmp_cat = tmp_path / "catalog.yaml"
    tmp_ovr = tmp_path / "overrides.yaml"
    shutil.copy("config/catalog.yaml", tmp_cat)
    monkeypatch.setattr(api_mod, "CATALOG_PATH", tmp_cat)
    monkeypatch.setattr(api_mod, "OVERRIDES_PATH", tmp_ovr)

    from policy.auth import issue_jwt

    # Passwordless Admin persona login must fail with 401
    unauth_admin = asyncio.run(login_endpoint(_FakeRequest({"username": "admin_anita"})))
    assert unauth_admin.status_code == 401

    owner_tok = issue_jwt(username="akshay", role="Owner")
    tok = json.loads(
        asyncio.run(
            login_endpoint(
                _FakeRequest(
                    {"username": "admin_anita"},
                    headers={"Authorization": f"Bearer {owner_tok}"},
                )
            )
        ).body
    )["access_token"]
    auth = {"Authorization": f"Bearer {tok}"}

    # Unreachable MySQL server returns clean 503 instead of 500
    mysql_resp = asyncio.run(
        api_mod.catalog_endpoint(_FakeRequest(query_params={"backend": "mysql"}, headers=auth))
    )
    assert mysql_resp.status_code == 503
    assert "mysql backend unavailable" in json.loads(mysql_resp.body)["error"]

    # Manual tag override updates overrides.yaml and catalog.yaml
    ov_resp = asyncio.run(
        api_mod.catalog_override_endpoint(
            _FakeRequest(
                {
                    "table": "customers",
                    "column": "city",
                    "tag": "PII_MEDIUM",
                    "sub_type": "city_custom",
                    "reason": "Test override",
                },
                headers=auth,
            )
        )
    )
    assert ov_resp.status_code == 200
    assert json.loads(ov_resp.body)["updated"] is True
    assert tmp_ovr.exists()

    # Rescan preserves manual override via flat table.column key
    rescan_resp = asyncio.run(
        api_mod.catalog_rescan_endpoint(_FakeRequest(query_params={"backend": "sqlite"}, headers=auth))
    )
    assert rescan_resp.status_code == 200
    cat_after = json.loads(
        asyncio.run(api_mod.catalog_endpoint(_FakeRequest(query_params={"backend": "sqlite"}, headers=auth))).body
    )["catalog"]
    assert cat_after["tables"]["customers"]["columns"]["city"]["tag"] == "PII_MEDIUM"
    assert cat_after["tables"]["customers"]["columns"]["city"]["overridden"] is True


def test_api_policy_update(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import shutil
    import app.api as api_mod
    from policy.auth import issue_jwt

    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "pol_audit.jsonl"))
    tmp_pol = tmp_path / "policy.yaml"
    shutil.copy("config/policy.yaml", tmp_pol)
    monkeypatch.setattr(api_mod, "POLICY_PATH", tmp_pol)

    owner_tok = issue_jwt(username="akshay", role="Owner")
    auth = {"Authorization": f"Bearer {owner_tok}"}

    bad = asyncio.run(
        api_mod.policy_update_endpoint(
            _FakeRequest({"role": "Support", "tag": "PII_HIGH", "action": "drop_table"}, headers=auth)
        )
    )
    assert bad.status_code == 400

    ok = asyncio.run(
        api_mod.policy_update_endpoint(
            _FakeRequest({"role": "Support", "tag": "PII_MEDIUM", "action": "redact"}, headers=auth)
        )
    )
    assert ok.status_code == 200
    assert json.loads(ok.body)["action"] == "redact"
    pol_after = json.loads(asyncio.run(api_mod.local_policy_endpoint(_FakeRequest(headers=auth))).body)
    assert pol_after["roles"]["Support"]["tags"]["PII_MEDIUM"]["default"] == "redact"


def test_api_rbac_privilege_escalation_and_branch_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import app.api as api_mod
    from policy.auth import issue_jwt

    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "rbac_audit.jsonl"))
    monkeypatch.setenv("AKSHAY_PASSWORD", "test_pw_123")

    # Unauthenticated persona switch must fail with 401 when Owner login is enabled
    assert asyncio.run(login_endpoint(_FakeRequest({"username": "support_ravi"}))).status_code == 401

    sup_headers = {"Authorization": f"Bearer {issue_jwt(username='support_ravi', role='Support')}"}

    # Low-privilege roles cannot escalate via break-glass, policy update, catalog override, or rescan
    assert asyncio.run(
        break_glass_endpoint(_FakeRequest({"ticket_id": "INC-1", "reason": "self", "ttl_minutes": 10}, headers=sup_headers))
    ).status_code == 403
    assert asyncio.run(
        api_mod.policy_update_endpoint(_FakeRequest({"role": "Support", "tag": "PII_HIGH", "action": "show"}, headers=sup_headers))
    ).status_code == 403
    assert asyncio.run(
        api_mod.catalog_override_endpoint(_FakeRequest({"table": "customers", "column": "city", "tag": "NONE"}, headers=sup_headers))
    ).status_code == 403
    assert asyncio.run(
        api_mod.catalog_rescan_endpoint(_FakeRequest(query_params={"backend": "sqlite"}, headers=sup_headers))
    ).status_code == 403

    # Branch-level isolation scopes related tables (cards, transactions) via EXISTS
    owner_headers = {"Authorization": f"Bearer {issue_jwt(username='akshay', role='Owner')}"}
    scoped_tok = json.loads(
        asyncio.run(login_endpoint(_FakeRequest({"username": "support_ravi", "branch": "BR001"}, headers=owner_headers))).body
    )["access_token"]
    cards_resp = asyncio.run(
        query_endpoint(
            _FakeRequest(
                {"sql": 'SELECT "CARD_REF", "CARD_NO" FROM cards LIMIT 10'},
                headers={"Authorization": f"Bearer {scoped_tok}"},
            )
        )
    )
    assert cards_resp.status_code == 200
    assert "EXISTS" in json.loads(cards_resp.body)["rewritten_sql"]
