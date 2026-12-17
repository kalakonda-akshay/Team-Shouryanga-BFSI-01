"""Thin REST API over MaskingGateway using Starlette (no extra dependencies)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from adapters.sqlite_adapter import SQLiteAdapter
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway, find_unscanned_columns
from engine.leak_check import compute_leak_score
from engine.validator import QueryValidationError
from policy.masks import get_masking_salt
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog

load_dotenv()

DEFAULT_SQLITE_PATH = "B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db"
CATALOG_PATH = Path("config/catalog.yaml")
POLICY_PATH = Path("config/policy.yaml")


def _get_adapter(backend: str):
    if backend == "sqlite":
        return SQLiteAdapter(os.environ.get("SQLITE_DB_PATH", DEFAULT_SQLITE_PATH))
    if backend == "postgres":
        from adapters.postgres_adapter import PostgresAdapter

        dsn = os.environ.get(
            "POSTGRES_DSN",
            "postgresql://postgres:postgres@127.0.0.1:5432/saffron_bank",
        )
        return PostgresAdapter(dsn)
    raise ValueError(f"Unsupported backend: {backend}")


def _audit_logger() -> AuditLogger:
    return AuditLogger(os.environ.get("AUDIT_LOG_PATH", "audit_logs/audit.jsonl"))


async def health(_request: Request) -> JSONResponse:
    """Health check verifying MASKING_SALT is configured."""
    get_masking_salt()
    return JSONResponse({"status": "ok", "service": "saffron-masking-gateway"})


async def query_endpoint(request: Request) -> JSONResponse:
    """Execute a masked SELECT query for the given user and role."""
    body: dict[str, Any] = await request.json()
    sql = str(body.get("sql", ""))
    role = str(body.get("role", ""))
    user = str(body.get("user", f"api_{role.lower()}"))
    backend = str(body.get("backend", "sqlite"))

    adapter = _get_adapter(backend)
    try:
        gw = MaskingGateway(
            adapter=adapter,
            catalog=load_catalog(CATALOG_PATH),
            policy=load_policy(POLICY_PATH),
            audit_logger=_audit_logger(),
        )
        res = gw.execute(sql, user=user, role=role)
        return JSONResponse(
            {
                "columns": res.columns,
                "rows": [list(r) for r in res.rows],
                "row_count": res.row_count,
                "latency_ms": res.latency_ms,
                "tables": res.tables,
                "rewritten_sql": res.rewritten_sql,
            }
        )
    except QueryValidationError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    finally:
        adapter.close()


async def catalog_endpoint(request: Request) -> JSONResponse:
    """Return the current tag catalog and any unscanned-column alarms."""
    backend = request.query_params.get("backend", "sqlite")
    cat = load_catalog(CATALOG_PATH)
    adapter = _get_adapter(backend)
    try:
        alarms = [f"{t}.{c}" for t, c in find_unscanned_columns(adapter, cat)]
    finally:
        adapter.close()
    return JSONResponse({"catalog": cat, "unscanned_alarms": alarms})


async def audit_verify_endpoint(_request: Request) -> JSONResponse:
    """Verify the tamper-evident audit hash chain."""
    return JSONResponse(_audit_logger().verify_chain())


async def leak_score_endpoint(request: Request) -> JSONResponse:
    """Run automated leak-score check across all catalog tables."""
    backend = request.query_params.get("backend", "sqlite")
    limit = int(request.query_params.get("limit", "10"))
    adapter = _get_adapter(backend)
    try:
        report = compute_leak_score(
            adapter,
            load_catalog(CATALOG_PATH),
            load_policy(POLICY_PATH),
            _audit_logger(),
            sample_limit=limit,
        )
        return JSONResponse(report)
    finally:
        adapter.close()


app = Starlette(
    routes=[
        Route("/health", health, methods=["GET"]),
        Route("/query", query_endpoint, methods=["POST"]),
        Route("/catalog", catalog_endpoint, methods=["GET"]),
        Route("/audit/verify", audit_verify_endpoint, methods=["GET"]),
        Route("/leak-score", leak_score_endpoint, methods=["GET"]),
    ]
)
