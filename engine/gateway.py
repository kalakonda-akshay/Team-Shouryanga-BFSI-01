"""MaskingGateway: validates, rewrites, executes read-only, and audits every query."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from adapters.base import DatabaseAdapter
from audit.logger import AuditLogger
from engine.rewriter import rewrite_query
from engine.validator import QueryValidationError, validate_aggregates, validate_query
from policy.masks import get_masking_salt
from policy.policy_loader import Policy


@dataclass(frozen=True)
class QueryResult:
    """Result returned by MaskingGateway.execute()."""

    columns: list[str]
    rows: list[tuple[Any, ...]]
    rewritten_sql: str
    tables: list[str]
    row_count: int
    latency_ms: float


class MaskingGateway:
    """Central gateway enforcing dynamic role-based masking and audit logging."""

    def __init__(
        self,
        adapter: DatabaseAdapter,
        catalog: dict[str, Any],
        policy: Policy,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.adapter = adapter
        self.catalog = catalog
        self.policy = policy
        self.audit_logger = audit_logger or AuditLogger()
        get_masking_salt()

    def execute(self, sql: str, user: str, role: str) -> QueryResult:
        """Validate, rewrite, execute, and audit a single SELECT query."""
        t0 = time.perf_counter()
        if role not in self.policy.roles:
            latency = (time.perf_counter() - t0) * 1000
            self.audit_logger.log(
                user=user,
                role=role,
                dialect=self.adapter.dialect,
                status="rejected",
                original_query=sql,
                rewritten_query=None,
                tables=[],
                row_count=None,
                latency_ms=latency,
                error=f"Unknown role '{role}'",
            )
            raise QueryValidationError(f"Unknown role '{role}'.")

        try:
            validated = validate_query(sql, self.catalog, dialect=self.adapter.dialect)
            validate_aggregates(
                validated.ast,
                validated.tables,
                self.catalog,
                self.policy,
                role,
            )
        except QueryValidationError as exc:
            latency = (time.perf_counter() - t0) * 1000
            self.audit_logger.log(
                user=user,
                role=role,
                dialect=self.adapter.dialect,
                status="rejected",
                original_query=sql,
                rewritten_query=None,
                tables=[],
                row_count=None,
                latency_ms=latency,
                error=str(exc),
            )
            raise

        rewritten = rewrite_query(
            ast=validated.ast,
            cte_names=validated.cte_names,
            catalog=self.catalog,
            policy=self.policy,
            role=role,
            dialect=self.adapter.dialect,
        )

        try:
            columns, rows = self.adapter.execute_readonly(rewritten)
        except Exception as exc:
            latency = (time.perf_counter() - t0) * 1000
            safe_err = (
                str(exc)
                if self.policy.is_admin(role)
                else "Database execution error (details hidden for non-Admin role)."
            )
            self.audit_logger.log(
                user=user,
                role=role,
                dialect=self.adapter.dialect,
                status="error",
                original_query=sql,
                rewritten_query=rewritten,
                tables=validated.tables,
                row_count=None,
                latency_ms=latency,
                error=safe_err,
            )
            raise QueryValidationError(safe_err) from exc

        latency = (time.perf_counter() - t0) * 1000
        self.audit_logger.log(
            user=user,
            role=role,
            dialect=self.adapter.dialect,
            status="allowed",
            original_query=sql,
            rewritten_query=rewritten,
            tables=validated.tables,
            row_count=len(rows),
            latency_ms=latency,
        )
        return QueryResult(
            columns=columns,
            rows=rows,
            rewritten_sql=rewritten,
            tables=validated.tables,
            row_count=len(rows),
            latency_ms=round(latency, 2),
        )
