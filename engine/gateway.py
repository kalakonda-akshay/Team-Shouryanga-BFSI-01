"""MaskingGateway: validates, rewrites, executes read-only, and audits every query."""

from __future__ import annotations

import copy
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


def find_unscanned_columns(
    adapter: DatabaseAdapter, catalog: dict[str, Any], tables: list[str] | None = None
) -> list[tuple[str, str]]:
    """Return [(table, column)] for DB columns missing from `catalog`."""
    target_tables = tables if tables is not None else adapter.list_tables()
    cat_tables = catalog.get("tables", {})
    unscanned: list[tuple[str, str]] = []
    for tname in target_tables:
        if tname not in cat_tables:
            continue
        known = {c.lower() for c in cat_tables[tname].get("columns", {}).keys()}
        for col in adapter.list_columns(tname):
            if col.name.lower() not in known:
                unscanned.append((tname, col.name))
    return unscanned


def _effective_catalog(
    adapter: DatabaseAdapter, catalog: dict[str, Any], tables: list[str]
) -> dict[str, Any]:
    """Return a catalog copy with any newly added DB columns injected as unscanned (tag=None)."""
    missing = find_unscanned_columns(adapter, catalog, tables=list(dict.fromkeys(tables)))
    if not missing:
        return catalog
    eff = copy.deepcopy(catalog)
    for tname, cname in missing:
        eff["tables"][tname]["columns"][cname] = {
            "data_type": "TEXT",
            "tag": None,
            "sub_type": "unscanned",
            "confidence": 0.0,
            "reason": "Unscanned column added after last scan (fail-closed redact)",
            "overridden": False,
        }
    return eff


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
        # Fail fast at startup if MASKING_SALT is missing so we never hash with a weak default.
        get_masking_salt()

    def execute(
        self,
        sql: str,
        user: str,
        role: str,
        row_filter: dict[str, str] | None = None,
    ) -> QueryResult:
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
            # Detect any DB columns added after the last scan and inject them as tag=None
            # so non-Admins get '[REDACTED]' immediately (New Column Alarm).
            eff_catalog = _effective_catalog(self.adapter, self.catalog, validated.tables)
            validate_aggregates(
                validated.ast,
                validated.tables,
                eff_catalog,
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
            catalog=eff_catalog,
            policy=self.policy,
            role=role,
            dialect=self.adapter.dialect,
            row_filter=row_filter,
        )

        try:
            columns, rows = self.adapter.execute_readonly(rewritten)
        except Exception as exc:
            latency = (time.perf_counter() - t0) * 1000
            # Never expose raw database error messages (which may contain cell values) to non-Admins.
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
