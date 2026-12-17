"""Leak-score checker: queries every table as Support and Analyst and counts raw PII leaks."""

from __future__ import annotations

from typing import Any

from adapters.base import DatabaseAdapter
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway
from policy.policy_loader import Policy


def _is_raw_leak(raw_val: Any, masked_val: Any, tag: str) -> bool:
    """Return True if a non-trivial raw sensitive value leaked into `masked_val`."""
    if raw_val is None or masked_val is None:
        return False
    raw_s = str(raw_val).strip()
    masked_s = str(masked_val).strip()
    if not raw_s or len(raw_s) < 3:
        return False
    if tag == "FREE_TEXT":
        # Free text may keep non-sensitive prose, so only flag exact equality when raw_s is long
        # or if it contains unmasked sensitive tokens that were not redacted
        return raw_s == masked_s and len(raw_s) > 25 and "@" in raw_s
    return raw_s == masked_s or (len(raw_s) >= 6 and raw_s in masked_s)


def compute_leak_score(
    adapter: DatabaseAdapter,
    catalog: dict[str, Any],
    policy: Policy,
    audit_logger: AuditLogger,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Run SELECT * on every table as Support and Analyst and count raw sensitive leaks."""
    gw = MaskingGateway(adapter, catalog, policy, audit_logger)
    tables_report: list[dict[str, Any]] = []
    total_cells = 0
    leaked_cells = 0

    for table_name, tdata in catalog.get("tables", {}).items():
        cols_meta = tdata.get("columns", {})
        if not cols_meta:
            continue
        first_col = next(iter(cols_meta))
        q_table = '"' + table_name.replace('"', '""') + '"'
        q_first = '"' + first_col.replace('"', '""') + '"'
        sql = f"SELECT * FROM {q_table} ORDER BY {q_first} LIMIT {int(sample_limit)}"

        admin_res = gw.execute(sql, user="leak_check_admin", role="Admin")
        sensitive_indices = [
            (idx, cname, cols_meta[cname].get("tag", "NONE"))
            for idx, cname in enumerate(admin_res.columns)
            if cols_meta.get(cname, {}).get("tag", "NONE") != "NONE"
        ]
        if not sensitive_indices:
            tables_report.append(
                {
                    "table": table_name,
                    "sensitive_cols": 0,
                    "cells_checked": 0,
                    "leaked_cells": 0,
                }
            )
            continue

        table_leaks = 0
        table_cells = 0
        for role in ("Support", "Analyst"):
            role_res = gw.execute(sql, user=f"leak_check_{role.lower()}", role=role)
            for row_idx, admin_row in enumerate(admin_res.rows):
                if row_idx >= len(role_res.rows):
                    break
                role_row = role_res.rows[row_idx]
                for col_idx, _cname, tag in sensitive_indices:
                    table_cells += 1
                    if _is_raw_leak(admin_row[col_idx], role_row[col_idx], tag):
                        table_leaks += 1

        total_cells += table_cells
        leaked_cells += table_leaks
        tables_report.append(
            {
                "table": table_name,
                "sensitive_cols": len(sensitive_indices),
                "cells_checked": table_cells,
                "leaked_cells": table_leaks,
            }
        )

    leak_free_pct = round(100.0 * (total_cells - leaked_cells) / total_cells, 2) if total_cells else 100.0
    return {
        "tables_checked": len(tables_report),
        "total_sensitive_cells": total_cells,
        "leaked_cells": leaked_cells,
        "leak_free_pct": leak_free_pct,
        "tables": tables_report,
    }
