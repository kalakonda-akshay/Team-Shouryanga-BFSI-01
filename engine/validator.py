"""AST-based SQL query validator enforcing single-SELECT and function allow-list."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError


class QueryValidationError(ValueError):
    """Raised when a query violates security or analysis rules."""


ALLOWED_FUNCTIONS: frozenset[str] = frozenset(
    {
        "COUNT",
        "SUM",
        "AVG",
        "MIN",
        "MAX",
        "COALESCE",
        "IFNULL",
        "NULLIF",
        "CAST",
        "TRY_CAST",
        "CASE",
        "IF",
        "SUBSTR",
        "SUBSTRING",
        "LENGTH",
        "CHAR_LENGTH",
        "LOWER",
        "UPPER",
        "TRIM",
        "LTRIM",
        "RTRIM",
        "REPLACE",
        "INSTR",
        "ABS",
        "ROUND",
        "FLOOR",
        "CEIL",
        "CEILING",
        "DATE",
        "STRFTIME",
        "TO_CHAR",
        "EXTRACT",
        "CONCAT",
        "IIF",
        "TYPEOF",
        "JSON_EXTRACT",
    }
)

FORBIDDEN_SCHEMAS: frozenset[str] = frozenset(
    {"pg_catalog", "information_schema", "sys", "mysql", "performance_schema"}
)

FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.Command,
    exp.Pragma,
    exp.Into,
    exp.Lock,
)


@dataclass(frozen=True)
class ValidatedQuery:
    """Validated AST and list of base tables referenced."""

    ast: exp.Expression
    tables: list[str]
    cte_names: set[str]


def validate_query(
    sql: str,
    catalog: dict[str, Any],
    dialect: str = "sqlite",
) -> ValidatedQuery:
    """Parse and validate `sql` against security rules and `catalog` (fail-closed)."""
    if not sql or not sql.strip():
        raise QueryValidationError("Empty query is not allowed.")

    try:
        statements = sqlglot.parse(sql, read=dialect)
    except ParseError as exc:
        raise QueryValidationError(f"Query could not be parsed: {exc}") from exc

    if len(statements) != 1 or statements[0] is None:
        raise QueryValidationError("Only a single SELECT statement is allowed.")

    ast = statements[0]
    if not isinstance(ast, (exp.Select, exp.Union)):
        raise QueryValidationError(
            f"Only SELECT queries are allowed (got {type(ast).__name__})."
        )

    # Check for forbidden AST nodes anywhere in the tree
    for node in ast.walk():
        if isinstance(node, FORBIDDEN_NODES):
            raise QueryValidationError(
                f"Forbidden SQL construct: {type(node).__name__}."
            )

    # Collect CTE names and reject any CTE shadowing a real table:
    # otherwise a query like `WITH cards AS (SELECT 1) SELECT * FROM cards`
    # could trick the rewriter into skipping the real `cards` table.
    catalog_tables = {t.lower(): t for t in catalog.get("tables", {}).keys()}
    cte_names: set[str] = set()
    for cte in ast.find_all(exp.CTE):
        alias = cte.alias_or_name
        if alias:
            alias_lower = alias.lower()
            if alias_lower in catalog_tables:
                raise QueryValidationError(
                    f"CTE name '{alias}' shadows a real table and is not allowed."
                )
            cte_names.add(alias_lower)

    # Validate functions against allow-list (skip boolean connectors like AND/OR/NOT,
    # which sqlglot represents as Func subclasses).
    for func in ast.find_all(exp.Func):
        if isinstance(func, (exp.Connector, exp.Not)):
            continue
        fname = (func.sql_name() or func.name or "").upper()
        if fname not in ALLOWED_FUNCTIONS:
            raise QueryValidationError(f"Function '{fname}' is not in the allow-list.")

    # Validate all table references against catalog (fail-closed)
    referenced_tables: list[str] = []

    for tbl in ast.find_all(exp.Table):
        schema_name = (tbl.db or "").lower()
        tbl_name = (tbl.name or "").lower()

        if schema_name in FORBIDDEN_SCHEMAS:
            raise QueryValidationError(f"Access to system schema '{schema_name}' is forbidden.")
        if tbl_name.startswith(("sqlite_", "pg_")):
            raise QueryValidationError(f"Access to system table '{tbl.name}' is forbidden.")

        if tbl_name in cte_names and not schema_name:
            continue

        if tbl_name not in catalog_tables:
            raise QueryValidationError(
                f"Table '{tbl.name}' is not in the scanned catalog (fail-closed)."
            )
        referenced_tables.append(catalog_tables[tbl_name])

    return ValidatedQuery(ast=ast, tables=referenced_tables, cte_names=cte_names)


_RESTRICTED_AGGREGATES = (exp.Sum, exp.Avg, exp.Min, exp.Max)
_SUM_AVG_AGGREGATES = (exp.Sum, exp.Avg)


def _merge_action(a: str, b: str) -> str:
    """Combine two masking actions conservatively (non-show overrides show)."""
    if a == "show":
        return b
    if b == "show":
        return a
    if "band" in (a, b):
        return "band"
    if "hash" in (a, b):
        return "hash"
    return a


def _table_col_actions(
    table_name: str, catalog: dict[str, Any], policy: Any, role: str
) -> dict[str, str]:
    cols = catalog.get("tables", {}).get(table_name, {}).get("columns", {})
    return {
        cname.lower(): policy.resolve_action(role, meta.get("tag"), meta.get("sub_type", "general"))
        for cname, meta in cols.items()
    }


def _inspect_select_aggregates(
    node: exp.Expression,
    cte_outputs: dict[str, dict[str, str]],
    catalog: dict[str, Any],
    policy: Any,
    role: str,
) -> dict[str, str]:
    """Recursively validate aggregates and return {output_col_lower: action} for `node`."""
    if isinstance(node, exp.Union):
        left_out = _inspect_select_aggregates(node.left, cte_outputs, catalog, policy, role)
        right_out = _inspect_select_aggregates(node.right, cte_outputs, catalog, policy, role)
        merged = dict(left_out)
        for k, v in right_out.items():
            merged[k] = _merge_action(merged.get(k, "show"), v)
        return merged

    if not isinstance(node, exp.Select):
        return {}

    local_ctes = dict(cte_outputs)
    with_clause = node.args.get("with_")
    if with_clause is not None:
        for cte in with_clause.expressions:
            alias = (cte.alias_or_name or "").lower()
            if alias and cte.this is not None:
                local_ctes[alias] = _inspect_select_aggregates(
                    cte.this, local_ctes, catalog, policy, role
                )

    catalog_tables = {t.lower(): t for t in catalog.get("tables", {}).keys()}
    alias_actions: dict[str, dict[str, str]] = {}
    all_actions: dict[str, str] = {}

    # Collect sources in this SELECT's immediate FROM / JOIN
    for sub in node.find_all(exp.Subquery):
        if sub.find_ancestor(exp.Select) is not node:
            continue
        if sub.this is not None:
            sub_out = _inspect_select_aggregates(sub.this, local_ctes, catalog, policy, role)
            s_alias = (sub.alias_or_name or "").lower()
            if s_alias:
                alias_actions[s_alias] = sub_out
            for k, v in sub_out.items():
                all_actions[k] = _merge_action(all_actions.get(k, "show"), v)

    for tbl in node.find_all(exp.Table):
        if tbl.find_ancestor(exp.Select) is not node:
            continue
        t_lower = (tbl.name or "").lower()
        t_alias = (tbl.alias_or_name or t_lower).lower()
        if t_lower in local_ctes and not tbl.db:
            t_out = local_ctes[t_lower]
        elif t_lower in catalog_tables:
            t_out = _table_col_actions(catalog_tables[t_lower], catalog, policy, role)
        else:
            continue
        alias_actions[t_alias] = t_out
        for k, v in t_out.items():
            all_actions[k] = _merge_action(all_actions.get(k, "show"), v)

    # Also inspect any nested scalar/WHERE subqueries inside this SELECT
    for sub in node.find_all(exp.Subquery):
        if sub.find_ancestor(exp.Select) is node and sub.parent not in (
            node.args.get("from_"),
            *(node.args.get("joins") or []),
        ):
            if sub.this is not None:
                _inspect_select_aggregates(sub.this, local_ctes, catalog, policy, role)

    # Check aggregates belonging directly to this SELECT
    for agg in node.find_all(*_RESTRICTED_AGGREGATES):
        if agg.find_ancestor(exp.Select) is not node:
            continue
        agg_name = (agg.sql_name() or type(agg).__name__).upper()
        for col in agg.find_all(exp.Column):
            if col.table:
                action = alias_actions.get(col.table.lower(), {}).get(col.name.lower(), "redact")
            else:
                action = all_actions.get(col.name.lower(), "show")

            if isinstance(agg, _SUM_AVG_AGGREGATES) and action != "show":
                raise QueryValidationError(
                    f"Aggregate {agg_name}() is not allowed on masked ({action}) column '{col.name}'."
                )
            if action in {"band", "hash"}:
                raise QueryValidationError(
                    f"Aggregate {agg_name}() is not allowed on {action}-masked column '{col.name}'."
                )

    # Compute output column actions for outer queries / CTEs
    out_actions: dict[str, str] = {}
    for expr in node.expressions:
        if isinstance(expr, exp.Star):
            for k, v in all_actions.items():
                out_actions[k] = _merge_action(out_actions.get(k, "show"), v)
            continue
        out_name = (expr.alias_or_name or "").lower()
        if not out_name:
            continue
        col_action = "show"
        for col in expr.find_all(exp.Column):
            if col.table:
                act = alias_actions.get(col.table.lower(), {}).get(col.name.lower(), "redact")
            else:
                act = all_actions.get(col.name.lower(), "show")
            col_action = _merge_action(col_action, act)
        out_actions[out_name] = col_action
    return out_actions


def validate_aggregates(
    ast: exp.Expression,
    tables: list[str],
    catalog: dict[str, Any],
    policy: Any,
    role: str,
) -> None:
    """Reject SUM/AVG on any masked column and MIN/MAX on banded/hashed columns for non-Admins."""
    if policy.is_admin(role):
        return
    _inspect_select_aggregates(ast, {}, catalog, policy, role)
