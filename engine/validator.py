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

    # Collect CTE names and reject any CTE shadowing a real table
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

    # Validate functions against allow-list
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


def validate_aggregates(
    ast: exp.Expression,
    tables: list[str],
    catalog: dict[str, Any],
    policy: Any,
    role: str,
) -> None:
    """Reject SUM/AVG/MIN/MAX on banded or hashed columns for non-Admin roles."""
    if policy.is_admin(role):
        return

    catalog_tables = {t.lower(): t for t in catalog.get("tables", {}).keys()}
    alias_to_table: dict[str, str] = {}
    for tbl in ast.find_all(exp.Table):
        t_lower = (tbl.name or "").lower()
        if t_lower in catalog_tables:
            canonical = catalog_tables[t_lower]
            alias_to_table[(tbl.alias_or_name or canonical).lower()] = canonical

    def _col_action(table_name: str, col_name: str) -> str | None:
        cols = catalog.get("tables", {}).get(table_name, {}).get("columns", {})
        for cname, meta in cols.items():
            if cname.lower() == col_name.lower():
                return policy.resolve_action(role, meta.get("tag"), meta.get("sub_type", "general"))
        return None

    for agg in ast.find_all(*_RESTRICTED_AGGREGATES):
        agg_name = (agg.sql_name() or type(agg).__name__).upper()
        for col in agg.find_all(exp.Column):
            if col.table:
                target_table = alias_to_table.get(col.table.lower())
                candidate_tables = [target_table] if target_table else []
            else:
                candidate_tables = list(dict.fromkeys(tables))

            for tname in candidate_tables:
                action = _col_action(tname, col.name)
                if action in {"band", "hash"}:
                    raise QueryValidationError(
                        f"Aggregate {agg_name}() is not allowed on {action}-masked column '{col.name}'."
                    )
