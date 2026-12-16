"""SQL query rewriter that replaces base tables with masked subqueries."""

from __future__ import annotations

from typing import Any

from sqlglot import exp

from policy.masks import REDACTED_TOKEN, get_masking_salt
from policy.policy_loader import Policy


def _escape_sql_literal(value: str) -> str:
    return value.replace("'", "''")


def _band_numeric_sql(col_sql: str, sub_type: str) -> str:
    if sub_type == "credit_score":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN {col_sql} < 550 THEN '<550' "
            f"WHEN {col_sql} < 650 THEN '550-649' "
            f"WHEN {col_sql} < 700 THEN '650-699' "
            f"WHEN {col_sql} < 750 THEN '700-749' "
            f"WHEN {col_sql} < 800 THEN '750-799' "
            f"ELSE '800+' END"
        )
    return (
        f"CASE WHEN {col_sql} IS NULL THEN NULL "
        f"WHEN {col_sql} < 0 THEN '<0' "
        f"WHEN {col_sql} < 10000 THEN '0-10K' "
        f"WHEN {col_sql} < 50000 THEN '10K-50K' "
        f"WHEN {col_sql} < 100000 THEN '50K-1L' "
        f"WHEN {col_sql} < 500000 THEN '1L-5L' "
        f"WHEN {col_sql} < 1000000 THEN '5L-10L' "
        f"ELSE '10L+' END"
    )


def _postgres_partial_sql(col_sql: str, sub_type: str) -> str:
    txt = f"CAST({col_sql} AS TEXT)"
    digits = f"REGEXP_REPLACE({txt}, '[^0-9]', '', 'g')"
    if sub_type == "card":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN LENGTH({digits}) >= 8 THEN SUBSTRING({digits} FROM 1 FOR 4) || '-XXXX-XXXX-' || RIGHT({digits}, 4) "
            f"ELSE 'XXXX' END"
        )
    if sub_type in {"aadhaar", "account_no"}:
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN LENGTH({digits}) > 4 THEN REPEAT('X', LENGTH({digits}) - 4) || RIGHT({digits}, 4) "
            f"ELSE REPEAT('X', LENGTH({digits})) END"
        )
    if sub_type == "pan":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE 'XXXXXX' || RIGHT({txt}, 4) END"
    if sub_type == "ssn":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE 'XXX-XX-' || RIGHT({digits}, 4) END"
    if sub_type == "email":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN POSITION('@' IN {txt}) > 0 THEN SUBSTRING({txt} FROM 1 FOR 1) || '***@' || SPLIT_PART({txt}, '@', 2) "
            f"ELSE '***' END"
        )
    if sub_type == "mobile":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE 'XXXXXX' || RIGHT({digits}, 4) END"
    if sub_type == "dob":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE SUBSTRING({txt} FROM 1 FOR 4) || '-XX-XX' END"
    return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE '***' END"


def _postgres_scrub_sql(col_sql: str) -> str:
    expr = f"CAST({col_sql} AS TEXT)"
    expr = f"REGEXP_REPLACE({expr}, '\\y(?:\\d[ -]?){{13,19}}\\y', '[REDACTED_CARD]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '\\y[A-Z]{{5}}\\d{{4}}[A-Z]\\y', '[REDACTED_PAN]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '\\y\\d{{4}}[\\s-]?\\d{{4}}[\\s-]?\\d{{4}}\\y', '[REDACTED_AADHAAR]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{{2,}}', '[REDACTED_EMAIL]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '(?:\\+91[\\s-]?)?[6-9]\\d{{4}}[\\s-]?\\d{{5}}', '[REDACTED_PHONE]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '\\y\\d{{10,18}}\\y', '[REDACTED_ACCOUNT]', 'g')"
    return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE {expr} END"


def _mask_column_sql(
    col_name: str,
    action: str,
    sub_type: str,
    dialect: str,
    salt: str,
) -> str:
    """Return a SQL projection expression for a single column."""
    q_col = '"' + col_name.replace('"', '""') + '"'
    if action == "show":
        return q_col
    if action == "redact":
        return f"CASE WHEN {q_col} IS NULL THEN NULL ELSE '{REDACTED_TOKEN}' END AS {q_col}"

    if dialect == "sqlite":
        safe_sub = _escape_sql_literal(sub_type)
        if action == "partial":
            return f"mask_partial({q_col}, '{safe_sub}') AS {q_col}"
        if action == "hash":
            return f"mask_hash({q_col}) AS {q_col}"
        if action == "band":
            return f"mask_band({q_col}, '{safe_sub}') AS {q_col}"
        if action == "scrub":
            return f"mask_scrub({q_col}) AS {q_col}"
    elif dialect == "postgres":
        if action == "partial":
            return f"{_postgres_partial_sql(q_col, sub_type)} AS {q_col}"
        if action == "hash":
            safe_salt = _escape_sql_literal(salt)
            return (
                f"CASE WHEN {q_col} IS NULL THEN NULL ELSE "
                f"'h_' || SUBSTRING(ENCODE(SHA256(CONVERT_TO(CAST({q_col} AS TEXT) || '{safe_salt}', 'UTF8')), 'hex') FROM 1 FOR 16) "
                f"END AS {q_col}"
            )
        if action == "band":
            if sub_type == "dob":
                return (
                    f"CASE WHEN {q_col} IS NULL THEN NULL "
                    f"ELSE SUBSTRING(CAST({q_col} AS TEXT) FROM 1 FOR 3) || '0s' END AS {q_col}"
                )
            return f"{_band_numeric_sql(q_col, sub_type)} AS {q_col}"
        if action == "scrub":
            return f"{_postgres_scrub_sql(q_col)} AS {q_col}"

    return f"CASE WHEN {q_col} IS NULL THEN NULL ELSE '{REDACTED_TOKEN}' END AS {q_col}"


def _build_masked_subquery(
    table_name: str,
    alias: str,
    catalog: dict[str, Any],
    policy: Policy,
    role: str,
    dialect: str,
    salt: str,
) -> exp.Subquery:
    """Build `(SELECT <masked cols> FROM "table_name") AS "alias"` AST node."""
    cols_meta = catalog["tables"][table_name]["columns"]
    projections: list[str] = []
    for col_name, meta in cols_meta.items():
        tag = meta.get("tag")
        sub_type = meta.get("sub_type", "general")
        action = policy.resolve_action(role, tag, sub_type)
        projections.append(_mask_column_sql(col_name, action, sub_type, dialect, salt))

    q_table = '"' + table_name.replace('"', '""') + '"'
    q_alias = '"' + alias.replace('"', '""') + '"'
    subquery_sql = f"(SELECT {', '.join(projections)} FROM {q_table}) AS {q_alias}"
    import sqlglot

    parsed = sqlglot.parse_one(f"SELECT * FROM {subquery_sql}", read=dialect)
    subquery_node = parsed.find(exp.Subquery)
    assert subquery_node is not None
    return subquery_node


def rewrite_query(
    ast: exp.Expression,
    cte_names: set[str],
    catalog: dict[str, Any],
    policy: Policy,
    role: str,
    dialect: str = "sqlite",
) -> str:
    """Rewrite `ast` so every base table is replaced with a masked subquery."""
    if policy.is_admin(role):
        return ast.sql(dialect=dialect)

    salt = get_masking_salt()
    catalog_tables = {t.lower(): t for t in catalog.get("tables", {}).keys()}
    tree = ast.copy()

    # Collect target Table nodes first before mutating tree
    targets: list[exp.Table] = []
    for tbl in tree.find_all(exp.Table):
        tbl_lower = (tbl.name or "").lower()
        if tbl_lower in cte_names and not tbl.db:
            continue
        if tbl_lower in catalog_tables:
            targets.append(tbl)

    for tbl in targets:
        canonical = catalog_tables[tbl.name.lower()]
        alias = tbl.alias_or_name or canonical
        subquery_node = _build_masked_subquery(
            table_name=canonical,
            alias=alias,
            catalog=catalog,
            policy=policy,
            role=role,
            dialect=dialect,
            salt=salt,
        )
        tbl.replace(subquery_node)

    return tree.sql(dialect=dialect)
