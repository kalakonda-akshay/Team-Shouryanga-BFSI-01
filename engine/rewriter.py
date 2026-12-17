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
    if sub_type == "name":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"ELSE REGEXP_REPLACE(TRIM(REGEXP_REPLACE({txt}, '\\s+', ' ', 'g')), '([^\\s])[^\\s]*', '\\1***', 'g') END"
        )
    if sub_type == "address":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN LENGTH(TRIM({txt})) > 8 THEN '***' || RIGHT(TRIM({txt}), 6) "
            f"ELSE '***' END"
        )
    return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE '***' END"


def _postgres_scrub_sql(col_sql: str) -> str:
    expr = f"CAST({col_sql} AS TEXT)"
    expr = f"REGEXP_REPLACE({expr}, '\\y\\d{{4}}(?:[ ./_-]?\\d{{4}}){{2,3}}(?:[ ./_-]?\\d{{1,4}})?\\y', '[REDACTED_CARD]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '\\y[A-Z]{{5}}\\d{{4}}[A-Z]\\y', '[REDACTED_PAN]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '\\y\\d{{4}}[\\s./-]?\\d{{4}}[\\s./-]?\\d{{4}}\\y', '[REDACTED_AADHAAR]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '\\y\\d{{3}}[-\\s]\\d{{2}}[-\\s]\\d{{4}}\\y', '[REDACTED_SSN]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{{2,}}', '[REDACTED_EMAIL]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '[A-Za-z0-9._-]{{2,}}@[a-zA-Z]{{3,}}', '[REDACTED_UPI]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '(?:\\+91[\\s-]?)?\\y0?[6-9]\\d{{4}}[\\s-]?\\d{{5}}\\y', '[REDACTED_PHONE]', 'g')"
    expr = f"REGEXP_REPLACE({expr}, '\\y\\d{{10,18}}\\y', '[REDACTED_ACCOUNT]', 'g')"
    expr = (
        f"REGEXP_REPLACE({expr}, "
        f"'((?:address\\s+(?:to|is|:)|shifted\\s+to|residing\\s+at)\\s+)([^\\r\\n.]*?\\y\\d{{6}}\\y|[^\\r\\n.,]+(?:,\\s*[^\\r\\n.,]+){{1,4}})', "
        f"'\\1[REDACTED_ADDRESS]', 'gi')"
    )
    expr = (
        f"REGEXP_REPLACE({expr}, "
        f"'((?:Regards|Thanks|Thank you|Sincerely)\\s*,?\\s*[\\r\\n]+\\s*)([A-Z][a-z]+(?:\\s+[A-Z][a-z]+){{0,2}})', "
        f"'\\1[REDACTED_NAME]', 'gi')"
    )
    expr = (
        f"REGEXP_REPLACE({expr}, "
        f"'((?:Joint\\s+holder|POA\\s+holder|Nominee|Customer)\\s*:?\\s+)([A-Z][a-z]+(?:\\s+[A-Z][a-z]+){{0,2}})', "
        f"'\\1[REDACTED_NAME]', 'gi')"
    )
    expr = (
        f"REGEXP_REPLACE({expr}, "
        f"'(\"(?:father_name|pita_nm|name|email|phone|mobile)\"\\s*:\\s*)\"[^\"]*\"', "
        f"'\\1\"[REDACTED]\"', 'gi')"
    )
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
                f"'h_' || SUBSTRING(ENCODE(HMAC(CONVERT_TO(CAST({q_col} AS TEXT), 'UTF8'), CONVERT_TO('{safe_salt}', 'UTF8'), 'sha256'), 'hex') FROM 1 FOR 16) "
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


def _split_and(expr: exp.Expression) -> list[exp.Expression]:
    """Flatten top-level AND conjunctions into a list of predicates."""
    if isinstance(expr, exp.And):
        return _split_and(expr.left) + _split_and(expr.right)
    return [expr]


def _extract_pushable_filters(
    tbl: exp.Table,
    table_name: str,
    alias: str,
    catalog: dict[str, Any],
    policy: Policy,
    role: str,
    dialect: str,
) -> list[str]:
    """Return WHERE predicates that touch ONLY unmasked ('show') columns of `tbl`."""
    # Skip if tbl is inside an outer JOIN where filtering early could alter NULL rows
    if isinstance(tbl.parent, exp.Join) and (tbl.parent.side or tbl.parent.kind):
        return []

    parent_select = tbl.find_ancestor(exp.Select)
    if parent_select is None:
        return []
    where = parent_select.args.get("where")
    if where is None or where.this is None:
        return []

    # Count tables in this SELECT's immediate scope to handle unqualified columns safely
    immediate_tables = [
        t for t in parent_select.find_all(exp.Table)
        if t.find_ancestor(exp.Select) is parent_select
    ]
    single_table = len(immediate_tables) == 1
    cols_meta = catalog["tables"][table_name]["columns"]
    cols_lower = {c.lower(): c for c in cols_meta.keys()}

    pushed: list[str] = []
    for cond in _split_and(where.this):
        if cond.find(exp.Subquery) or cond.find(exp.Select):
            continue
        cols = list(cond.find_all(exp.Column))
        if not cols:
            continue
        ok = True
        for c in cols:
            if c.table:
                if c.table.lower() != alias.lower():
                    ok = False
                    break
            elif not single_table:
                ok = False
                break
            canon_col = cols_lower.get(c.name.lower())
            if canon_col is None:
                ok = False
                break
            meta = cols_meta[canon_col]
            action = policy.resolve_action(role, meta.get("tag"), meta.get("sub_type", "general"))
            if action != "show":
                ok = False
                break
        if ok:
            cond_copy = cond.copy()
            for c in cond_copy.find_all(exp.Column):
                c.set("table", None)
                canon_col = cols_lower[c.name.lower()]
                c.set("this", exp.to_identifier(canon_col, quoted=True))
            pushed.append(cond_copy.sql(dialect=dialect))
    return pushed


def _build_masked_subquery(
    table_name: str,
    alias: str,
    catalog: dict[str, Any],
    policy: Policy,
    role: str,
    dialect: str,
    salt: str,
    needed_cols: set[str] | None = None,
    where_clauses: list[str] | None = None,
) -> exp.Subquery:
    """Build `(SELECT <masked cols> FROM "table_name" [WHERE ...]) AS "alias"` AST node."""
    cols_meta = catalog["tables"][table_name]["columns"]
    projections: list[str] = []
    for col_name, meta in cols_meta.items():
        if needed_cols is not None and col_name.lower() not in needed_cols:
            continue
        tag = meta.get("tag")
        sub_type = meta.get("sub_type", "general")
        action = policy.resolve_action(role, tag, sub_type)
        projections.append(_mask_column_sql(col_name, action, sub_type, dialect, salt))

    if not projections and cols_meta:
        first_col = next(iter(cols_meta))
        meta = cols_meta[first_col]
        action = policy.resolve_action(role, meta.get("tag"), meta.get("sub_type", "general"))
        projections.append(_mask_column_sql(first_col, action, meta.get("sub_type", "general"), dialect, salt))

    q_table = '"' + table_name.replace('"', '""') + '"'
    q_alias = '"' + alias.replace('"', '""') + '"'
    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    subquery_sql = f"(SELECT {', '.join(projections)} FROM {q_table}{where_sql}) AS {q_alias}"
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

    has_select_star = any(
        isinstance(expr, exp.Star)
        or (isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star))
        for sel in tree.find_all(exp.Select)
        for expr in sel.expressions
    )
    needed_cols: set[str] | None = (
        None
        if has_select_star
        else {col.name.lower() for col in tree.find_all(exp.Column) if col.name}
    )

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
        pushed_where = _extract_pushable_filters(
            tbl=tbl,
            table_name=canonical,
            alias=alias,
            catalog=catalog,
            policy=policy,
            role=role,
            dialect=dialect,
        )
        subquery_node = _build_masked_subquery(
            table_name=canonical,
            alias=alias,
            catalog=catalog,
            policy=policy,
            role=role,
            dialect=dialect,
            salt=salt,
            needed_cols=needed_cols,
            where_clauses=pushed_where,
        )
        tbl.replace(subquery_node)

    return tree.sql(dialect=dialect)
