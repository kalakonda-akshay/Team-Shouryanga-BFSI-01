"""SQL query rewriter that replaces base tables with masked subqueries."""

from __future__ import annotations

from typing import Any

from sqlglot import exp

from policy.masks import REDACTED_TOKEN, SCRUB_RULE_SPECS, get_masking_salt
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


def _sqlite_partial_sql(col_sql: str, sub_type: str) -> str | None:
    """Return native SQLite C-level SQL expression for common partial masks, or None to use UDF."""
    txt = f"TRIM(CAST({col_sql} AS TEXT))"
    digits = f"REPLACE(REPLACE({txt}, '-', ''), ' ', '')"
    if sub_type == "card":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) = 0 THEN '' "
            f"WHEN LENGTH({digits}) >= 8 THEN SUBSTR({digits}, 1, 4) || '-XXXX-XXXX-' || SUBSTR({digits}, -4) "
            f"ELSE 'XXXX' END"
        )
    if sub_type in {"aadhaar", "account_no"}:
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) = 0 THEN '' "
            f"WHEN LENGTH({digits}) > 4 THEN REPLACE(HEX(ZEROBLOB(LENGTH({digits}) - 4)), '00', 'X') || SUBSTR({digits}, -4) "
            f"ELSE REPLACE(HEX(ZEROBLOB(LENGTH({digits}))), '00', 'X') END"
        )
    if sub_type == "pan":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) = 0 THEN '' "
            f"WHEN LENGTH({txt}) = 10 THEN 'XXXXXX' || SUBSTR({txt}, -4) ELSE 'XXXXXX' END"
        )
    if sub_type == "ssn":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) = 0 THEN '' "
            f"WHEN LENGTH({digits}) >= 4 THEN 'XXX-XX-' || SUBSTR({digits}, -4) ELSE 'XXX-XX-XXXX' END"
        )
    if sub_type in {"email", "upi"}:
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) = 0 THEN '' "
            f"WHEN INSTR({txt}, '@') > 0 THEN (CASE WHEN INSTR({txt}, '@') > 1 THEN SUBSTR({txt}, 1, 1) ELSE '*' END) "
            f"|| '***@' || SUBSTR({txt}, INSTR({txt}, '@') + 1) ELSE '***' END"
        )
    if sub_type == "address":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) = 0 THEN '' "
            f"WHEN LENGTH({txt}) > 8 THEN '***' || SUBSTR({txt}, -6) ELSE '***' END"
        )
    return None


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


def _build_sql_scrub(col_sql: str, dialect: str) -> str:
    """Generate dialect-specific nested REGEXP_REPLACE from shared SCRUB_RULE_SPECS."""
    cast_type = "CHAR" if dialect == "mysql" else "TEXT"
    expr = f"CAST({col_sql} AS {cast_type})"
    wb = r"\y" if dialect == "postgres" else r"\\b"
    ws = r"\s" if dialect == "postgres" else r"[[:space:]]"
    for repl, raw_pat, ignore_case in SCRUB_RULE_SPECS:
        pat = raw_pat.replace("{WB}", wb).replace("{WS}", ws)
        if dialect == "mysql":
            pat = pat.replace(r"\r", r"\\r").replace(r"\n", r"\\n").replace(r"\.", r"\\.")
            mysql_repl = repl.replace(r"\1", "$1")
            safe_pat = _escape_sql_literal(pat)
            safe_repl = _escape_sql_literal(mysql_repl)
            match_opt = ", 1, 0, 'i'" if ignore_case else ""
            expr = f"REGEXP_REPLACE({expr}, '{safe_pat}', '{safe_repl}'{match_opt})"
        else:
            safe_pat = _escape_sql_literal(pat)
            safe_repl = _escape_sql_literal(repl)
            flags = "gi" if ignore_case else "g"
            expr = f"REGEXP_REPLACE({expr}, '{safe_pat}', '{safe_repl}', '{flags}')"
    return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE {expr} END"


def _postgres_scrub_sql(col_sql: str) -> str:
    return _build_sql_scrub(col_sql, "postgres")


def _quote_ident(name: str, dialect: str) -> str:
    if dialect == "mysql":
        return "`" + name.replace("`", "``") + "`"
    return '"' + name.replace('"', '""') + '"'


def _mysql_partial_sql(col_sql: str, sub_type: str) -> str:
    txt = f"CAST({col_sql} AS CHAR)"
    if sub_type == "card":
        digits = f"REGEXP_REPLACE({txt}, '[^0-9]', '')"
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN CHAR_LENGTH({digits}) >= 8 THEN CONCAT(LEFT({digits}, 4), '-XXXX-XXXX-', RIGHT({digits}, 4)) "
            f"ELSE 'XXXX' END"
        )
    if sub_type in {"aadhaar", "account_no"}:
        digits = f"REGEXP_REPLACE({txt}, '[^0-9]', '')"
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN CHAR_LENGTH({digits}) > 4 THEN CONCAT(REPEAT('X', CHAR_LENGTH({digits}) - 4), RIGHT({digits}, 4)) "
            f"ELSE REPEAT('X', CHAR_LENGTH({digits})) END"
        )
    if sub_type == "pan":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE CONCAT('XXXXXX', RIGHT({txt}, 4)) END"
    if sub_type == "ssn":
        digits = f"REGEXP_REPLACE({txt}, '[^0-9]', '')"
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE CONCAT('XXX-XX-', RIGHT({digits}, 4)) END"
    if sub_type == "email":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN LOCATE('@', {txt}) > 0 THEN CONCAT(LEFT({txt}, 1), '***@', SUBSTRING_INDEX({txt}, '@', -1)) "
            f"ELSE '***' END"
        )
    if sub_type == "mobile":
        digits = f"REGEXP_REPLACE({txt}, '[^0-9]', '')"
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE CONCAT('XXXXXX', RIGHT({digits}, 4)) END"
    if sub_type == "dob":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE CONCAT(LEFT({txt}, 4), '-XX-XX') END"
    if sub_type == "name":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE REGEXP_REPLACE(TRIM({txt}), '([^[:space:]])[^[:space:]]*', '$1***') END"
    if sub_type == "address":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN CHAR_LENGTH(TRIM({txt})) > 8 THEN CONCAT('***', RIGHT(TRIM({txt}), 6)) ELSE '***' END"
    return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE '***' END"


def _mysql_scrub_sql(col_sql: str) -> str:
    return _build_sql_scrub(col_sql, "mysql")


def _mask_column_sql(
    col_name: str,
    action: str,
    sub_type: str,
    dialect: str,
    salt: str,
) -> str:
    """Return a SQL projection expression for a single column."""
    q_col = _quote_ident(col_name, dialect)
    if action == "show":
        return q_col
    if action == "redact":
        return f"CASE WHEN {q_col} IS NULL THEN NULL ELSE '{REDACTED_TOKEN}' END AS {q_col}"

    if dialect == "sqlite":
        safe_sub = _escape_sql_literal(sub_type)
        if action == "partial":
            native = _sqlite_partial_sql(q_col, sub_type)
            return f"{native} AS {q_col}" if native else f"mask_partial({q_col}, '{safe_sub}') AS {q_col}"
        if action == "hash":
            return f"mask_hash({q_col}) AS {q_col}"
        if action == "band":
            if sub_type == "dob":
                return (
                    f"CASE WHEN {q_col} IS NULL THEN NULL "
                    f"ELSE SUBSTR(CAST({q_col} AS TEXT), 1, 3) || '0s' END AS {q_col}"
                )
            return f"{_band_numeric_sql(q_col, sub_type)} AS {q_col}"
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
    elif dialect == "mysql":
        if action == "partial":
            return f"{_mysql_partial_sql(q_col, sub_type)} AS {q_col}"
        if action == "hash":
            safe_salt = _escape_sql_literal(salt)
            return (
                f"CASE WHEN {q_col} IS NULL THEN NULL ELSE "
                f"CONCAT('h_', LEFT(SHA2(CONCAT('{safe_salt}:', CAST({q_col} AS CHAR)), 256), 16)) "
                f"END AS {q_col}"
            )
        if action == "band":
            if sub_type == "dob":
                return (
                    f"CASE WHEN {q_col} IS NULL THEN NULL "
                    f"ELSE CONCAT(LEFT(CAST({q_col} AS CHAR), 3), '0s') END AS {q_col}"
                )
            return f"{_band_numeric_sql(q_col, sub_type)} AS {q_col}"
        if action == "scrub":
            return f"{_mysql_scrub_sql(q_col)} AS {q_col}"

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
    inner_limit: int | None = None,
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

    q_table = _quote_ident(table_name, dialect)
    q_alias = _quote_ident(alias, dialect)
    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    limit_sql = f" LIMIT {int(inner_limit)}" if inner_limit is not None else ""
    subquery_sql = f"(SELECT {', '.join(projections)} FROM {q_table}{where_sql}{limit_sql}) AS {q_alias}"
    import sqlglot

    parsed = sqlglot.parse_one(f"SELECT * FROM {subquery_sql}", read=dialect)
    subquery_node = parsed.find(exp.Subquery)
    assert subquery_node is not None
    return subquery_node


def _row_scope_clauses(
    table_name: str,
    catalog: dict[str, Any],
    row_filter: dict[str, str] | None,
    dialect: str,
) -> list[str]:
    """Return row-level scoping WHERE clauses if `table_name` has matching scope columns."""
    if not row_filter:
        return []
    cols_lower = {c.lower(): c for c in catalog["tables"][table_name]["columns"].keys()}
    clauses: list[str] = []
    # Map logical scope key 'branch' to branch_code or home_branch
    for scope_key, scope_val in row_filter.items():
        safe_val = _escape_sql_literal(scope_val)
        candidates = (
            ["branch_code", "home_branch"]
            if scope_key == "branch"
            else [scope_key]
        )
        matched = False
        for cand in candidates:
            if cand.lower() in cols_lower:
                q_col = _quote_ident(cols_lower[cand.lower()], dialect)
                clauses.append(f"{q_col} = '{safe_val}'")
                matched = True
                break
        if not matched and scope_key == "branch":
            q_tbl = _quote_ident(table_name, dialect)
            if "customer_id" in cols_lower:
                q_fk = _quote_ident(cols_lower["customer_id"], dialect)
                clauses.append(
                    f"EXISTS (SELECT 1 FROM {_quote_ident('customers', dialect)} _b_c "
                    f"WHERE _b_c.{_quote_ident('customer_id', dialect)} = {q_tbl}.{q_fk} "
                    f"AND _b_c.{_quote_ident('home_branch', dialect)} = '{safe_val}')"
                )
            elif "account_no" in cols_lower or "linked_acct" in cols_lower:
                acct_col = cols_lower.get("account_no") or cols_lower["linked_acct"]
                q_fk = _quote_ident(acct_col, dialect)
                clauses.append(
                    f"EXISTS (SELECT 1 FROM {_quote_ident('accounts', dialect)} _b_a "
                    f"WHERE _b_a.{_quote_ident('account_no', dialect)} = {q_tbl}.{q_fk} "
                    f"AND _b_a.{_quote_ident('branch_code', dialect)} = '{safe_val}')"
                )
    return clauses


def rewrite_query(
    ast: exp.Expression,
    cte_names: set[str],
    catalog: dict[str, Any],
    policy: Policy,
    role: str,
    dialect: str = "sqlite",
    row_filter: dict[str, str] | None = None,
) -> str:
    """Rewrite `ast` so every base table is replaced with a masked subquery."""
    # Admin sees raw data unless a row-level branch filter is explicitly active.
    if policy.is_admin(role) and not row_filter:
        return ast.sql(dialect=dialect)

    salt = get_masking_salt()
    catalog_tables = {t.lower(): t for t in catalog.get("tables", {}).keys()}
    tree = ast.copy()

    # Projection pruning: if the query has no SELECT *, only mask columns actually referenced.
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

    # Safe single-table LIMIT pushdown when there is no ORDER/GROUP/DISTINCT/unpushed WHERE
    single_inner_limit: int | None = None
    if len(targets) == 1 and isinstance(tree, exp.Select):
        lim = tree.args.get("limit")
        if (
            lim is not None
            and isinstance(lim.expression, exp.Literal)
            and not lim.expression.is_string
            and not tree.args.get("order")
            and not tree.args.get("group")
            and not tree.args.get("distinct")
            and not tree.args.get("offset")
        ):
            where = tree.args.get("where")
            n_conj = len(_split_and(where.this)) if (where and where.this) else 0
            t0 = targets[0]
            canon0 = catalog_tables[t0.name.lower()]
            pushed0 = _extract_pushable_filters(
                tbl=t0,
                table_name=canon0,
                alias=t0.alias_or_name or canon0,
                catalog=catalog,
                policy=policy,
                role=role,
                dialect=dialect,
            )
            if len(pushed0) == n_conj:
                single_inner_limit = int(lim.expression.name)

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
        scope_where = _row_scope_clauses(canonical, catalog, row_filter, dialect)
        subquery_node = _build_masked_subquery(
            table_name=canonical,
            alias=alias,
            catalog=catalog,
            policy=policy,
            role=role,
            dialect=dialect,
            salt=salt,
            needed_cols=needed_cols,
            where_clauses=pushed_where + scope_where,
            inner_limit=single_inner_limit,
        )
        tbl.replace(subquery_node)

    return tree.sql(dialect=dialect)
