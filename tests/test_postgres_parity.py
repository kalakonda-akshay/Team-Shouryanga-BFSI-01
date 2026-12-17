"""PostgreSQL dialect rewrite tests and live SQLite-vs-PostgreSQL parity tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import sqlglot
from dotenv import load_dotenv

load_dotenv()

from adapters.sqlite_adapter import SQLiteAdapter
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway
from engine.rewriter import rewrite_query
from engine.validator import QueryValidationError, validate_query
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog

DB_PATH = Path("B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db")


def _try_postgres_adapter():
    dsn = os.environ.get(
        "POSTGRES_DSN",
        "postgresql://saffron:saffron_local_only@127.0.0.1:55432/saffron_bank",
    )
    try:
        from adapters.postgres_adapter import PostgresAdapter

        return PostgresAdapter(dsn)
    except Exception:
        return None


@pytest.mark.parametrize("role", ["Admin", "Support", "Analyst"])
def test_postgres_rewriter_produces_valid_postgres_sql(role: str) -> None:
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    sql = (
        'SELECT c.customer_id, c.cust_nm, k."CARD_NO", a.curr_bal, t.ticket_text '
        "FROM customers c "
        'JOIN cards k ON c.customer_id = k."CUSTOMER_ID" '
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN support_tickets t ON c.customer_id = t.customer_id "
        "LIMIT 5"
    )
    validated = validate_query(sql, catalog, dialect="postgres")
    rewritten = rewrite_query(
        validated.ast,
        validated.cte_names,
        catalog,
        policy,
        role=role,
        dialect="postgres",
    )
    # Rewritten SQL must parse cleanly in Postgres dialect and preserve quoted uppercase cols
    parsed_back = sqlglot.parse_one(rewritten, read="postgres")
    assert parsed_back is not None
    assert '"CARD_NO"' in rewritten
    if role == "Analyst":
        assert "SHA256" in rewritten.upper()


@pytest.mark.parametrize("role", ["Support", "Analyst"])
def test_postgres_nested_subquery_rewrites_all_inner_tables(role: str) -> None:
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    sql = (
        'SELECT c FROM (SELECT "CARD_NO" AS c FROM '
        '(SELECT "CARD_NO" FROM cards LIMIT 5) t1) t2'
    )
    validated = validate_query(sql, catalog, dialect="postgres")
    rewritten = rewrite_query(
        validated.ast,
        validated.cte_names,
        catalog,
        policy,
        role=role,
        dialect="postgres",
    )
    parsed = sqlglot.parse_one(rewritten, read="postgres")
    # Every base table reference to cards must be wrapped in a masked subquery
    raw_tables = [t for t in parsed.find_all(sqlglot.exp.Table) if t.name.lower() == "cards"]
    assert len(raw_tables) == 1  # only inside the innermost masked subquery
    if role == "Support":
        assert "XXXX-XXXX" in rewritten
    else:
        assert "SHA256" in rewritten.upper()


def test_postgres_live_parity_with_sqlite(tmp_path: Path) -> None:
    pg = _try_postgres_adapter()
    if pg is None:
        pytest.skip("PostgreSQL 16 not running on 127.0.0.1:55432 (start via docker compose up -d)")

    sq = SQLiteAdapter(DB_PATH)
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    pg_gw = MaskingGateway(pg, catalog, policy, AuditLogger(tmp_path / "pg.jsonl"))
    sq_gw = MaskingGateway(sq, catalog, policy, AuditLogger(tmp_path / "sq.jsonl"))

    try:
        sql = 'SELECT "CARD_REF", "CARD_NO", "NAME_ON_CARD", "CREDIT_LIMIT" FROM cards ORDER BY "CARD_REF" LIMIT 5'
        for role in ("Admin", "Support", "Analyst"):
            pg_res = pg_gw.execute(sql, user="parity", role=role)
            sq_res = sq_gw.execute(sql, user="parity", role=role)
            assert pg_res.row_count == sq_res.row_count == 5
            assert pg_res.columns == sq_res.columns
            if role == "Analyst":
                # Keyed HMAC-SHA256 hash must match identically across SQLite and PostgreSQL
                assert pg_res.rows[0][1] == sq_res.rows[0][1]
                assert pg_res.rows[0][2] == sq_res.rows[0][2] == "[REDACTED]"

        # Parity on Support free-text scrubbing (ticket_text + kyc_meta JSON)
        ticket_sql = "SELECT ticket_id, ticket_text FROM support_tickets ORDER BY ticket_id LIMIT 10"
        pg_t = pg_gw.execute(ticket_sql, user="parity", role="Support")
        sq_t = sq_gw.execute(ticket_sql, user="parity", role="Support")
        assert pg_t.rows == sq_t.rows

        # Parity on Support name & address partial masking
        cust_sql = "SELECT customer_id, cust_nm, addr_line1 FROM customers ORDER BY customer_id LIMIT 5"
        pg_c = pg_gw.execute(cust_sql, user="parity", role="Support")
        sq_c = sq_gw.execute(cust_sql, user="parity", role="Support")
        assert pg_c.rows == sq_c.rows

        meta_sql = "SELECT kyc_id, kyc_meta FROM kyc_records WHERE CAST(kyc_meta AS TEXT) LIKE '%father_name%' ORDER BY kyc_id LIMIT 5"
        pg_m = pg_gw.execute(meta_sql, user="parity", role="Support")
        sq_m = sq_gw.execute(meta_sql, user="parity", role="Support")
        for (_, pg_val), (_, sq_val) in zip(pg_m.rows, sq_m.rows):
            # JSONB in Postgres normalizes key order/spacing, but both must scrub father_name
            assert "REDACTED" in str(pg_val) and "REDACTED" in str(sq_val)

        with pytest.raises(QueryValidationError):
            pg_gw.execute("SELECT * FROM pg_catalog.pg_tables", user="parity", role="Analyst")
    finally:
        pg.close()
        sq.close()
