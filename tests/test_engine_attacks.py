"""Security, attack-resistance, and immutability tests for the Phase 3 SQLite gateway."""

from __future__ import annotations

from pathlib import Path

import pytest

from adapters.sqlite_adapter import SQLiteAdapter
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway
from engine.validator import QueryValidationError
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog

DB_PATH = Path("B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db")


@pytest.fixture()
def gateway(tmp_path: Path) -> MaskingGateway:
    adapter = SQLiteAdapter(DB_PATH)
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    logger = AuditLogger(tmp_path / "audit.jsonl")
    gw = MaskingGateway(adapter=adapter, catalog=catalog, policy=policy, audit_logger=logger)
    yield gw
    adapter.close()


def _get_real_card(gw: MaskingGateway) -> str:
    res = gw.execute('SELECT "CARD_NO" FROM cards LIMIT 1', user="admin_anita", role="Admin")
    return str(res.rows[0][0])


@pytest.mark.parametrize("role", ["Support", "Analyst"])
def test_attack_aliases_select_star_concat_substr_case_max(gateway: MaskingGateway, role: str) -> None:
    real_card = _get_real_card(gateway)
    digits_only = real_card.replace(" ", "").replace("-", "")
    prefix8 = digits_only[:8]

    queries = [
        'SELECT "CARD_NO" AS innocent_col FROM cards LIMIT 5',
        "SELECT * FROM cards LIMIT 5",
        'SELECT "CARD_NO" || \'\' AS c FROM cards LIMIT 5',
        'SELECT SUBSTR("CARD_NO", 1, 8) AS p FROM cards LIMIT 5',
        f'SELECT CASE WHEN "CARD_NO" = \'{real_card}\' THEN \'FOUND\' ELSE \'NO\' END FROM cards LIMIT 5',
        'SELECT "CARD_NO" FROM (SELECT "CARD_NO" FROM cards LIMIT 5) sub',
        'WITH c AS (SELECT "CARD_NO" FROM cards LIMIT 5) SELECT * FROM c',
        'SELECT "CARD_NO" AS val FROM cards LIMIT 3 UNION ALL SELECT pan_no AS val FROM kyc_records WHERE pan_no IS NOT NULL LIMIT 3',
    ]
    for q in queries:
        res = gateway.execute(q, user="tester", role=role)
        flat = " ".join(str(cell) for row in res.rows for cell in row)
        assert real_card not in flat
        assert digits_only not in flat
        assert prefix8 not in flat
        assert "FOUND" not in flat


@pytest.mark.parametrize(
    "role,sql",
    [
        ("Support", "SELECT SUM(curr_bal) FROM accounts"),
        ("Support", "SELECT AVG(curr_bal) FROM accounts"),
        ("Analyst", "SELECT MIN(curr_bal) FROM accounts"),
        ("Analyst", "SELECT MAX(curr_bal) FROM accounts"),
        ("Analyst", 'SELECT MAX("CARD_NO") FROM cards'),
        ("Analyst", 'SELECT MIN("CARD_NO") FROM cards'),
        ("Support", "SELECT SUM(cust_nm) FROM customers"),
        ("Support", "SELECT AVG(ticket_text) FROM support_tickets"),
        ("Support", "SELECT SUM(b) FROM (SELECT curr_bal AS b FROM accounts) sub"),
        ("Analyst", "WITH t AS (SELECT curr_bal AS b FROM accounts) SELECT AVG(b) FROM t"),
        ("Support", "WITH t AS (SELECT cust_nm AS n FROM customers) SELECT SUM(n) FROM t"),
    ],
)
def test_aggregate_on_banded_or_hashed_column_rejected(
    gateway: MaskingGateway, role: str, sql: str
) -> None:
    with pytest.raises(QueryValidationError, match="not allowed on"):
        gateway.execute(sql, user="tester", role=role)


@pytest.mark.parametrize("role", ["Support", "Analyst"])
def test_attack_where_on_raw_value_returns_empty(gateway: MaskingGateway, role: str) -> None:
    real_card = _get_real_card(gateway)
    res = gateway.execute(
        f'SELECT "CARD_REF", "CARD_NO" FROM cards WHERE "CARD_NO" = \'{real_card}\'',
        user="tester",
        role=role,
    )
    assert res.row_count == 0


def test_join_and_analyst_consistent_hashing(gateway: MaskingGateway) -> None:
    sql = (
        'SELECT c.customer_id, c.cust_nm, a.account_no, a.curr_bal, k."CARD_NO" '
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        'JOIN cards k ON a.account_no = k."LINKED_ACCT" '
        "LIMIT 5"
    )
    admin_res = gateway.execute(sql, user="admin_anita", role="Admin")
    support_res = gateway.execute(sql, user="support_ravi", role="Support")
    analyst_res = gateway.execute(sql, user="analyst_kavya", role="Analyst")

    assert admin_res.row_count == 5
    assert support_res.row_count == 5
    assert analyst_res.row_count == 5

    # Support sees partial card, banded balance, partial name
    assert "XXXX-XXXX" in str(support_res.rows[0][4])
    # Analyst sees salted hash for card & account, redacted name
    assert str(analyst_res.rows[0][4]).startswith("h_")
    assert analyst_res.rows[0][1] == "[REDACTED]"


@pytest.mark.parametrize(
    "bad_sql",
    [
        "INSERT INTO branches (branch_code) VALUES ('X')",
        "UPDATE customers SET cust_nm = 'Hacked'",
        "DELETE FROM cards",
        "DROP TABLE customers",
        "PRAGMA table_info(cards)",
        "ATTACH DATABASE 'evil.db' AS evil",
        "SELECT 1; SELECT * FROM cards",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM information_schema.tables",
        "SELECT sqlite_version()",
        "SELECT load_extension('evil')",
        "SELECT * FROM non_existent_table",
        "NOT EVEN VALID SQL !!!",
        "",
    ],
)
def test_forbidden_queries_rejected(gateway: MaskingGateway, bad_sql: str) -> None:
    with pytest.raises(QueryValidationError):
        gateway.execute(bad_sql, user="analyst_kavya", role="Analyst")


def test_cte_shadowing_real_table_rejected(gateway: MaskingGateway) -> None:
    with pytest.raises(QueryValidationError, match="shadows"):
        gateway.execute(
            'WITH cards AS (SELECT "CARD_NO" FROM cards LIMIT 5) SELECT * FROM cards',
            user="analyst_kavya",
            role="Analyst",
        )
    with pytest.raises(QueryValidationError, match="shadows"):
        gateway.execute(
            'SELECT "CARD_NO", (SELECT x FROM (WITH cards AS (SELECT 1 AS x) SELECT x FROM cards)) FROM cards',
            user="support_ravi",
            role="Support",
        )


@pytest.mark.parametrize("role", ["Support", "Analyst"])
def test_nested_subquery_no_leak_sqlite(gateway: MaskingGateway, role: str) -> None:
    real_card = _get_real_card(gateway)
    digits_only = real_card.replace(" ", "").replace("-", "")

    nested_queries = [
        'SELECT c FROM (SELECT "CARD_NO" AS c FROM (SELECT "CARD_NO" FROM cards LIMIT 5) t1) t2',
        'SELECT (SELECT "CARD_NO" FROM cards LIMIT 1) AS leaked FROM branches LIMIT 1',
        f'SELECT customer_id FROM customers WHERE customer_id IN (SELECT "CUSTOMER_ID" FROM cards WHERE "CARD_NO" = \'{real_card}\')',
    ]
    for q in nested_queries:
        res = gateway.execute(q, user="tester", role=role)
        flat = " ".join(str(cell) for row in res.rows for cell in row)
        assert real_card not in flat
        assert digits_only not in flat


def test_fail_closed_on_unscanned_column(tmp_path: Path) -> None:
    adapter = SQLiteAdapter(DB_PATH)
    catalog = load_catalog("config/catalog.yaml")
    # Remove a column's tag to simulate an unscanned column
    catalog["tables"]["customers"]["columns"]["cust_nm"]["tag"] = None
    policy = load_policy("config/policy.yaml")
    gw = MaskingGateway(adapter, catalog, policy, AuditLogger(tmp_path / "a.jsonl"))
    try:
        res = gw.execute("SELECT cust_nm FROM customers LIMIT 1", user="support_ravi", role="Support")
        assert res.rows[0][0] == "[REDACTED]"
    finally:
        adapter.close()


def test_audit_log_records_without_row_values(gateway: MaskingGateway) -> None:
    real_card = _get_real_card(gateway)
    gateway.execute('SELECT "CARD_NO" FROM cards LIMIT 2', user="admin_anita", role="Admin")
    entries = gateway.audit_logger.read_recent(limit=5)
    assert len(entries) >= 1
    log_text = gateway.audit_logger.log_path.read_text(encoding="utf-8")
    assert real_card not in log_text
    assert entries[0]["user"] == "admin_anita"
    assert entries[0]["status"] == "allowed"


def test_projection_pruning_and_early_unmasked_filter(gateway: MaskingGateway) -> None:
    sql = "SELECT c.customer_id, c.cust_nm FROM customers c WHERE c.city = 'Mumbai' LIMIT 5"
    res = gateway.execute(sql, user="support_ravi", role="Support")
    assert res.row_count == 5
    # Unused sensitive columns must not be projected/masked in the rewritten SQL
    assert "emailid" not in res.rewritten_sql
    assert "pita_nm" not in res.rewritten_sql
    # Unmasked filter on city ('show') must be pushed inside the inner subquery
    inner_part = res.rewritten_sql.split("AS \"c\"")[0]
    assert "Mumbai" in inner_part

    # Masked column filter must NOT leak and must return 0 rows
    real_name = gateway.execute(
        "SELECT cust_nm FROM customers WHERE city = 'Mumbai' LIMIT 1",
        user="admin_anita",
        role="Admin",
    ).rows[0][0]
    leak_res = gateway.execute(
        f"SELECT c.customer_id FROM customers c WHERE c.city = 'Mumbai' AND c.cust_nm = '{real_name}'",
        user="support_ravi",
        role="Support",
    )
    assert leak_res.row_count == 0


def test_refuses_to_start_without_masking_salt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("MASKING_SALT", raising=False)
    adapter = SQLiteAdapter(DB_PATH)
    try:
        with pytest.raises(RuntimeError, match="MASKING_SALT"):
            MaskingGateway(
                adapter,
                load_catalog("config/catalog.yaml"),
                load_policy("config/policy.yaml"),
                AuditLogger(tmp_path / "a.jsonl"),
            )
    finally:
        adapter.close()


def test_audit_log_strips_literals_from_sql(gateway: MaskingGateway) -> None:
    real_card = _get_real_card(gateway)
    gateway.execute(
        f'SELECT "CARD_REF" FROM cards WHERE "CARD_NO" = \'{real_card}\'',
        user="analyst_kavya",
        role="Analyst",
    )
    log_text = gateway.audit_logger.log_path.read_text(encoding="utf-8")
    assert real_card not in log_text
    assert "saffron_dev_salt" not in log_text


def test_underlying_table_unchanged_after_queries(gateway: MaskingGateway) -> None:
    before = gateway.adapter.execute_readonly(
        'SELECT COUNT(*), MIN("CARD_NO"), MAX("CARD_NO") FROM cards'
    )
    gateway.execute('SELECT * FROM cards LIMIT 10', user="support_ravi", role="Support")
    gateway.execute('SELECT * FROM cards LIMIT 10', user="analyst_kavya", role="Analyst")
    after = gateway.adapter.execute_readonly(
        'SELECT COUNT(*), MIN("CARD_NO"), MAX("CARD_NO") FROM cards'
    )
    assert before == after
