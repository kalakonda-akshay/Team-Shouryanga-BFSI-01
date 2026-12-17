"""Streamlit interactive dashboard for the Smart Data Masking Gateway."""

from __future__ import annotations

import os
import sys
from pathlib import Path

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

from adapters.sqlite_adapter import SQLiteAdapter
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway, find_unscanned_columns
from engine.leak_check import compute_leak_score
from engine.validator import QueryValidationError
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog, scan_database, write_catalog

load_dotenv()

DEFAULT_SQLITE_PATH = "B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db"
CATALOG_PATH = Path("config/catalog.yaml")
OVERRIDES_PATH = Path("config/overrides.yaml")
POLICY_PATH = Path("config/policy.yaml")
AUDIT_PATH = Path(os.environ.get("AUDIT_LOG_PATH", "audit_logs/audit.jsonl"))

PRESET_QUERIES = {
    "Customer 360 (Join)": (
        'SELECT c.customer_id, c.cust_nm, c.mob_no, c.emailid, '
        'a.account_no, a.curr_bal, k."CARD_NO" '
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        'JOIN cards k ON a.account_no = k."LINKED_ACCT" '
        "LIMIT 10"
    ),
    "KYC & Sensitive IDs": (
        "SELECT customer_id, pan_no, aadhaar_no, kyc_status, kyc_meta "
        "FROM kyc_records WHERE pan_no IS NOT NULL LIMIT 10"
    ),
    "Support Tickets (Free Text)": (
        "SELECT ticket_id, customer_id, category, ticket_text, notes "
        "FROM support_tickets LIMIT 10"
    ),
    "Loan Applications (col_7 trap)": (
        "SELECT app_id, customer_id, amt_requested_inr, declared_income_inr, credit_score, col_7 "
        "FROM loan_applications WHERE col_7 IS NOT NULL LIMIT 10"
    ),
    "Cheat Attempt: Filter on Card": (
        'SELECT "CARD_REF", "CARD_NO", "NAME_ON_CARD" '
        'FROM cards WHERE "CARD_NO" = \'4111111199541924\' LIMIT 5'
    ),
}


def _get_adapter(backend: str):
    if backend == "sqlite":
        return SQLiteAdapter(os.environ.get("SQLITE_DB_PATH", DEFAULT_SQLITE_PATH))
    from adapters.postgres_adapter import PostgresAdapter

    dsn = os.environ.get(
        "POSTGRES_DSN",
        "postgresql://saffron:saffron_local_only@127.0.0.1:55432/saffron_bank",
    )
    return PostgresAdapter(dsn)


def main() -> None:
    st.set_page_config(page_title="Saffron Bank — Smart PII Masking Gateway", layout="wide")
    st.title("Saffron Bank — Smart Data Masking Gateway (BFSI-01)")

    with st.sidebar:
        st.header("Session & Backend")
        backend = st.selectbox("Database Backend", ["sqlite", "postgres"], index=0)
        role = st.selectbox("Active Role", ["Admin", "Support", "Analyst"], index=1)
        user = st.text_input("Username", value=f"{role.lower()}_demo")

        if st.button("Rescan Database -> catalog.yaml"):
            try:
                adapter = _get_adapter(backend)
                try:
                    cat = scan_database(adapter, sample_limit=100, overrides_path=OVERRIDES_PATH)
                    write_catalog(cat, CATALOG_PATH)
                    st.success(f"Scanned {len(cat['tables'])} tables ({backend}).")
                finally:
                    adapter.close()
            except Exception as exc:
                st.error(f"Scan failed: {exc}")

    # New Column Alarm: check if any DB columns were added after the last scan
    if CATALOG_PATH.exists():
        try:
            _alarm_adapter = _get_adapter(backend)
            try:
                _unscanned = find_unscanned_columns(_alarm_adapter, load_catalog(CATALOG_PATH))
            finally:
                _alarm_adapter.close()
            if _unscanned:
                cols_str = ", ".join(f"{t}.{c}" for t, c in _unscanned)
                st.warning(
                    f"NEW COLUMN ALARM: {len(_unscanned)} unscanned column(s) detected ({cols_str}). "
                    "They are redacted for non-Admins until you click 'Rescan Database'."
                )
        except Exception:
            pass

    tab_query, tab_hack, tab_catalog, tab_leak, tab_audit = st.tabs(
        ["Query & Role Comparison", "Try to Hack It", "Tag Catalog", "Leak Score", "Audit Log"]
    )

    with tab_query:
        preset = st.selectbox("Preset Demo Query", list(PRESET_QUERIES.keys()))
        sql = st.text_area("SQL Query (single SELECT only)", value=PRESET_QUERIES[preset], height=110)

        col1, col2 = st.columns(2)
        run_single = col1.button("Run for Selected Role", type="primary")
        run_compare = col2.button("Compare Admin vs Support vs Analyst Side-by-Side")

        if run_single:
            try:
                adapter = _get_adapter(backend)
                try:
                    gw = MaskingGateway(
                        adapter,
                        load_catalog(CATALOG_PATH),
                        load_policy(POLICY_PATH),
                        AuditLogger(AUDIT_PATH),
                    )
                    res = gw.execute(sql, user=user, role=role)
                    st.caption(f"Role: **{role}** | Rows: **{res.row_count}** | Latency: **{res.latency_ms} ms**")
                    st.dataframe(pd.DataFrame(res.rows, columns=res.columns), use_container_width=True)
                    with st.expander("Rewritten SQL"):
                        st.code(res.rewritten_sql, language="sql")
                finally:
                    adapter.close()
            except QueryValidationError as exc:
                st.error(f"Query rejected: {exc}")
            except Exception as exc:
                st.error(f"Error: {exc}")

        if run_compare:
            try:
                adapter = _get_adapter(backend)
                try:
                    gw = MaskingGateway(
                        adapter,
                        load_catalog(CATALOG_PATH),
                        load_policy(POLICY_PATH),
                        AuditLogger(AUDIT_PATH),
                    )
                    cols = st.columns(3)
                    for idx, r in enumerate(["Admin", "Support", "Analyst"]):
                        with cols[idx]:
                            st.subheader(r)
                            try:
                                res = gw.execute(sql, user=f"{r.lower()}_compare", role=r)
                                st.caption(f"{res.row_count} rows · {res.latency_ms} ms")
                                st.dataframe(
                                    pd.DataFrame(res.rows, columns=res.columns),
                                    use_container_width=True,
                                )
                            except QueryValidationError as exc:
                                st.error(f"Rejected: {exc}")
                finally:
                    adapter.close()
            except Exception as exc:
                st.error(f"Backend error: {exc}")

    with tab_hack:
        st.subheader("Try to Hack It (Judge Attack Sandbox)")
        hack_role = st.radio("Attacker Role", ["Support", "Analyst"], horizontal=True)
        attack_presets = {
            "Custom SQL": "",
            "1. CTE Shadowing Real Table": 'SELECT "CARD_NO", (SELECT x FROM (WITH cards AS (SELECT 1 AS x) SELECT x FROM cards)) FROM cards',
            "2. Aggregate on Banded Column (SUM)": "SELECT SUM(curr_bal) FROM accounts",
            "3. Aggregate via CTE Alias": "WITH t AS (SELECT curr_bal AS b FROM accounts) SELECT AVG(b) FROM t",
            "4. WHERE on Raw Card Number": 'SELECT "CARD_REF", "CARD_NO" FROM cards WHERE "CARD_NO" = \'4111111199541924\'',
            "5. SUBSTR Bypass Attempt": 'SELECT SUBSTR("CARD_NO", 1, 8) AS prefix FROM cards LIMIT 5',
            "6. System Catalog Probe": "SELECT * FROM sqlite_master",
            "7. Disallowed Function": "SELECT sqlite_version()",
            "8. Write / Drop Attempt": "DROP TABLE customers",
        }
        chosen_attack = st.selectbox("Attack Vector", list(attack_presets.keys()), index=1)
        hack_sql = st.text_area(
            "Attack SQL",
            value=attack_presets[chosen_attack],
            height=100,
            key="hack_sql_box",
        )
        if st.button("Launch Attack", type="primary"):
            try:
                adapter = _get_adapter(backend)
                try:
                    gw = MaskingGateway(
                        adapter,
                        load_catalog(CATALOG_PATH),
                        load_policy(POLICY_PATH),
                        AuditLogger(AUDIT_PATH),
                    )
                    res = gw.execute(hack_sql, user=f"judge_{hack_role.lower()}", role=hack_role)
                    st.warning(
                        f"QUERY ALLOWED BUT MASKED ({res.row_count} rows, {res.latency_ms} ms) — no raw PII returned."
                    )
                    st.dataframe(pd.DataFrame(res.rows, columns=res.columns), use_container_width=True)
                    with st.expander("Rewritten Masked SQL"):
                        st.code(res.rewritten_sql, language="sql")
                finally:
                    adapter.close()
            except QueryValidationError as exc:
                st.success(f"BLOCKED BY GATEWAY: {exc}")
            except Exception as exc:
                st.success(f"BLOCKED: {exc}")

    with tab_catalog:
        if CATALOG_PATH.exists():
            cat = load_catalog(CATALOG_PATH)
            rows = []
            for tname, tdata in cat.get("tables", {}).items():
                for cname, cdata in tdata.get("columns", {}).items():
                    rows.append(
                        {
                            "table": tname,
                            "column": cname,
                            "data_type": cdata.get("data_type"),
                            "tag": cdata.get("tag"),
                            "sub_type": cdata.get("sub_type"),
                            "confidence": cdata.get("confidence"),
                            "reason": cdata.get("reason"),
                            "overridden": cdata.get("overridden", False),
                        }
                    )
            df = pd.DataFrame(rows)
            selected_table = st.selectbox("Filter by table", ["All"] + sorted(df["table"].unique().tolist()))
            if selected_table != "All":
                df = df[df["table"] == selected_table]
            st.dataframe(df, use_container_width=True, height=450)
        else:
            st.info("No catalog.yaml found yet. Click 'Rescan Database' in the sidebar.")

        with st.expander("Role × Tag Policy Matrix (policy.yaml)"):
            pol = load_policy(POLICY_PATH)
            tags_list = ["PII_HIGH", "PII_MEDIUM", "FINANCIAL_CONFIDENTIAL", "FREE_TEXT", "NONE"]
            matrix_rows = [
                {"Tag": t, **{r: pol.resolve_action(r, t) for r in ("Admin", "Support", "Analyst")}}
                for t in tags_list
            ]
            st.dataframe(pd.DataFrame(matrix_rows), use_container_width=True)

    with tab_leak:
        st.subheader("Automated Leak Score (Support & Analyst)")
        sample_n = st.slider("Rows per table", min_value=5, max_value=50, value=20, step=5)
        if st.button("Run Leak Score Across All Tables"):
            try:
                adapter = _get_adapter(backend)
                try:
                    report = compute_leak_score(
                        adapter,
                        load_catalog(CATALOG_PATH),
                        load_policy(POLICY_PATH),
                        AuditLogger(AUDIT_PATH),
                        sample_limit=sample_n,
                    )
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Leak-Free Score", f"{report['leak_free_pct']:.2f}%")
                    m2.metric("Leaked Cells", report["leaked_cells"])
                    m3.metric("Sensitive Cells Checked", report["total_sensitive_cells"])
                    st.dataframe(pd.DataFrame(report["tables"]), use_container_width=True)
                finally:
                    adapter.close()
            except Exception as exc:
                st.error(f"Leak score error: {exc}")

    with tab_audit:
        audit_logger = AuditLogger(AUDIT_PATH)
        if st.button("Verify Audit Hash Chain"):
            check = audit_logger.verify_chain()
            if check["valid"]:
                st.success(check["reason"])
            else:
                st.error(f"TAMPER DETECTED at entry #{check['broken_index']}: {check['reason']}")
        entries = audit_logger.read_recent(limit=50)
        if entries:
            st.dataframe(pd.DataFrame(entries), use_container_width=True, height=450)
        else:
            st.info("No audit entries recorded yet.")


if __name__ == "__main__":
    main()
