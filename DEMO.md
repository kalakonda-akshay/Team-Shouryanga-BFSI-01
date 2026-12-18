# 3-Minute Live Judge Demonstration (`DEMO.md`)

> **Primary Interface:** React + Starlette Console at `http://127.0.0.1:8000` (or deployed Render URL).  
> *(Legacy Streamlit dashboard `streamlit run app/dashboard.py` remains available as an optional fallback.)*

---

## 0:00 – 0:20 | The Banking Problem (20s)
- **Target Users:** Bank Support agents, Data Analysts, and Compliance/Audit teams querying core customer databases.
- **Problem:** Giving analysts or support staff raw SQL access exposes Aadhaar, PAN, card numbers, and balances—yet altering legacy core-banking schemas or writing per-app masking code breaks existing queries and misses SQL bypasses (`SUBSTR`, `CTE`, `SUM`).
- **Solution:** Saffron Bank SQL Masking Gateway sits read-only in front of SQLite, PostgreSQL, or MySQL and rewrites every query *inside the database AST* by user role before filtering, joining, or grouping runs.

## 0:20 – 1:50 | Main Banking Workflow (90s)
1. **Owner Sign-In (`LoginPage`):** Sign in as `akshay` (`POST /api/auth/akshay`) to unlock the Saffron Bank console.
2. **Query & Compare (`QueryView` — Default View):**
   - Select **Customer 360** (3-table join across `customers`, `accounts`, `cards`) and click **Compare 3 roles**:
     - **Admin:** sees stored values (`cust_nm`, `curr_bal`, `CARD_NO`).
     - **Support:** sees partial masks (`XXXX-XXXX`, `S*** P***`) and banded balances (`1L-5L`) to verify callers.
     - **Analyst:** sees `[REDACTED]`, banded balances, and salted HMAC hashes (`h_...`) so `JOIN` and `COUNT(DISTINCT ...)` still work without raw PII.
   - Open the **Rewritten SQL Drawer** to prove masking happens inside the inner subquery before `JOIN`/`LIMIT`, then click **Export CSV** on a single-role result.
   - Switch to **Support Tickets** to show free-text scrubbing (`[REDACTED_CARD]`, `[REDACTED_ADDRESS]`) inside `ticket_text` / `notes`.

## 1:50 – 2:30 | Product Differentiation (40s)
1. **Try to Hack It (`HackView`):** Invite a judge to attack as `Support` or `Analyst`:
   - `CTE Shadowing` → **BLOCKED BY GATEWAY** (`CTE name 'cards' shadows a real table`).
   - `SUM(curr_bal)` / `CTE Alias Aggregate` → **BLOCKED BY GATEWAY** (lineage check blocks `SUM`/`AVG` on banded columns).
   - `WHERE "CARD_NO" = '4111111199541924'` → **0 rows returned** (masked before `WHERE`).
2. **Tag Catalog & Override (`CatalogView`):** Show `col_7` in `loan_applications` detected as `PII_HIGH` (`pan`) by value inspection despite an opaque header, RBI/DPDP mappings, **Edit** inline tag override, and **Rescan DB**.
3. **Autonomous Agents (`AgentsView`):** Run all 4 deterministic agents (`Discovery & Drift`, `Policy Steward`, `Red-Team & Leak-Check`, `Audit & Break-Glass Watcher`) with zero external API/LLM data leakage.

## 2:30 – 3:00 | Evidence & Honest Limitations (30s)
1. **Compliance Proof (`ComplianceView`):** Show **Automated Leak Score** (`0 leaks / 1,440 sensitive cells = 100.00% leak-free`, *measured on SQLite*), **SHA-256 Chain Intact** (`audit_logs/audit.jsonl`), **Recent Audit Log Entries**, and **Export JSONL**.
2. **Honest Limitations:**
   - **Query latency:** `Analyst` 3-table join takes `~1.0 s` on SQLite (`1001.35 ms` measured) because HMAC-SHA256 join keys run in Python UDFs across joined rows before `LIMIT`.
   - **Ephemeral free-tier disk:** On Render free tier without `STATE_DIR` persistent storage, `audit_logs/` and `overrides.yaml` reset on container restart (use **Export JSONL** to archive).
   - **External DB servers:** Live `postgres` and `mysql` servers require running external DB instances (`MySQL` returns `503` cleanly when offline).
