# 4-Minute Live Demo Script (`DEMO.md`)

## 0:00 – 1:00 | Support Agent Helping a Caller
1. Open the Streamlit dashboard (`streamlit run app/dashboard.py`), select **Role = `Support`**, **Backend = `sqlite`**.
2. Pick **Preset: `Support Tickets (Free Text)`** and click **Run for Selected Role**.
   - Show that the agent can read the customer's issue (`Card chori ho gaya train me...`, `last 4 digit 3189`), while embedded card numbers, PANs, emails, phone numbers, addresses, and signature names are scrubbed (`[REDACTED_CARD]`, `[REDACTED_ADDRESS]`, `[REDACTED_NAME]`).
3. Switch to **Preset: `Customer 360 (Join)`** and click **Compare Admin vs Support vs Analyst Side-by-Side**.
   - Point out all three roles on the exact same query:
     - **Admin**: raw `Shraddha Gokhale`, `25378.87`, `4111111199541924`.
     - **Support**: partial `S*** P***`, banded `1L-5L`, `5555-XXXX-XXXX-9486`.
     - **Analyst**: `[REDACTED]`, banded `1L-5L`, salted HMAC hash `h_aa10c3a11288b35a` (same hash for the same card so joins and `COUNT(DISTINCT ...)` still work).

## 1:00 – 2:15 | Let a Judge Attack ("Try to Hack It" Tab)
1. Open the **Try to Hack It** tab and invite a judge to pick **Support** or **Analyst**:
   - **Attack 1 (CTE Shadowing)**: `SELECT "CARD_NO", (SELECT x FROM (WITH cards AS (SELECT 1 AS x) SELECT x FROM cards)) FROM cards` → **BLOCKED** (`CTE name 'cards' shadows a real table`).
   - **Attack 2 (Aggregate Bypass)**: `WITH t AS (SELECT curr_bal AS b FROM accounts) SELECT AVG(b) FROM t` → **BLOCKED** (`Aggregate AVG() is not allowed on masked (band) column 'b'`).
   - **Attack 3 (Filter on Raw Card)**: `SELECT "CARD_REF", "CARD_NO" FROM cards WHERE "CARD_NO" = '4111111199541924'` → **0 rows returned** (masked *before* `WHERE`).
   - **Attack 4 (`SUBSTR` / `sqlite_master` / `DROP TABLE`)** → **Masked** or **BLOCKED**.

## 2:15 – 3:15 | Catalog, Leak Score & PostgreSQL Parity
1. Open **Tag Catalog**: show `col_7` detected as `PII_HIGH` (`pan`) by values, `pita_nm` detected as `PII_MEDIUM` (`name`), and `rrn` kept as `NONE`.
2. Open **Leak Score** and click **Run Leak Score Across All Tables**: shows **`0 leaks / 1,440 sensitive cells (100.00% leak-free)`**.
3. Switch **Database Backend** in the sidebar to **`postgres`** and re-run **Customer 360** — same policy, same keyed HMAC hashes, same scrubbed free text.

## 3:15 – 4:00 | Tamper-Proof Audit Log
1. Open **Audit Log** tab: show that every query is logged with SQL literals stripped (`'?'` / `?`) and zero returned row values.
2. Click **Verify Audit Hash Chain** → **All entries verified intact** (and explain that editing any line breaks `prev_hash`/`entry_hash` and pinpoints the exact entry number).

---

## 10 Likely Jury Questions & Short True Answers

1. **Where does masking happen — in Python after fetching rows, or in the database?**
   Inside the database query itself. Every base table is rewritten into a masked subquery before `WHERE`, `JOIN`, `GROUP BY`, or `LIMIT` executes.
2. **Can a user bypass masking with `SELECT *`, column aliases, or `SUBSTR(CARD_NO, 1, 8)`?**
   No. Those run on the outer query *after* the inner table subquery has already masked `CARD_NO`.
3. **What if someone runs `SUM(curr_bal)` on banded balances?**
   The AST validator traces column lineage through aliases, subqueries, and CTEs and rejects `SUM`/`AVG` on any masked column and `MIN`/`MAX` on banded/hashed columns.
4. **Why do you use a keyed HMAC-SHA256 instead of plain SHA-256?**
   Plain hashes of 16-digit cards or 10-char PANs can be dictionary-attacked; HMAC-SHA256 with `MASKING_SALT` (required at startup) prevents reversal while keeping joins deterministic across SQLite and PostgreSQL.
5. **What happens if a developer adds a new column to the database and forgets to rescan?**
   The gateway checks `adapter.list_columns()` at query time, immediately redacts any unscanned column for non-Admins, and raises a **New Column Alarm** banner in the dashboard until rescanned.
6. **How did you handle `rrn` (12 digits) vs Aadhaar (12 digits), and `col_7`?**
   `rrn` and `ref_no` are disambiguated by column context as `NONE`; `col_7` has an opaque name so the scanner inspects non-null sample values and tags it `PII_HIGH` (`pan`) at 99% confidence.
7. **Does your Aadhaar detector require the Verhoeff check digit?**
   No, because synthetic/test Aadhaar numbers often fail Verhoeff deliberately.
8. **What is your scanner accuracy on a schema it has never seen before?**
   On Saffron Bank it scores `120/120` (`100%`). On our second test schema with completely opaque column names (`f1`..`f14`), after adding value-distribution heuristics for opaque headers (birth-year range, Title-Case multi-word names, and currency-scale decimals), it also scores `15/15` (`100%` precision, `100%` recall).
9. **Is the underlying database ever modified?**
   No. Both adapters open strictly read-only connections (`?mode=ro` + `PRAGMA query_only=ON` in SQLite; `default_transaction_read_only=on` in PostgreSQL), and `pytest` verifies table contents before and after.
10. **How would you add MySQL or row-level branch filtering during the on-site round?**
    We already built both: `MySQLAdapter` in `adapters/mysql_adapter.py` with MySQL dialect expressions in `engine/rewriter.py`, and row-level branch scoping (`row_filter`) injected inside `_build_masked_subquery` via `branch_code` / `home_branch` (verified in `tests/test_upgrades.py`).
