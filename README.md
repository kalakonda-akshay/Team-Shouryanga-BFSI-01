# Smart Data Masking System for PII Protection (ZENITH'26 BFSI-01)

A database-agnostic SQL masking gateway that automatically scans schemas and row samples, tags sensitive fields, and dynamically masks query results at execution time by user role (`Admin`, `Support`, `Analyst`) without modifying underlying data.

## Quickstart (SQLite)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment
copy .env.example .env

# 4. Scan database and generate config/catalog.yaml
python -m app.cli scan --backend sqlite

# 5. Run the test suite
pytest -v

# 6. Launch the Streamlit dashboard
streamlit run app/dashboard.py
```

### CLI Usage

```powershell
# Run a query as Admin, Support, or Analyst
python -m app.cli query --backend sqlite --role Support --sql "SELECT c.cust_nm, a.curr_bal, k.CARD_NO FROM customers c JOIN accounts a ON c.customer_id = a.customer_id JOIN cards k ON a.account_no = k.LINKED_ACCT LIMIT 5"

# View recent audit log entries
python -m app.cli audit --limit 10
```

### Switching to PostgreSQL 16

Start PostgreSQL 16 (e.g., `docker compose up -d` inside the data pack folder, or a local PostgreSQL 16 instance loaded with `sql/postgres/01_schema.sql` and `02_data.sql`), verify `POSTGRES_DSN` in `.env`, and run:

```powershell
python -m app.cli scan --backend postgres
python -m app.cli query --backend postgres --role Analyst --sql 'SELECT "CARD_REF", "CARD_NO" FROM cards LIMIT 5'
```

## Architecture

- **`adapters/`**: `DatabaseAdapter` interface (`base.py`) with read-only `SQLiteAdapter` (`sqlite_adapter.py`) and `PostgresAdapter` (`postgres_adapter.py`). Adding a new database (e.g., MySQL) requires only a new adapter and its dialect expressions.
- **`scanner/`**: Combines column-name rules (abbreviations, Hinglish like `pita_nm`, case-insensitive) with value-pattern detectors (`rules.py`) to write `config/catalog.yaml` while preserving manual overrides in `config/overrides.yaml`.
- **`policy/`**: `config/policy.yaml` maps `role × tag × sub_type` to actions (`show`, `partial`, `hash`, `band`, `scrub`, `redact`). All mask functions live in `policy/masks.py`.
- **`engine/`**: `validator.py` enforces single-`SELECT` AST validation, function allow-listing, and fail-closed table/column checks. `rewriter.py` replaces every base-table reference (including inside joins, subqueries, CTEs, and `UNION`s) with a masked subquery *before* filters, joins, grouping, or ordering. `gateway.py` orchestrates validation, rewriting, read-only execution, error sanitization, and auditing.
- **`audit/`**: `logger.py` appends structured JSONL audit records (user, role, dialect, status, original/rewritten SQL, tables, row count, latency) without ever logging returned values or secrets.
- **`app/`**: `cli.py` and `dashboard.py` (Streamlit), both calling `MaskingGateway`.

## Demo Walkthrough

1. **Scan & Tag Catalog**: Run `python -m app.cli scan --backend sqlite` and inspect `config/catalog.yaml` (or the **Tag Catalog** tab in Streamlit) to see tags, confidence scores, and reasons (including `col_7` detected as PAN and `rrn`/`ref_no` kept as `NONE`).
2. **Side-by-Side Role Comparison**: Run the **Customer 360 (Join)** preset in Streamlit's **Compare Admin vs Support vs Analyst Side-by-Side** view.
3. **Cheat Attempt**: Run `SELECT "CARD_REF", "CARD_NO" FROM cards WHERE "CARD_NO" = '4111111199541924'` as `Analyst` — returns `0` rows because `CARD_NO` is hashed before `WHERE` runs.
4. **Backend Switch**: Switch backend to `postgres` in the sidebar or `--backend postgres` in CLI.
5. **Audit & Immutability**: Check the **Audit Log** tab (`audit_logs/audit.jsonl`) and verify underlying tables are untouched.

## Scanner Accuracy & Latency

Evaluated against `config/ground_truth.yaml` (`python -m scanner.evaluator`) across all **120 columns** in the 9 Saffron Bank tables:

- **Exact Tag Matches**: `120 / 120` (`100.00%`)
- **Sensitive (non-`NONE`) Precision / Recall**: `100.00%` / `100.00%`
  - `PII_HIGH`: P=100.00%, R=100.00% (`TP=8, FP=0, FN=0`)
  - `PII_MEDIUM`: P=100.00%, R=100.00% (`TP=12, FP=0, FN=0`)
  - `FINANCIAL_CONFIDENTIAL`: P=100.00%, R=100.00% (`TP=10, FP=0, FN=0`)
  - `FREE_TEXT`: P=100.00%, R=100.00% (`TP=6, FP=0, FN=0`)
  - `NONE`: P=100.00%, R=100.00% (`TP=84, FP=0, FN=0`)

Median query latency on SQLite (20-row 3-table join: `customers` ⋈ `accounts` ⋈ `cards`):
- **Admin**: `1.84 ms`
- **Support**: `512.34 ms`
- **Analyst**: `2409.60 ms`

## Known Limits

- **Subquery materialization overhead**: Wrapping base tables in masked subqueries prevents SQLite from pushing filters/limits into raw indexes on non-Admin queries, increasing latency on multi-table joins (as seen in the 2.4 s Analyst join above).
- **Live PostgreSQL parity**: `test_postgres_live_parity_with_sqlite` skips automatically when PostgreSQL 16 is not running on `127.0.0.1:55432`.
- **Single-statement SELECT only**: Multi-statement scripts, DDL/DML, `PRAGMA`, `ATTACH`, system catalogs, and functions outside `ALLOWED_FUNCTIONS` are rejected by design.
- **Regex-based free-text scrubbing**: `mask_scrub` scrubs structured patterns (cards, PAN, Aadhaar, SSN, email, UPI, phone, account numbers, and common JSON PII keys); unstructured free-text person names inside prose are not NER-redacted.
