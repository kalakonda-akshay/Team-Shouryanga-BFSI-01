# Smart Data Masking System for PII Protection (ZENITH'26 BFSI-01)

A database-agnostic SQL masking gateway for **Saffron Bank Ltd** that automatically scans schemas and row samples, tags sensitive fields, and dynamically masks query results at execution time by user role (`Admin`, `Support`, `Analyst`) without altering stored data.

## How to Run

```powershell
# 1. Create virtual environment & install dependencies
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Configure environment (MASKING_SALT is required; gateway refuses to start without it)
copy .env.example .env

# 3. Scan SQLite database -> config/catalog.yaml
python -m app.cli scan --backend sqlite

# 4. Run full test suite (SQLite + live PostgreSQL parity)
pytest -v

# 5. Run automated leak score across all 9 tables
python -m app.cli leak-score --backend sqlite --limit 20

# 6. Verify tamper-evident audit hash chain
python -m app.cli audit --verify

# 7. Launch Streamlit dashboard
streamlit run app/dashboard.py

# 8. (Optional) Launch REST API (Postman / curl)
uvicorn app.api:app --host 127.0.0.1 --port 8000
```

### PostgreSQL Setup

Load `sql/postgres/01_schema.sql` and `sql/postgres/02_data.sql` into PostgreSQL (with `CREATE EXTENSION IF NOT EXISTS pgcrypto;`), set `POSTGRES_DSN` in `.env`, and pass `--backend postgres` to `app.cli` or select `postgres` in the dashboard sidebar.

## Architecture

- **`adapters/`**: `DatabaseAdapter` interface (`base.py`) with read-only `SQLiteAdapter` (`mode=ro`, `PRAGMA query_only=ON`) and `PostgresAdapter` (`default_transaction_read_only=on`, quoted uppercase identifiers).
- **`scanner/`**: Header rules (abbreviations, Hinglish like `pita_nm`, case-insensitive) + value-pattern detectors (`rules.py`) writing `config/catalog.yaml` while preserving manual overrides in `config/overrides.yaml`.
- **`policy/`**: `config/policy.yaml` maps `role × tag × sub_type` to `show`, `partial`, `hash`, `band`, `scrub`, or `redact`. Mask functions live in `policy/masks.py`.
- **`engine/`**:
  - `validator.py`: Single-`SELECT` AST validator, function allow-list, CTE table-shadowing rejection, system-catalog blocking, and aggregate lineage checks (`SUM`/`AVG` rejected on any masked column; `MIN`/`MAX` rejected on `band`/`hash` columns, including through aliases, subqueries, and CTEs).
  - `rewriter.py`: Replaces every base-table reference (including inside joins, subqueries, CTEs, and `UNION`s) with a masked subquery *before* filters, joins, grouping, or ordering, with projection pruning and `show`-column filter pushdown.
  - `gateway.py`: Requires `MASKING_SALT`, detects newly added unscanned DB columns (redacting them for non-Admins), executes read-only, sanitizes non-Admin errors, and logs to `AuditLogger`.
  - `leak_check.py`: Runs `SELECT *` on every table as `Support` and `Analyst` and counts raw sensitive leaks.
- **`audit/`**: `logger.py` strips string/numeric literals from logged SQL and chains each JSONL entry to the previous one via SHA-256 (`prev_hash` → `entry_hash`), with `verify_chain()`.
- **`app/`**: `cli.py`, `dashboard.py` (Query & Role Comparison, Try to Hack It, Tag Catalog + Policy Matrix, New Column Alarm, Leak Score, Audit Log + Chain Verify), and `api.py` (thin Starlette REST API).

## Security Rules

- **Fail-closed**: Unscanned tables are rejected; newly added unscanned columns are automatically redacted for non-Admins; unknown roles/tags default to `redact`; missing `MASKING_SALT` refuses startup.
- **Single `SELECT` only**: Rejects DML, DDL, `PRAGMA`, `ATTACH`, multi-statements, system schemas (`sqlite_*`, `pg_*`, `information_schema`), functions outside `ALLOWED_FUNCTIONS`, and CTEs that shadow real table names.
- **No data in logs or errors**: Returned values and `MASKING_SALT` are never logged; SQL literals are replaced with `'?'`/`?` before writing to `audit_logs/audit.jsonl`; DB error details are hidden from non-Admins.

## Test Results, Accuracy & Timings

- **Test Suite (`pytest -v`)**: **65 passed, 0 skipped** (SQLite + live PostgreSQL parity, attack suite, scanner, masks, leak score, REST API, new column alarm, hash-chained audit log).
- **Leak Score (`app.cli leak-score --limit 20`)**: **0 leaks / 1,440 sensitive cells (`100.00%` leak-free)** across all 9 tables.
- **Scanner Accuracy**:
  - **Saffron Bank (`config/ground_truth.yaml`)**: **120 / 120** exact matches (`100.00%` precision & recall).
  - **Unseen Renamed Schema (`records_x`, opaque columns `f1`..`f14`)**: **12 / 15** exact matches (`100.00%` precision, `75.00%` recall). Misses: `f8` (unlabelled `YYYY-MM-DD` DOB), `f9` (unlabelled person name), `f10` (unlabelled float balance).
- **Median Query Latency (20-row 3-table join, SQLite)**:
  - `Admin`: `2.50 ms` | `Support`: `261.84 ms` | `Analyst`: `1001.47 ms`

## Known Limits

- **Join subquery materialization**: Wrapping base tables in masked subqueries prevents SQLite from pushing join/limit plans into raw indexes on non-Admin multi-table joins (~2.5 s on the 3-table Analyst join).
- **Unlabelled non-pattern columns**: Without column names, generic dates (`YYYY-MM-DD`), 2-word names, and plain floats cannot be reliably distinguished from non-PII dates/cities/rates by regex alone (reflected in the 75% unseen-schema recall).
- **Regex free-text scrubbing**: `mask_scrub` scrubs structured PII patterns, signatures, holder phrases, addresses with pincodes, and JSON PII keys; arbitrary prose names without context cues are not NER-redacted.
