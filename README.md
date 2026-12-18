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

# 7. Launch React + Starlette Web Console (Primary UI + REST API)
cd frontend && npm install && npm run build && cd ..
uvicorn app.api:app --host 127.0.0.1 --port 8000

# 8. (Optional) Launch legacy Streamlit dashboard
streamlit run app/dashboard.py
```

### 3-Minute Judge Demo Flow
1. **Query & Compare**: Run `Customer 360` across `Admin`, `Support`, and `Analyst` side-by-side, open the **Rewritten SQL Drawer**, and export masked CSV.
2. **Try to Hack It**: Launch `CTE Shadowing`, `SUM(curr_bal)`, and `WHERE on Raw Card` to verify AST rejection and zero-leak masked filtering.
3. **Tag Catalog & Policy Matrix**: Inspect all 120 classified columns (including opaque `col_7`), RBI/DPDP regulatory mappings, and trigger **Rescan DB**.
4. **Autonomous Agents**: Run all 4 deterministic governance agents (`DiscoveryAgent`, `PolicyStewardAgent`, `RedTeamAgent`, `AuditWatcherAgent`).
5. **Compliance Proof**: Verify `100.00% Leak-Free`, the `SHA-256` audit chain, and live sanitized audit log entries.

### PostgreSQL Setup

Load `sql/postgres/01_schema.sql` and `sql/postgres/02_data.sql` into PostgreSQL (with `CREATE EXTENSION IF NOT EXISTS pgcrypto;`), set `POSTGRES_DSN` in `.env`, and pass `--backend postgres` to `app.cli` or select `postgres` in the dashboard sidebar.

## Architecture

- **`adapters/`**: `DatabaseAdapter` interface (`base.py`) with read-only `SQLiteAdapter` (`mode=ro`, `PRAGMA query_only=ON`, memory cache PRAGMAs), `PostgresAdapter` (`default_transaction_read_only=on`, quoted uppercase identifiers), and `MySQLAdapter` (`SET SESSION TRANSACTION READ ONLY`).
- **`scanner/`**: Header rules (abbreviations, Hinglish like `pita_nm`, case-insensitive) + value-pattern detectors (`rules.py`) writing `config/catalog.yaml` while preserving manual overrides in `config/overrides.yaml`.
- **`policy/`**: `config/policy.yaml` maps `role × tag × sub_type` to `show`, `partial`, `hash`, `band`, `scrub`, or `redact`. Mask functions live in `policy/masks.py`.
- **`engine/`**:
  - `validator.py`: Single-`SELECT` AST validator, function allow-list, CTE table-shadowing rejection, system-catalog blocking, and aggregate lineage checks (`SUM`/`AVG` rejected on any masked column; `MIN`/`MAX` rejected on `band`/`hash` columns, including through aliases, subqueries, and CTEs).
  - `rewriter.py`: Replaces every base-table reference (including inside joins, subqueries, CTEs, and `UNION`s) with a masked subquery *before* filters, joins, grouping, or ordering, with projection pruning and `show`-column filter pushdown.
  - `gateway.py`: Requires `MASKING_SALT`, detects newly added unscanned DB columns (redacting them for non-Admins), executes read-only, sanitizes non-Admin errors, and logs to `AuditLogger`.
  - `leak_check.py`: Runs `SELECT *` on every table as `Support` and `Analyst` and counts raw sensitive leaks.
- **`audit/`**: `logger.py` strips string/numeric literals from logged SQL and chains each JSONL entry to the previous one via SHA-256 (`prev_hash` → `entry_hash`), with `verify_chain()` and `read_recent()`.
- **`agents/`**: `orchestrator.py` runs 4 deterministic governance agents (`DiscoveryAgent`, `PolicyStewardAgent`, `RedTeamAgent`, `AuditWatcherAgent`) with zero external LLM/API calls.
- **`frontend/`**: Primary React 18 + Vite + Tailwind banking console (`QueryView`, `HackView`, `CatalogView`, `AgentsView`, `ComplianceView`, Schema Explorer, CSV export, Break-Glass grant/revoke).
- **`app/`**: `api.py` (Starlette REST API with OWASP security headers, per-IP rate limiting, payload bounds, JWT auth, and static `frontend/dist` hosting), `cli.py`, and legacy `dashboard.py` (Streamlit).
- **Deployment (`Dockerfile`, `render.yaml`)**: Multi-stage Docker build shipping minified Vite assets (`sourcemap: false`) and Python `.pyc` bytecode-only runtime as non-root `appuser` for Render.

## Security Rules

- **Fail-closed**: Unscanned tables are rejected; newly added unscanned columns are automatically redacted for non-Admins; unknown roles/tags default to `redact`; missing `MASKING_SALT` refuses startup.
- **Single `SELECT` only**: Rejects DML, DDL, `PRAGMA`, `ATTACH`, multi-statements, system schemas (`sqlite_*`, `pg_*`, `information_schema`), functions outside `ALLOWED_FUNCTIONS`, and CTEs that shadow real table names.
- **No data in logs or errors**: Returned values and `MASKING_SALT` are never logged; SQL literals are replaced with `'?'`/`?` before writing to `audit_logs/audit.jsonl`; DB error details are hidden from non-Admins.

## Test Results, Accuracy & Timings

- **Test Suite (`pytest -v`)**: **81 passed, 0 skipped** (SQLite + live PostgreSQL parity, MySQL dialect & 503 fallback, JWT auth, Owner login + RBAC privilege-escalation guards, break-glass grant/revoke, cross-table branch isolation, attack suite, scanner, masks, leak score, REST API + catalog override + interactive policy update, new column alarm, hash-chained audit log).
- **Leak Score (`app.cli leak-score --limit 20`)**: **0 leaks / 1,440 sensitive cells (`100.00%` leak-free)** across all 9 tables.
- **Scanner Accuracy**:
  - **Saffron Bank (`config/ground_truth.yaml`)**: **120 / 120** exact matches (`100.00%` precision & recall).
  - **Unseen Renamed Schema (`records_x`, opaque columns `f1`..`f14`)**: **15 / 15** exact matches (`100.00%` precision & recall via value-distribution heuristics for opaque headers).
- **Median Query Latency (20-row 3-table join, SQLite)**:
  - `Admin`: `1.39 ms` | `Support`: `419.13 ms` | `Analyst`: `227.24 ms` (4.4× faster via HMAC-SHA256 LRU cache & SQLite memory PRAGMAs)

## Environment Variables

| Variable | Required | Default / Example | Purpose |
| --- | --- | --- | --- |
| `MASKING_SALT` | Yes | *(set in `.env`)* | Secret key for HMAC-SHA256 hashing; gateway refuses to start if unset |
| `JWT_SECRET` | Optional | Derived from `MASKING_SALT` | Signing key for HS256 API/dashboard JWTs |
| `AKSHAY_PASSWORD` | Yes (Web UI) | *(set in `.env` / Render)* | Password for `akshay` Owner Sign-In (`POST /api/auth/akshay`) |
| `SQLITE_DB_PATH` | Yes (SQLite) | `B1_Smart_Data_Masking_PII (1)/.../saffron_bank.db` | Path to read-only SQLite database |
| `POSTGRES_DSN` | Yes (Postgres) | `postgresql://postgres:postgres@127.0.0.1:5432/saffron_bank` | PostgreSQL connection URI |
| `AUDIT_LOG_PATH` | Optional | `audit_logs/audit.jsonl` | Path to hash-chained JSONL audit log |
| `ALLOWED_ORIGINS` | Optional | `http://localhost:8501,http://127.0.0.1:8501` | Comma-separated CORS allow-list for REST API |

## Known Limits

- **Join subquery materialization**: Wrapping base tables in masked subqueries prevents SQLite from pushing join/limit plans into raw indexes on non-Admin multi-table joins (`227.24 ms` on the 3-table Analyst join after HMAC-SHA256 caching; `419.13 ms` on Support).
- **Unlabelled non-pattern columns**: Opaque-header heuristics (`col_*`, `f*`) require consistent sample patterns; generic non-opaque unlabelled text without cues falls back to `NONE` (unless unscanned, which fails closed to `[REDACTED]`).
- **Regex free-text scrubbing**: `mask_scrub` scrubs structured PII patterns, signatures, holder phrases, addresses with pincodes, and JSON PII keys; arbitrary prose names without context cues are not NER-redacted.

## AI Model & API Usage

**No AI/LLM models or external APIs are used inside the product.** All PII scanning, SQL AST parsing/rewriting, masking, hashing, and auditing execute deterministically and locally to guarantee zero external data leakage.

## Pre-Built Libraries & Data Pack Used

- **Provided Data Pack**: Saffron Bank Ltd (`B1_Smart_Data_Masking_PII`) synthetic BFSI dataset (schema, CSVs, and `users.csv`).
- **Libraries**: `sqlglot` (MIT), `streamlit` (Apache-2.0), `starlette` (BSD-3-Clause), `uvicorn` (BSD-3-Clause), `psycopg` (LGPL-3.0), `pyyaml` (MIT), `pandas` (BSD-3-Clause), `pytest` (MIT), `python-dotenv` (BSD-3-Clause).

## Relevant Licenses

All third-party dependencies use permissive/LGPL open-source licenses listed above. The project source code in this repository is provided for the ZENITH 2K26 BFSI-01 hackathon evaluation.

## AI Assistance Disclosure

AI coding assistants were used during development for scaffolding, refactoring, test generation, and documentation review. All architecture decisions, security rules, masking policies, and verification runs were reviewed and validated by the team.

## Originality Declaration

The masking gateway, scanner rules, policy engine, AST rewriter, leak-score checker, hash-chained audit logger, 4 autonomous agents, CLI, REST API, React console, and legacy Streamlit dashboard were built by **Team Shouryanga** for **ZENITH 2K26 (BFSI-01)** on top of the organizers' provided Saffron Bank dataset and standard open-source libraries.
