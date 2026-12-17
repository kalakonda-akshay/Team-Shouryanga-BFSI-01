# Architecture & Data Flow (`ARCHITECTURE.md`)

## End-to-End Request Flow

```mermaid
flowchart LR
    U["User / Client<br/>(Streamlit / CLI / REST API)"] -->|"1. Login -> HS256 JWT<br/>+ Optional Break-Glass"| GW["MaskingGateway<br/>(engine/gateway.py)"]
    GW -->|"2. Check MASKING_SALT<br/>& Unscanned Columns"| CAT["catalog.yaml<br/>+ overrides.yaml"]
    GW -->|"3. Single-SELECT AST,<br/>Allow-list, CTE & Aggregate Check"| VAL["Validator<br/>(engine/validator.py)"]
    VAL -->|"4. Replace Base Tables<br/>with Masked Subqueries + Branch Scope"| REW["Rewriter<br/>(engine/rewriter.py)"]
    REW -->|"5. Read-Only Execution<br/>(SQLite / PostgreSQL / MySQL)"| DB[("Target Database<br/>(Unchanged)")]
    GW -->|"6. Strip Literals &<br/>SHA-256 Hash Chain"| AUD["AuditLogger<br/>(audit_logs/audit.jsonl)"]
```

## Security Boundaries (Fail-Closed)

1. **Authentication & Elevation**: `policy/auth.py` signs/verifies HS256 JWTs bound to `data/users.csv`; `policy/break_glass.py` enforces time-bound Admin elevation with mandatory ticket ID and reason.
2. **AST Validation**: Rejects DML/DDL, `PRAGMA`, `ATTACH`, multi-statements, system catalogs, disallowed functions, CTEs shadowing real tables, and `SUM`/`AVG` on masked columns (even through aliases/subqueries/CTEs).
3. **Pre-Filter Masking**: Every base-table reference (including inside joins, subqueries, CTEs, and `UNION`s) is wrapped in a masked subquery *before* `WHERE`, `GROUP BY`, `ORDER BY`, or `LIMIT` runs.
4. **Tamper-Evident Audit**: SQL literals are replaced with `'?'`/`?`, raw rows and `MASKING_SALT` are never logged, and every entry is chained via SHA-256 (`prev_hash` -> `entry_hash`).
