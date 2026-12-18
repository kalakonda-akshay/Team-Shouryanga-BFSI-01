# Architecture & Data Flow (`ARCHITECTURE.md`)

## End-to-End Request Flow

```mermaid
flowchart LR
    U["User / Client<br/>(React Console / CLI / Legacy Streamlit)"] -->|"1. Sign-In & Persona -> HS256 JWT<br/>+ Optional Break-Glass"| API["Starlette REST API<br/>(app/api.py)"]
    API -->|"2. Validate & Rewrite"| GW["MaskingGateway<br/>(engine/gateway.py)"]
    GW -->|"3. Check MASKING_SALT<br/>& Unscanned Columns"| CAT["catalog.yaml<br/>+ overrides.yaml"]
    GW -->|"4. Single-SELECT AST,<br/>Allow-list, CTE & Aggregate Check"| VAL["Validator<br/>(engine/validator.py)"]
    VAL -->|"5. Replace Base Tables<br/>with Masked Subqueries + Branch Scope"| REW["Rewriter<br/>(engine/rewriter.py)"]
    REW -->|"6. Read-Only Execution<br/>(SQLite / PostgreSQL / MySQL)"| DB[("Target Database<br/>(Unchanged)")]
    GW -->|"7. Strip Literals &<br/>SHA-256 Hash Chain"| AUD["AuditLogger<br/>(audit_logs/audit.jsonl)"]
    API -->|"8. Governance Swarm"| AGT["AgentOrchestrator<br/>(4 Deterministic Agents)"]
```

## Core Layers & Boundaries

1. **Interface Layer (`frontend/`, `app/api.py`, `app/cli.py`)**:
   - Primary web UI is the React 18 + Vite + Tailwind console (`frontend/src/`) served statically by `app/api.py` alongside `/api/*` REST endpoints.
   - `LoginPage.tsx` authenticates the Owner session (`akshay`) via `POST /api/auth/akshay`; `Session.tsx` manages persona switching (`support_ravi`, `analyst_kavya`, `admin_anita`), branch scoping, and Break-Glass elevation.
2. **AST Validation & Pre-Filter Rewriting (`engine/`)**:
   - Rejects DML/DDL, `PRAGMA`, `ATTACH`, multi-statements, system catalogs, disallowed functions, CTEs shadowing real tables, and `SUM`/`AVG` on masked columns (even through aliases/subqueries/CTEs).
   - Every base-table reference (including inside joins, subqueries, CTEs, and `UNION`s) is wrapped in a masked subquery *before* `WHERE`, `GROUP BY`, `ORDER BY`, or `LIMIT` runs.
3. **Catalog, Policy & Autonomous Agents (`scanner/`, `policy/`, `agents/`)**:
   - `scanner/` classifies columns via header/value heuristics and persists `config/catalog.yaml` while preserving manual edits in `config/overrides.yaml`.
   - `agents/orchestrator.py` runs 4 deterministic agents (`Discovery & Drift`, `Policy Steward`, `Red-Team & Leak-Check`, `Audit & Break-Glass Watcher`) with zero external LLM calls.
4. **Tamper-Evident Audit (`audit/logger.py`)**:
   - SQL literals are replaced with `'?'`/`?`, raw rows and `MASKING_SALT` are never logged, and every entry is chained via SHA-256 (`prev_hash` -> `entry_hash`).
