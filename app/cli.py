"""CLI entry point for scanning, querying through the MaskingGateway, and viewing audit logs."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from adapters.base import DatabaseAdapter
from adapters.sqlite_adapter import SQLiteAdapter
from agents.orchestrator import AgentOrchestrator
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway
from engine.leak_check import compute_leak_score
from engine.validator import QueryValidationError
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog, scan_database, write_catalog

DEFAULT_SQLITE_PATH = "B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db"


def get_adapter(backend: str) -> DatabaseAdapter:
    """Instantiate the requested read-only DatabaseAdapter."""
    load_dotenv()
    if backend == "sqlite":
        db_path = os.environ.get("SQLITE_DB_PATH", DEFAULT_SQLITE_PATH)
        return SQLiteAdapter(db_path)
    if backend == "postgres":
        from adapters.postgres_adapter import PostgresAdapter

        dsn = os.environ.get(
            "POSTGRES_DSN",
            "postgresql://saffron:saffron_local_only@127.0.0.1:55432/saffron_bank",
        )
        return PostgresAdapter(dsn)
    raise ValueError(f"Unsupported backend: {backend}")


def main(argv: list[str] | None = None) -> int:
    """Run CLI subcommands."""
    parser = argparse.ArgumentParser(description="Saffron Bank Smart Data Masking CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan database and write catalog.yaml")
    scan_p.add_argument("--backend", choices=["sqlite", "postgres"], default="sqlite")
    scan_p.add_argument("--out", default="config/catalog.yaml")
    scan_p.add_argument("--overrides", default="config/overrides.yaml")
    scan_p.add_argument("--samples", type=int, default=100)

    query_p = sub.add_parser("query", help="Execute a SELECT query through the masking gateway")
    query_p.add_argument("--backend", choices=["sqlite", "postgres"], default="sqlite")
    query_p.add_argument("--role", choices=["Admin", "Support", "Analyst"], required=True)
    query_p.add_argument("--user", default="cli_user")
    query_p.add_argument("--sql", required=True)
    query_p.add_argument("--catalog", default="config/catalog.yaml")
    query_p.add_argument("--policy", default="config/policy.yaml")
    query_p.add_argument("--show-rewritten", action="store_true")

    audit_p = sub.add_parser("audit", help="Print recent audit log entries or verify hash chain")
    audit_p.add_argument("--limit", type=int, default=20)
    audit_p.add_argument("--verify", action="store_true", help="Verify tamper-evident hash chain")

    leak_p = sub.add_parser("leak-score", help="Run every table as Support & Analyst and count raw PII leaks")
    leak_p.add_argument("--backend", choices=["sqlite", "postgres"], default="sqlite")
    leak_p.add_argument("--limit", type=int, default=20)
    leak_p.add_argument("--catalog", default="config/catalog.yaml")
    leak_p.add_argument("--policy", default="config/policy.yaml")

    agents_p = sub.add_parser("agents", help="Run all 4 governance, red-team, audit, and steward agents")
    agents_p.add_argument("--backend", choices=["sqlite", "postgres"], default="sqlite")
    agents_p.add_argument("--limit", type=int, default=10)
    agents_p.add_argument("--catalog", default="config/catalog.yaml")
    agents_p.add_argument("--policy", default="config/policy.yaml")

    args = parser.parse_args(argv)
    load_dotenv()
    audit_path = os.environ.get("AUDIT_LOG_PATH", "audit_logs/audit.jsonl")

    if args.command == "scan":
        adapter = get_adapter(args.backend)
        try:
            catalog = scan_database(adapter, sample_limit=args.samples, overrides_path=args.overrides)
            out = write_catalog(catalog, args.out)
            print(f"Scanned {len(catalog['tables'])} tables ({args.backend}) -> {out}")
        finally:
            adapter.close()
        return 0

    if args.command == "query":
        adapter = get_adapter(args.backend)
        try:
            catalog = load_catalog(args.catalog)
            policy = load_policy(args.policy)
            gw = MaskingGateway(adapter, catalog, policy, AuditLogger(audit_path))
            try:
                res = gw.execute(args.sql, user=args.user, role=args.role)
            except QueryValidationError as exc:
                print(f"REJECTED: {exc}", file=sys.stderr)
                return 2
            if args.show_rewritten:
                print(f"-- Rewritten SQL ({res.latency_ms} ms):\n{res.rewritten_sql}\n")
            print(" | ".join(res.columns))
            print("-" * 60)
            for row in res.rows:
                print(" | ".join(str(v) for v in row))
            print(f"\n({res.row_count} rows, {res.latency_ms} ms)")
        finally:
            adapter.close()
        return 0

    if args.command == "audit":
        logger = AuditLogger(audit_path)
        if args.verify:
            res = logger.verify_chain()
            print(json.dumps(res, indent=2))
            return 0 if res["valid"] else 1
        entries = logger.read_recent(limit=args.limit)
        print(json.dumps(entries, indent=2))
        return 0

    if args.command == "leak-score":
        adapter = get_adapter(args.backend)
        try:
            catalog = load_catalog(args.catalog)
            policy = load_policy(args.policy)
            report = compute_leak_score(
                adapter, catalog, policy, AuditLogger(audit_path), sample_limit=args.limit
            )
            print(
                f"Leak Score ({args.backend}): {report['leaked_cells']} leaks / "
                f"{report['total_sensitive_cells']} sensitive cells "
                f"({report['leak_free_pct']:.2f}% leak-free across {report['tables_checked']} tables)"
            )
            for row in report["tables"]:
                print(
                    f"  {row['table']:25s} sensitive_cols={row['sensitive_cols']:2d} "
                    f"checked={row['cells_checked']:4d} leaks={row['leaked_cells']}"
                )
        finally:
            adapter.close()
        return 0

    if args.command == "agents":
        adapter = get_adapter(args.backend)
        try:
            catalog = load_catalog(args.catalog)
            policy = load_policy(args.policy)
            res = AgentOrchestrator(
                adapter, catalog, policy, AuditLogger(audit_path), sample_limit=args.limit
            ).run_all()
            print(f"Agent Orchestrator ({args.backend}): overall_status={res['overall_status'].upper()}")
            for rep in res["agents"]:
                print(f"  [{rep['status'].upper():7s}] {rep['agent_name']}: {rep['summary']}")
        finally:
            adapter.close()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
