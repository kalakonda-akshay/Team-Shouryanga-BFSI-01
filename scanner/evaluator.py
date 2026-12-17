"""Scanner precision/recall evaluation and gateway latency benchmark."""

from __future__ import annotations

import statistics
import tempfile
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

load_dotenv()

from adapters.sqlite_adapter import SQLiteAdapter
from audit.logger import AuditLogger
from engine.gateway import MaskingGateway
from policy.policy_loader import load_policy
from scanner.rules import TAGS
from scanner.scanner import load_catalog


def evaluate_scanner(
    catalog_path: str | Path = "config/catalog.yaml",
    ground_truth_path: str | Path = "config/ground_truth.yaml",
) -> dict[str, Any]:
    """Compute per-tag and sensitive-vs-NONE precision/recall against ground_truth.yaml."""
    catalog = load_catalog(catalog_path)
    truth = yaml.safe_load(Path(ground_truth_path).read_text(encoding="utf-8"))["tables"]

    pairs: list[tuple[str, str, str]] = []  # (table.col, true_tag, pred_tag)
    for table, cols in truth.items():
        cat_cols = catalog.get("tables", {}).get(table, {}).get("columns", {})
        for col, true_tag in cols.items():
            pred_tag = cat_cols.get(col, {}).get("tag", "MISSING")
            pairs.append((f"{table}.{col}", true_tag, pred_tag))

    per_tag: dict[str, dict[str, Any]] = {}
    for tag in TAGS:
        tp = sum(1 for _, t, p in pairs if t == tag and p == tag)
        fp = sum(1 for _, t, p in pairs if t != tag and p == tag)
        fn = sum(1 for _, t, p in pairs if t == tag and p != tag)
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        per_tag[tag] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
        }

    # Sensitive (tag != NONE) vs NONE
    s_tp = sum(1 for _, t, p in pairs if t != "NONE" and p != "NONE")
    s_fp = sum(1 for _, t, p in pairs if t == "NONE" and p != "NONE")
    s_fn = sum(1 for _, t, p in pairs if t != "NONE" and p == "NONE")
    mismatches = [
        {"column": name, "expected": t, "predicted": p}
        for name, t, p in pairs
        if t != p
    ]

    return {
        "total_columns": len(pairs),
        "exact_matches": sum(1 for _, t, p in pairs if t == p),
        "sensitive_precision": round(s_tp / (s_tp + s_fp), 4) if (s_tp + s_fp) else 1.0,
        "sensitive_recall": round(s_tp / (s_tp + s_fn), 4) if (s_tp + s_fn) else 1.0,
        "per_tag": per_tag,
        "mismatches": mismatches,
    }


def benchmark_latency(
    db_path: str | Path = "B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db",
    runs: int = 5,
) -> dict[str, float]:
    """Measure median query latency (ms) across Admin, Support, and Analyst."""
    sql = (
        'SELECT c.customer_id, c.cust_nm, a.account_no, a.curr_bal, k."CARD_NO" '
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        'JOIN cards k ON a.account_no = k."LINKED_ACCT" '
        "LIMIT 20"
    )
    adapter = SQLiteAdapter(db_path)
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    results: dict[str, float] = {}
    with tempfile.TemporaryDirectory() as tmp:
        gw = MaskingGateway(adapter, catalog, policy, AuditLogger(Path(tmp) / "bench.jsonl"))
        try:
            for role in ("Admin", "Support", "Analyst"):
                timings = [gw.execute(sql, user="bench", role=role).latency_ms for _ in range(runs)]
                results[role] = round(statistics.median(timings), 2)
        finally:
            adapter.close()
    return results


if __name__ == "__main__":
    report = evaluate_scanner()
    print("=== Scanner Accuracy Report ===")
    print(f"Total columns: {report['total_columns']}, Exact matches: {report['exact_matches']}")
    print(
        f"Sensitive (non-NONE) Precision: {report['sensitive_precision']:.2%}, "
        f"Recall: {report['sensitive_recall']:.2%}"
    )
    for tag, stats in report["per_tag"].items():
        print(f"  {tag:24s} P={stats['precision']:.2%} R={stats['recall']:.2%} (TP={stats['tp']}, FP={stats['fp']}, FN={stats['fn']})")
    print(f"Mismatches ({len(report['mismatches'])}): {report['mismatches']}")

    lat = benchmark_latency()
    print("\n=== Median Query Latency (20-row 3-table join, SQLite) ===")
    for role, ms in lat.items():
        print(f"  {role:10s}: {ms} ms")
