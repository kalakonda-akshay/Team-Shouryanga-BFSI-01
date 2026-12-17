"""Tests for Task 8 leak-score checker."""

from __future__ import annotations

from pathlib import Path

from adapters.sqlite_adapter import SQLiteAdapter
from audit.logger import AuditLogger
from engine.leak_check import compute_leak_score
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog

DB_PATH = Path("B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db")


def test_leak_score_zero_leaks_across_all_tables(tmp_path: Path) -> None:
    adapter = SQLiteAdapter(DB_PATH)
    catalog = load_catalog("config/catalog.yaml")
    policy = load_policy("config/policy.yaml")
    logger = AuditLogger(tmp_path / "leak_audit.jsonl")
    try:
        report = compute_leak_score(adapter, catalog, policy, logger, sample_limit=10)
    finally:
        adapter.close()

    assert report["tables_checked"] == 9
    assert report["total_sensitive_cells"] > 0
    assert report["leaked_cells"] == 0
    assert report["leak_free_pct"] == 100.0
