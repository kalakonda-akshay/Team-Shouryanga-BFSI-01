"""Structured JSONL audit logger (never logs returned row values or secrets)."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sqlglot
from sqlglot import exp


def sanitize_sql_for_audit(sql: str | None) -> str | None:
    """Replace all string and numeric literals in SQL so audit logs never hold raw values or salts."""
    if sql is None:
        return None
    try:
        parsed = sqlglot.parse_one(sql)
        tree = parsed.copy()
        # Strip every literal (e.g. WHERE CARD_NO = '4111...' or CONVERT_TO('salt', ...))
        # so neither user-supplied PII probes nor MASKING_SALT ever reach disk.
        for lit in list(tree.find_all(exp.Literal)):
            if lit.is_string:
                lit.replace(exp.Literal.string("?"))
            else:
                lit.replace(exp.Placeholder())
        return tree.sql()
    except Exception:
        cleaned = re.sub(r"'[^']*'", "'?'", sql)
        return re.sub(r"\b\d+(?:\.\d+)?\b", "?", cleaned)


@dataclass(frozen=True)
class AuditEntry:
    """Single query audit record."""

    timestamp: str
    user: str
    role: str
    dialect: str
    status: str
    original_query: str
    rewritten_query: str | None
    tables: list[str]
    row_count: int | None
    latency_ms: float
    error: str | None = None
    prev_hash: str = "GENESIS"
    entry_hash: str = ""


def _compute_entry_hash(payload: dict[str, Any]) -> str:
    """Compute SHA-256 hash over all audit fields excluding `entry_hash`."""
    canonical = {k: v for k, v in payload.items() if k != "entry_hash"}
    encoded = json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AuditLogger:
    """Appends hash-chained audit entries to a JSONL file and verifies integrity."""

    _WRITE_LOCK = threading.Lock()

    def __init__(self, log_path: str | Path = "audit_logs/audit.jsonl") -> None:
        self.log_path = Path(log_path)

    def _last_hash(self) -> str:
        if not self.log_path.exists():
            return "GENESIS"
        lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return "GENESIS"
        try:
            last = json.loads(lines[-1])
            return str(last.get("entry_hash") or "GENESIS")
        except Exception:
            return "CORRUPT"

    def log(
        self,
        *,
        user: str,
        role: str,
        dialect: str,
        status: str,
        original_query: str,
        rewritten_query: str | None,
        tables: list[str],
        row_count: int | None,
        latency_ms: float,
        error: str | None = None,
    ) -> AuditEntry:
        """Write a hash-chained audit entry to disk without any row values or secrets."""
        with self._WRITE_LOCK:
            prev_hash = self._last_hash()
            base_entry = AuditEntry(
                timestamp=datetime.now(timezone.utc).isoformat(),
                user=user,
                role=role,
                dialect=dialect,
                status=status,
                original_query=sanitize_sql_for_audit(original_query) or "",
                rewritten_query=sanitize_sql_for_audit(rewritten_query),
                tables=sorted(set(tables)),
                row_count=row_count,
                latency_ms=round(latency_ms, 2),
                error=error,
                prev_hash=prev_hash,
                entry_hash="",
            )
            payload = asdict(base_entry)
            entry_hash = _compute_entry_hash(payload)
            payload["entry_hash"] = entry_hash
            entry = AuditEntry(**payload)

            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
                fh.flush()
            return entry

    def verify_chain(self) -> dict[str, Any]:
        """Verify every audit entry's hash chain and report the exact break point if tampered."""
        if not self.log_path.exists():
            return {"valid": True, "total_entries": 0, "broken_index": None, "reason": "No audit log yet."}
        lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        expected_prev = "GENESIS"
        for idx, line in enumerate(lines, start=1):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                return {
                    "valid": False,
                    "total_entries": len(lines),
                    "broken_index": idx,
                    "reason": f"Entry #{idx} is invalid JSON: {exc}",
                }
            if rec.get("prev_hash") != expected_prev:
                return {
                    "valid": False,
                    "total_entries": len(lines),
                    "broken_index": idx,
                    "reason": f"Entry #{idx} prev_hash mismatch (expected {expected_prev[:12]}...).",
                }
            expected_hash = _compute_entry_hash(rec)
            if rec.get("entry_hash") != expected_hash:
                return {
                    "valid": False,
                    "total_entries": len(lines),
                    "broken_index": idx,
                    "reason": f"Entry #{idx} content hash mismatch (record was modified).",
                }
            expected_prev = expected_hash
        return {
            "valid": True,
            "total_entries": len(lines),
            "broken_index": None,
            "reason": f"All {len(lines)} audit entries verified intact.",
        }

    def read_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return up to `limit` most recent audit entries (newest first)."""
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines if line.strip()]
        return list(reversed(records[-limit:]))
