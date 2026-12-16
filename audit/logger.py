"""Structured JSONL audit logger (never logs returned row values or secrets)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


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


class AuditLogger:
    """Appends audit entries to a JSONL file and reads recent entries."""

    def __init__(self, log_path: str | Path = "audit_logs/audit.jsonl") -> None:
        self.log_path = Path(log_path)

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
        """Write an audit entry to disk without any row values or secrets."""
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            user=user,
            role=role,
            dialect=dialect,
            status=status,
            original_query=original_query,
            rewritten_query=rewritten_query,
            tables=sorted(set(tables)),
            row_count=row_count,
            latency_ms=round(latency_ms, 2),
            error=error,
        )
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")
        return entry

    def read_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return up to `limit` most recent audit entries (newest first)."""
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines if line.strip()]
        return list(reversed(records[-limit:]))
