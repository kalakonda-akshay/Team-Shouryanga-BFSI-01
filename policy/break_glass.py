"""Time-bound break-glass temporary Admin elevation."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class BreakGlassStore:
    """Persists temporary Admin elevation grants with automatic expiry."""

    def __init__(self, store_path: str | Path = "audit_logs/break_glass.json") -> None:
        self.store_path = Path(store_path)

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.store_path.exists():
            return {}
        try:
            return json.loads(self.store_path.read_text(encoding="utf-8")) or {}
        except Exception:
            return {}

    def _save(self, data: dict[str, dict[str, Any]]) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self.store_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def grant(
        self,
        *,
        user: str,
        ticket_id: str,
        reason: str,
        ttl_minutes: int = 15,
    ) -> dict[str, Any]:
        """Grant temporary Admin elevation to `user` for `ttl_minutes`."""
        if not ticket_id.strip() or not reason.strip():
            raise ValueError("Break-glass requires a non-empty ticket_id and reason.")
        now = datetime.now(timezone.utc)
        expires = now + timedelta(minutes=ttl_minutes)
        record = {
            "user": user,
            "ticket_id": ticket_id.strip(),
            "reason": reason.strip(),
            "granted_at": now.isoformat(),
            "expires_at": expires.isoformat(),
        }
        data = self._load()
        data[user] = record
        self._save(data)
        return record

    def active_grant(self, user: str) -> dict[str, Any] | None:
        """Return the active break-glass grant for `user`, or None if absent/expired."""
        data = self._load()
        rec = data.get(user)
        if not rec:
            return None
        expires = datetime.fromisoformat(rec["expires_at"])
        if datetime.now(timezone.utc) >= expires:
            return None
        return rec

    def effective_role(self, user: str, base_role: str) -> str:
        """Return 'Admin' if `user` has an active break-glass grant, else `base_role`."""
        return "Admin" if self.active_grant(user) is not None else base_role

    def revoke(self, user: str) -> None:
        """Revoke any active break-glass grant for `user`."""
        data = self._load()
        if user in data:
            del data[user]
            self._save(data)
