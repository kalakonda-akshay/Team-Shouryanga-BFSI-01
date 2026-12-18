"""Policy loader and role x tag action resolver."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Policy:
    """Loaded role-based masking policy with fail-closed defaults."""

    roles: dict[str, dict[str, Any]]

    def resolve_action(self, role: str, tag: str | None, sub_type: str = "general") -> str:
        """Return the masking action for (role, tag, sub_type), failing closed to 'redact'."""
        if role not in self.roles:
            return "redact"
        role_cfg = self.roles[role]
        if not tag:
            # Unscanned column: fail closed for non-Admins
            return role_cfg.get("default", "redact")
        tags_cfg = role_cfg.get("tags", {})
        if tag not in tags_cfg:
            # Unknown classification tag fails closed to 'redact' for non-Admins
            return "show" if self.is_admin(role) else "redact"
        tag_cfg = tags_cfg[tag]
        if isinstance(tag_cfg, str):
            return tag_cfg
        sub_types = tag_cfg.get("sub_types", {})
        if sub_type in sub_types:
            return sub_types[sub_type]
        return tag_cfg.get("default", role_cfg.get("default", "redact"))

    def is_admin(self, role: str) -> bool:
        """Return True if the role has unrestricted 'show' default."""
        return role in self.roles and self.roles[role].get("default") == "show"


def load_policy(policy_path: str | Path) -> Policy:
    """Load policy.yaml from disk."""
    path = Path(policy_path)
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return Policy(roles=raw.get("roles", {}))
