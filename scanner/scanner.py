"""Database scanner that generates catalog.yaml while preserving manual overrides."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from adapters.base import DatabaseAdapter
from scanner.rules import DetectionResult, classify_column


def _load_overrides(overrides_path: Path | None) -> dict[str, dict[str, Any]]:
    if not overrides_path or not overrides_path.exists():
        return {}
    raw = yaml.safe_load(overrides_path.read_text(encoding="utf-8")) or {}
    data = raw.get("overrides", raw) if isinstance(raw, dict) else {}
    flat: dict[str, dict[str, Any]] = {}
    for k, v in data.items():
        if isinstance(v, dict) and "tag" in v:
            flat[k] = v
        elif isinstance(v, dict):
            for col_name, col_ov in v.items():
                if isinstance(col_ov, dict) and "tag" in col_ov:
                    flat[f"{k}.{col_name}"] = col_ov
    return flat


def scan_database(
    adapter: DatabaseAdapter,
    sample_limit: int = 100,
    overrides_path: str | Path | None = None,
) -> dict[str, Any]:
    """Scan all tables/columns via `adapter` and return the catalog dictionary."""
    overrides = _load_overrides(Path(overrides_path) if overrides_path else None)
    tables_out: dict[str, dict[str, Any]] = {}

    for table in adapter.list_tables():
        cols_out: dict[str, dict[str, Any]] = {}
        for col in adapter.list_columns(table):
            override_key = f"{table}.{col.name}"
            if override_key in overrides:
                ov = overrides[override_key]
                cols_out[col.name] = {
                    "data_type": col.data_type,
                    "tag": ov["tag"],
                    "sub_type": ov.get("sub_type", "override"),
                    "confidence": float(ov.get("confidence", 1.0)),
                    "reason": ov.get("reason", "Manual override from overrides.yaml"),
                    "overridden": True,
                }
                continue

            samples = adapter.sample_values(table, col.name, limit=sample_limit)
            result: DetectionResult = classify_column(table, col.name, col.data_type, samples)
            cols_out[col.name] = {
                "data_type": col.data_type,
                "tag": result.tag,
                "sub_type": result.sub_type,
                "confidence": result.confidence,
                "reason": result.reason,
                "overridden": False,
            }
        tables_out[table] = {"columns": cols_out}

    return {
        "version": 1,
        "dialect": adapter.dialect,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "tables": tables_out,
    }


def write_catalog(catalog: dict[str, Any], catalog_path: str | Path) -> Path:
    """Write catalog dictionary to YAML file."""
    out = Path(catalog_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(catalog, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return out


def load_catalog(catalog_path: str | Path) -> dict[str, Any]:
    """Load catalog dictionary from YAML file."""
    path = Path(catalog_path)
    if not path.exists():
        raise FileNotFoundError(f"Catalog file not found: {path}")
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
