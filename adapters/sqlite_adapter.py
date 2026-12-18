"""Read-only SQLite implementation of DatabaseAdapter."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Sequence

from adapters.base import ColumnInfo, DatabaseAdapter
from policy.masks import mask_band, mask_hash, mask_partial, mask_redact, mask_scrub


class SQLiteAdapter(DatabaseAdapter):
    """SQLite backend opened strictly in read-only URI mode."""

    dialect = "sqlite"

    def __init__(self, db_path: str | Path) -> None:
        path = Path(db_path).resolve()
        if not path.exists():
            raise FileNotFoundError(f"SQLite database not found: {path}")
        self.db_path = path
        uri = f"file:{path.as_posix()}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        self._conn.execute("PRAGMA query_only = ON;")
        self._conn.execute("PRAGMA temp_store = MEMORY;")
        self._conn.execute("PRAGMA cache_size = -16384;")
        self._register_mask_functions()

    def _register_mask_functions(self) -> None:
        """Register deterministic masking UDFs so masking runs inside SQLite."""
        self._conn.create_function("mask_partial", 2, mask_partial, deterministic=True)
        self._conn.create_function("mask_hash", 1, mask_hash, deterministic=True)
        self._conn.create_function("mask_band", 2, mask_band, deterministic=True)
        self._conn.create_function("mask_scrub", 1, mask_scrub, deterministic=True)
        self._conn.create_function("mask_redact", 1, mask_redact, deterministic=True)

    def list_tables(self) -> list[str]:
        cur = self._conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name;"
        )
        return [row[0] for row in cur.fetchall()]

    def list_columns(self, table: str) -> list[ColumnInfo]:
        quoted = self._quote_ident(table)
        cur = self._conn.execute(f"PRAGMA table_info({quoted});")
        cols: list[ColumnInfo] = []
        for _cid, name, dtype, notnull, _dflt, pk in cur.fetchall():
            cols.append(
                ColumnInfo(
                    name=name,
                    data_type=dtype or "TEXT",
                    nullable=not bool(notnull),
                    is_pk=bool(pk),
                )
            )
        return cols

    def sample_values(self, table: str, column: str, limit: int = 100) -> list[Any]:
        t_q = self._quote_ident(table)
        c_q = self._quote_ident(column)
        sql = (
            f"SELECT {c_q} FROM {t_q} "
            f"WHERE {c_q} IS NOT NULL AND CAST({c_q} AS TEXT) != '' "
            f"LIMIT ?;"
        )
        cur = self._conn.execute(sql, (limit,))
        return [row[0] for row in cur.fetchall()]

    def execute_readonly(
        self, sql: str, params: Sequence[Any] | None = None
    ) -> tuple[list[str], list[tuple[Any, ...]]]:
        cur = self._conn.execute(sql, params or ())
        columns = [desc[0] for desc in cur.description] if cur.description else []
        rows = cur.fetchall()
        return columns, rows

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _quote_ident(name: str) -> str:
        escaped = name.replace('"', '""')
        return f'"{escaped}"'
