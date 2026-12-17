"""Read-only PostgreSQL 16 implementation of DatabaseAdapter."""

from __future__ import annotations

from typing import Any, Sequence

import psycopg

from adapters.base import ColumnInfo, DatabaseAdapter


class PostgresAdapter(DatabaseAdapter):
    """PostgreSQL backend opened in read-only session mode."""

    dialect = "postgres"

    def __init__(self, dsn: str, schema: str = "public") -> None:
        self.dsn = dsn
        self.schema = schema
        self._conn = psycopg.connect(
            dsn,
            options="-c default_transaction_read_only=on",
            autocommit=True,
        )

    def list_tables(self) -> list[str]:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = %s AND table_type = 'BASE TABLE' "
                "ORDER BY table_name;",
                (self.schema,),
            )
            return [row[0] for row in cur.fetchall()]

    def list_columns(self, table: str) -> list[ColumnInfo]:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT column_name, data_type, is_nullable "
                "FROM information_schema.columns "
                "WHERE table_schema = %s AND table_name = %s "
                "ORDER BY ordinal_position;",
                (self.schema, table),
            )
            return [
                ColumnInfo(
                    name=name,
                    data_type=dtype,
                    nullable=(nullable == "YES"),
                )
                for name, dtype, nullable in cur.fetchall()
            ]

    def sample_values(self, table: str, column: str, limit: int = 100) -> list[Any]:
        t_q = self._quote_ident(table)
        c_q = self._quote_ident(column)
        sql = (
            f"SELECT {c_q} FROM {t_q} "
            f"WHERE {c_q} IS NOT NULL AND CAST({c_q} AS TEXT) != '' "
            f"LIMIT %s;"
        )
        with self._conn.cursor() as cur:
            cur.execute(sql, (limit,))
            return [row[0] for row in cur.fetchall()]

    def execute_readonly(
        self, sql: str, params: Sequence[Any] | None = None
    ) -> tuple[list[str], list[tuple[Any, ...]]]:
        with self._conn.cursor() as cur:
            if params:
                cur.execute(sql, params)
            else:
                cur.execute(sql)
            columns = [desc.name for desc in cur.description] if cur.description else []
            rows = cur.fetchall()
            return columns, rows

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _quote_ident(name: str) -> str:
        escaped = name.replace('"', '""')
        return f'"{escaped}"'
