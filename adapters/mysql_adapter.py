"""Read-only MySQL 8.0 implementation of DatabaseAdapter."""

from __future__ import annotations

from typing import Any, Sequence

from adapters.base import ColumnInfo, DatabaseAdapter


class MySQLAdapter(DatabaseAdapter):
    """MySQL 8.0 backend opened in read-only session mode."""

    dialect = "mysql"

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 53306,
        user: str = "saffron",
        password: str = "saffron_local_only",
        database: str = "saffron_bank",
    ) -> None:
        try:
            import pymysql  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "PyMySQL is required for MySQLAdapter (pip install pymysql)."
            ) from exc

        self.database = database
        self._conn = pymysql.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=database,
            charset="utf8mb4",
            autocommit=True,
        )
        with self._conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY;")

    def list_tables(self) -> list[str]:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = %s AND table_type = 'BASE TABLE' "
                "ORDER BY table_name;",
                (self.database,),
            )
            return [row[0] for row in cur.fetchall()]

    def list_columns(self, table: str) -> list[ColumnInfo]:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT column_name, data_type, is_nullable "
                "FROM information_schema.columns "
                "WHERE table_schema = %s AND table_name = %s "
                "ORDER BY ordinal_position;",
                (self.database, table),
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
            f"WHERE {c_q} IS NOT NULL AND CAST({c_q} AS CHAR) != '' "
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
            columns = [desc[0] for desc in cur.description] if cur.description else []
            rows = list(cur.fetchall())
            return columns, rows

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _quote_ident(name: str) -> str:
        escaped = name.replace("`", "``")
        return f"`{escaped}`"
