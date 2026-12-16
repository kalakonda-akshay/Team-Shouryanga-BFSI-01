"""Abstract database adapter interface for schema inspection and read-only queries."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Sequence


@dataclass(frozen=True)
class ColumnInfo:
    """Metadata for a single database column."""

    name: str
    data_type: str
    nullable: bool = True
    is_pk: bool = False


class DatabaseAdapter(ABC):
    """Database-agnostic interface for metadata, sampling, and read-only execution."""

    dialect: str = "generic"

    @abstractmethod
    def list_tables(self) -> list[str]:
        """Return all user table names in the database."""

    @abstractmethod
    def list_columns(self, table: str) -> list[ColumnInfo]:
        """Return column metadata for the given table."""

    @abstractmethod
    def sample_values(self, table: str, column: str, limit: int = 100) -> list[Any]:
        """Return up to `limit` non-null sample values for `table.column`."""

    @abstractmethod
    def execute_readonly(
        self, sql: str, params: Sequence[Any] | None = None
    ) -> tuple[list[str], list[tuple[Any, ...]]]:
        """Execute a read-only SELECT query and return (column_names, rows)."""

    @abstractmethod
    def close(self) -> None:
        """Close underlying database connections."""
