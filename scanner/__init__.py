"""Automated PII and sensitive data scanner package."""

from scanner.rules import DetectionResult, classify_column
from scanner.scanner import load_catalog, scan_database, write_catalog

__all__ = [
    "DetectionResult",
    "classify_column",
    "load_catalog",
    "scan_database",
    "write_catalog",
]
