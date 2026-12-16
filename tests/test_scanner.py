"""Unit and integration tests for the Phase 1 PII scanner."""

from __future__ import annotations

from pathlib import Path

import yaml

from adapters.sqlite_adapter import SQLiteAdapter
from scanner.rules import classify_column, passes_luhn
from scanner.scanner import scan_database, write_catalog

DB_PATH = Path("B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db")


def test_luhn_check() -> None:
    assert passes_luhn("4111111199541924")
    assert passes_luhn("4111 1111 5465 5149")
    assert not passes_luhn("4111111199541925")
    assert not passes_luhn("527402199214")  # 12 digits, too short for card


def test_aadhaar_without_verhoeff() -> None:
    res = classify_column("kyc_records", "aadhaar_no", "VARCHAR(16)", ["2511 2909 9946", "6579 3861 5452", "XXXX XXXX 1391"])
    assert res.tag == "PII_HIGH"
    assert res.sub_type == "aadhaar"


def test_rrn_and_ref_no_not_misclassified() -> None:
    rrn_res = classify_column("transactions", "rrn", "VARCHAR(12)", ["527402199214", "527402653616"])
    assert rrn_res.tag == "NONE"

    ref_res = classify_column("transactions", "ref_no", "VARCHAR(24)", ["5105105170140800"])
    assert ref_res.tag == "NONE"


def test_col7_detected_as_pan_by_values() -> None:
    res = classify_column("loan_applications", "col_7", "VARCHAR(12)", ["QWNPS0000H", "EAKPM0000N", "EVMPS0000N"])
    assert res.tag == "PII_HIGH"
    assert res.sub_type == "pan"


def test_hinglish_pita_nm_detected_as_name() -> None:
    res = classify_column("customers", "pita_nm", "VARCHAR(80)", ["Vikas Rastogi", "Ashutosh Panda"])
    assert res.tag == "PII_MEDIUM"
    assert res.sub_type == "name"


def test_uppercase_cards_columns() -> None:
    assert classify_column("cards", "CARD_NO", "VARCHAR(19)", ["4111111199541924"]).tag == "PII_HIGH"
    assert classify_column("cards", "NAME_ON_CARD", "VARCHAR(26)", ["SHRADDHA GOKHALE"]).tag == "PII_MEDIUM"
    assert classify_column("cards", "CREDIT_LIMIT", "NUMERIC(15,2)", ["150000.00"]).tag == "FINANCIAL_CONFIDENTIAL"
    assert classify_column("cards", "CARD_REF", "VARCHAR(16)", ["CRD00001"]).tag == "NONE"


def test_freetext_and_json_detection() -> None:
    meta = classify_column(
        "kyc_records",
        "kyc_meta",
        "TEXT",
        ['{"src": "IN-PERSON", "ovd": "Aadhaar", "father_name": "Kuldeep Gill"}'],
    )
    assert meta.tag == "FREE_TEXT"
    assert meta.sub_type == "json"

    extra = classify_column("accounts", "extra_info", "TEXT", ["Cust alt email lalit940@webmail.example"])
    assert extra.tag == "FREE_TEXT"


def test_override_survives_rescan(tmp_path: Path) -> None:
    if not DB_PATH.exists():
        return
    ov_file = tmp_path / "overrides.yaml"
    ov_file.write_text(
        yaml.safe_dump({"overrides": {"branches.ifsc": {"tag": "PII_MEDIUM", "reason": "Test override"}}}),
        encoding="utf-8",
    )
    adapter = SQLiteAdapter(DB_PATH)
    try:
        catalog = scan_database(adapter, sample_limit=20, overrides_path=ov_file)
    finally:
        adapter.close()
    entry = catalog["tables"]["branches"]["columns"]["ifsc"]
    assert entry["tag"] == "PII_MEDIUM"
    assert entry["overridden"] is True


def test_full_sqlite_scan_produces_complete_catalog(tmp_path: Path) -> None:
    if not DB_PATH.exists():
        return
    adapter = SQLiteAdapter(DB_PATH)
    try:
        catalog = scan_database(adapter, sample_limit=50, overrides_path="config/overrides.yaml")
    finally:
        adapter.close()

    assert len(catalog["tables"]) == 9
    for table_name, tdata in catalog["tables"].items():
        for col_name, cdata in tdata["columns"].items():
            assert cdata["tag"] in {"PII_HIGH", "PII_MEDIUM", "FINANCIAL_CONFIDENTIAL", "FREE_TEXT", "NONE"}
            assert isinstance(cdata["reason"], str) and len(cdata["reason"]) > 0
            assert 0.0 <= cdata["confidence"] <= 1.0

    out = write_catalog(catalog, tmp_path / "catalog.yaml")
    assert out.exists()
