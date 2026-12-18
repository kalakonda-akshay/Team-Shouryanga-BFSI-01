"""Header and value-pattern rules for PII and financial data classification."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

# Supported classification tags
TAGS = ("PII_HIGH", "PII_MEDIUM", "FINANCIAL_CONFIDENTIAL", "FREE_TEXT", "NONE")

# Value patterns (compiled once)
PAN_RE = re.compile(r"^[A-Z]{5}\d{4}[A-Z]$")
AADHAAR_RE = re.compile(r"^(?:\d{4}[\s-]?\d{4}[\s-]?\d{4}|[Xx]{4}[\s-]?[Xx]{4}[\s-]?\d{4})$")
SSN_RE = re.compile(r"^(?!000|666)\d{3}[-\s]?\d{2}[-\s]?\d{4}$")
IN_MOBILE_RE = re.compile(r"^(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}$")
US_PHONE_RE = re.compile(r"^(?:\+1[\s-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
UPI_RE = re.compile(r"^[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}$")
DOB_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ACCOUNT_DIGITS_RE = re.compile(r"^\d{10,18}$")
PERSON_NAME_RE = re.compile(r"^[A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2}$")
OPAQUE_HEADER_RE = re.compile(r"^(?:col|f|field|attr|c)_?\d+$", re.IGNORECASE)

# Embedded PII patterns for free-text / JSON inspection
EMBEDDED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("pan", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("aadhaar", re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("upi", re.compile(r"\b[A-Za-z0-9._-]{2,}@[a-zA-Z]{3,}\b")),
    ("phone", re.compile(r"(?:\+91[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b")),
    ("account", re.compile(r"\b\d{12,18}\b")),
]

# Reference/metadata columns whose digit strings must NOT be misclassified as Aadhaar/card
REFERENCE_HEADER_TOKENS = {"rrn", "ref_no", "reference_no", "utr", "dms_ref"}
NON_SENSITIVE_CARD_META = {
    "card_ref",
    "card_network",
    "card_type",
    "card_variant",
    "card_status",
    "exp_mm",
    "exp_yyyy",
}
BRANCH_PUBLIC_COLS = {"branch_phone", "branch_email", "addr"}


@dataclass(frozen=True)
class DetectionResult:
    """Classification output for a single table column."""

    tag: str
    sub_type: str
    confidence: float
    reason: str


def passes_luhn(raw: str) -> bool:
    """Return True if digits-only form of `raw` is 13-19 digits and passes Luhn."""
    digits = re.sub(r"[\s-]", "", raw)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _header_hint(table: str, column: str) -> tuple[str, str, float, str] | None:
    """Match column name (abbreviations, Hinglish, case-insensitive) to a candidate tag."""
    col = column.lower().strip()
    tbl = table.lower().strip()

    if tbl == "branches" and col in BRANCH_PUBLIC_COLS:
        return ("NONE", "branch_contact", 0.90, f"Public branch metadata '{column}' in branches")

    if col in REFERENCE_HEADER_TOKENS:
        return ("NONE", "reference_no", 0.95, f"Transaction reference identifier '{column}'")

    if col in NON_SENSITIVE_CARD_META:
        return ("NONE", "card_meta", 0.95, f"Non-sensitive card metadata '{column}'")

    # PII_HIGH header rules
    if col in {"card_no", "card_num", "card_number"}:
        return ("PII_HIGH", "card", 0.95, f"Header '{column}' indicates payment card number")
    if "aadhaar" in col or "aadhar" in col or "uidai" in col:
        return ("PII_HIGH", "aadhaar", 0.95, f"Header '{column}' indicates Aadhaar number")
    if col in {"pan", "pan_no", "pan_number"}:
        return ("PII_HIGH", "pan", 0.95, f"Header '{column}' indicates PAN number")
    if col in {"ssn", "ssn_no", "social_security"}:
        return ("PII_HIGH", "ssn", 0.95, f"Header '{column}' indicates US SSN")
    if col in {"account_no", "acct_no", "linked_acct", "bank_acct"}:
        return ("PII_HIGH", "account_no", 0.95, f"Header '{column}' indicates bank account number")

    # PII_MEDIUM header rules (including Hinglish like pita_nm)
    if any(tok in col for tok in ("cust_nm", "pita_nm", "father_nm", "father_name", "mother_nm", "nominee_nm", "name_on_card", "full_name")):
        return ("PII_MEDIUM", "name", 0.92, f"Header '{column}' indicates personal name")
    if any(tok in col for tok in ("mob_no", "alt_mob", "mobile", "us_phone", "phone_no", "cell")):
        return ("PII_MEDIUM", "mobile", 0.92, f"Header '{column}' indicates phone/mobile number")
    if any(tok in col for tok in ("emailid", "email_id", "email", "e_mail")):
        return ("PII_MEDIUM", "email", 0.92, f"Header '{column}' indicates email address")
    if any(tok in col for tok in ("addr_line", "us_addr", "street_addr", "home_addr", "address")):
        return ("PII_MEDIUM", "address", 0.90, f"Header '{column}' indicates street address")
    if col in {"dob", "dob_dt", "birth_dt", "date_of_birth", "birth_date"}:
        return ("PII_MEDIUM", "dob", 0.95, f"Header '{column}' indicates date of birth")
    if "upi" in col:
        return ("PII_MEDIUM", "upi", 0.92, f"Header '{column}' indicates UPI ID")

    # FINANCIAL_CONFIDENTIAL header rules
    if any(tok in col for tok in ("curr_bal", "bal_after", "balance", "closing_bal")):
        return ("FINANCIAL_CONFIDENTIAL", "balance", 0.93, f"Header '{column}' indicates account balance")
    if any(tok in col for tok in ("amount_inr", "amt_requested", "sanctioned_amt", "outstanding_amt")):
        return ("FINANCIAL_CONFIDENTIAL", "amount", 0.92, f"Header '{column}' indicates monetary amount")
    if "income" in col:
        return ("FINANCIAL_CONFIDENTIAL", "income", 0.92, f"Header '{column}' indicates declared income")
    if "limit" in col:
        return ("FINANCIAL_CONFIDENTIAL", "limit", 0.90, f"Header '{column}' indicates credit/OD limit")
    if "credit_score" in col or "cibil" in col:
        return ("FINANCIAL_CONFIDENTIAL", "credit_score", 0.95, f"Header '{column}' indicates credit score")

    # FREE_TEXT header rules
    if col in {"ticket_text", "notes", "narration", "extra_info", "kyc_meta", "remarks", "comments"}:
        return ("FREE_TEXT", "json" if "meta" in col else "text", 0.90, f"Header '{column}' indicates free-text/JSON field")

    return None


def _match_rate(samples: list[str], predicate: Any) -> float:
    if not samples:
        return 0.0
    hits = sum(1 for s in samples if predicate(s))
    return hits / len(samples)


def _has_embedded_pii(text: str) -> bool:
    for kind, pat in EMBEDDED_PATTERNS:
        for match in pat.finditer(text):
            val = match.group(0)
            if kind == "card" and not passes_luhn(val):
                continue
            return True
    return False


def _is_json_with_pii(text: str) -> bool:
    s = text.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return False
    try:
        obj = json.loads(s)
    except Exception:
        return False
    if not isinstance(obj, dict):
        return False
    pii_keys = {"father_name", "pita_nm", "pan", "aadhaar", "email", "phone", "mobile", "card", "ssn", "dms_ref"}
    if any(k.lower() in pii_keys for k in obj):
        return True
    return _has_embedded_pii(s)


def classify_column(
    table: str,
    column: str,
    data_type: str,
    samples: list[Any],
) -> DetectionResult:
    """Classify a column using header rules and non-null sample value patterns."""
    str_samples = [str(v).strip() for v in samples if v is not None and str(v).strip() != ""]
    col_lower = column.lower().strip()
    hint = _header_hint(table, column)

    # Strong reference/branch metadata overrides value-pattern guesses
    if hint and hint[0] == "NONE" and hint[2] >= 0.90:
        return DetectionResult(tag=hint[0], sub_type=hint[1], confidence=hint[2], reason=hint[3])

    # Value-based detectors (especially crucial for ambiguous headers like col_7, pita_nm)
    if str_samples:
        pan_rate = _match_rate(str_samples, lambda s: bool(PAN_RE.match(s)))
        if pan_rate >= 0.7:
            return DetectionResult(
                tag="PII_HIGH",
                sub_type="pan",
                confidence=round(min(0.99, 0.8 + 0.19 * pan_rate), 2),
                reason=f"{pan_rate:.0%} of {len(str_samples)} samples match PAN pattern (AAAAA9999A)",
            )

        ssn_rate = _match_rate(str_samples, lambda s: bool(SSN_RE.match(s)))
        if ssn_rate >= 0.7 and (hint is None or hint[1] == "ssn"):
            return DetectionResult(
                tag="PII_HIGH",
                sub_type="ssn",
                confidence=round(min(0.99, 0.8 + 0.19 * ssn_rate), 2),
                reason=f"{ssn_rate:.0%} of {len(str_samples)} samples match SSN pattern",
            )

        card_rate = _match_rate(str_samples, passes_luhn)
        if card_rate >= 0.7 and col_lower not in REFERENCE_HEADER_TOKENS:
            return DetectionResult(
                tag="PII_HIGH",
                sub_type="card",
                confidence=round(min(0.99, 0.8 + 0.19 * card_rate), 2),
                reason=f"{card_rate:.0%} of {len(str_samples)} samples pass Luhn card check",
            )

        # Aadhaar-format numbers in synthetic packs often fail Verhoeff deliberately,
        # so we match 12-digit / masked XXXX format and rely on header context to exclude rrn/ref_no.
        aadhaar_rate = _match_rate(str_samples, lambda s: bool(AADHAAR_RE.match(s)))
        if aadhaar_rate >= 0.7 and col_lower not in REFERENCE_HEADER_TOKENS:
            return DetectionResult(
                tag="PII_HIGH",
                sub_type="aadhaar",
                confidence=round(min(0.99, 0.8 + 0.19 * aadhaar_rate), 2),
                reason=f"{aadhaar_rate:.0%} of {len(str_samples)} samples match 12-digit Aadhaar format",
            )

        email_rate = _match_rate(str_samples, lambda s: bool(EMAIL_RE.match(s)))
        if email_rate >= 0.7:
            return DetectionResult(
                tag="PII_MEDIUM",
                sub_type="email",
                confidence=round(min(0.99, 0.78 + 0.2 * email_rate), 2),
                reason=f"{email_rate:.0%} of {len(str_samples)} samples match email format",
            )

        mobile_rate = _match_rate(
            str_samples, lambda s: bool(IN_MOBILE_RE.match(s) or US_PHONE_RE.match(s))
        )
        if mobile_rate >= 0.7:
            return DetectionResult(
                tag="PII_MEDIUM",
                sub_type="mobile",
                confidence=round(min(0.99, 0.78 + 0.2 * mobile_rate), 2),
                reason=f"{mobile_rate:.0%} of {len(str_samples)} samples match phone/mobile format",
            )

        upi_rate = _match_rate(str_samples, lambda s: bool(UPI_RE.match(s)))
        if upi_rate >= 0.7:
            return DetectionResult(
                tag="PII_MEDIUM",
                sub_type="upi",
                confidence=round(min(0.98, 0.75 + 0.2 * upi_rate), 2),
                reason=f"{upi_rate:.0%} of {len(str_samples)} samples match UPI ID format",
            )

        # JSON / free-text with embedded PII (only multi-word text or JSON, never single-token IDs)
        json_pii_rate = _match_rate(str_samples, _is_json_with_pii)
        prose_samples = [s for s in str_samples if " " in s or "\n" in s]
        embedded_rate = _match_rate(prose_samples, _has_embedded_pii) if prose_samples else 0.0
        if json_pii_rate >= 0.3 or embedded_rate >= 0.3 or (hint and hint[0] == "FREE_TEXT"):
            sub_type = "json" if json_pii_rate >= 0.3 or "json" in data_type.lower() else "text"
            reason = (
                f"Free-text/{sub_type} column with embedded PII in {max(json_pii_rate, embedded_rate):.0%} of samples"
                if max(json_pii_rate, embedded_rate) > 0
                else (hint[3] if hint else f"Free-text/{sub_type} column")
            )
            return DetectionResult(tag="FREE_TEXT", sub_type=sub_type, confidence=0.90, reason=reason)

        # Value-distribution heuristics when header is opaque (e.g. col_7, f8, f9, attr_1)
        if hint is None and OPAQUE_HEADER_RE.match(col_lower):
            dob_rate = _match_rate(str_samples, lambda s: bool(DOB_RE.match(s)))
            if dob_rate >= 0.8:
                years = [int(s[:4]) for s in str_samples if DOB_RE.match(s)]
                if years and min(years) >= 1920 and max(years) <= 2006:
                    return DetectionResult(
                        tag="PII_MEDIUM",
                        sub_type="dob",
                        confidence=0.82,
                        reason=f"Opaque header '{column}' with {dob_rate:.0%} YYYY-MM-DD dates in birth-year range ({min(years)}-{max(years)})",
                    )
            name_rate = _match_rate(str_samples, lambda s: bool(PERSON_NAME_RE.match(s)))
            if name_rate >= 0.8:
                return DetectionResult(
                    tag="PII_MEDIUM",
                    sub_type="name",
                    confidence=0.78,
                    reason=f"Opaque header '{column}' with {name_rate:.0%} Title-Case multi-word name values",
                )
            try:
                nums = [float(s) for s in str_samples]
            except ValueError:
                nums = []
            if nums and max(nums) >= 1000.0 and any("." in s for s in str_samples):
                return DetectionResult(
                    tag="FINANCIAL_CONFIDENTIAL",
                    sub_type="amount",
                    confidence=0.78,
                    reason=f"Opaque numeric header '{column}' with currency-scale decimal values",
                )

    # Fall back to header hint if samples were sparse or didn't match strict regex (e.g. names/addresses)
    if hint:
        tag, sub_type, conf, reason = hint
        if sub_type == "account_no" and str_samples:
            acct_rate = _match_rate(str_samples, lambda s: bool(ACCOUNT_DIGITS_RE.match(s)))
            if acct_rate > 0:
                reason = f"{reason}; {acct_rate:.0%} of samples are 10-18 digit account numbers"
                conf = round(min(0.99, conf + 0.03), 2)
        return DetectionResult(tag=tag, sub_type=sub_type, confidence=conf, reason=reason)

    # Ambiguous header with no sensitive value pattern detected
    return DetectionResult(
        tag="NONE",
        sub_type="general",
        confidence=0.85 if str_samples else 0.60,
        reason=(
            f"No sensitive header or value pattern matched across {len(str_samples)} samples"
            if str_samples
            else "No non-null samples and non-sensitive header"
        ),
    )
