"""Centralized masking functions for PII and financial data."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from functools import lru_cache
from typing import Any

REDACTED_TOKEN = "[REDACTED]"

# Single source of truth for free-text scrub rules across Python/SQLite, PostgreSQL, and MySQL.
# Placeholders: {WB} = word boundary (\b in Python/MySQL, \y in Postgres), {WS} = whitespace (\s or [[:space:]]).
SCRUB_RULE_SPECS: list[tuple[str, str, bool]] = [
    ("[REDACTED_CARD]", r"{WB}[0-9]{4}(?:[ ./_-]?[0-9]{4}){2,3}(?:[ ./_-]?[0-9]{1,4})?{WB}", False),
    ("[REDACTED_PAN]", r"{WB}[A-Z]{5}[0-9]{4}[A-Z]{WB}", False),
    ("[REDACTED_AADHAAR]", r"{WB}[0-9]{4}[{WS}./-]?[0-9]{4}[{WS}./-]?[0-9]{4}{WB}", False),
    ("[REDACTED_SSN]", r"{WB}[0-9]{3}[-{WS}][0-9]{2}[-{WS}][0-9]{4}{WB}", False),
    ("[REDACTED_EMAIL]", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", False),
    ("[REDACTED_UPI]", r"[A-Za-z0-9._-]{2,}@[a-zA-Z]{3,}", False),
    ("[REDACTED_PHONE]", r"(?:\+91[{WS}-]?)?{WB}0?[6-9][0-9]{4}[{WS}-]?[0-9]{5}{WB}", False),
    ("[REDACTED_ACCOUNT]", r"{WB}[0-9]{10,18}{WB}", False),
    (
        r"\1[REDACTED_ADDRESS]",
        r"((?:address{WS}+(?:to|is|:)|shifted{WS}+to|residing{WS}+at){WS}+)([^\r\n.]*?{WB}[0-9]{6}{WB}|[^\r\n.,]+(?:,{WS}*[^\r\n.,]+){1,4})",
        True,
    ),
    (
        r"\1[REDACTED_NAME]",
        r"((?:Regards|Thanks|Thank you|Sincerely){WS}*,?{WS}*[\r\n]+{WS}*|\n{WS}*-{WS}*)([A-Z][a-z]+(?:{WS}+[A-Z][a-z]+){0,2})",
        True,
    ),
    (
        r"\1[REDACTED_NAME]",
        r"((?:Joint{WS}+holder|POA{WS}+holder|Nominee|Customer){WS}*:?{WS}+)([A-Z][a-z]+(?:{WS}+[A-Z][a-z]+){0,2})",
        True,
    ),
    (
        r'\1"[REDACTED]"',
        r'("(?:father_name|pita_nm|name|email|phone|mobile)"{WS}*:{WS}*)"[^"]*"',
        True,
    ),
]


def _compile_python_scrub_rules() -> list[tuple[str, re.Pattern[str]]]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for repl, raw_pat, ignore_case in SCRUB_RULE_SPECS:
        pat = raw_pat.replace("{WB}", r"\b").replace("{WS}", r"\s")
        # Fix character-class [{WS}-] -> [\s-] when {WS} is inside [...]
        pat = pat.replace(r"[\s", r"[\s")
        flags = re.IGNORECASE if ignore_case else 0
        compiled.append((repl, re.compile(pat, flags=flags)))
    return compiled


_COMPILED_SCRUB_RULES = _compile_python_scrub_rules()


def get_masking_salt() -> str:
    """Return the secret salt from environment variables, refusing if missing."""
    salt = os.environ.get("MASKING_SALT", "").strip()
    if not salt:
        raise RuntimeError(
            "MASKING_SALT environment variable is required and must be non-empty."
        )
    return salt


def mask_redact(value: Any) -> str | None:
    """Replace any non-null value with a fixed redaction token."""
    if value is None:
        return None
    return REDACTED_TOKEN


@lru_cache(maxsize=16384)
def _hmac_prefix(secret_bytes: bytes, text: str) -> str:
    digest = hmac.new(secret_bytes, text.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"h_{digest[:16]}"


def mask_hash(value: Any, salt: str | None = None) -> str | None:
    """Deterministically HMAC-SHA256 hash a value so joins and counts still work."""
    if value is None:
        return None
    secret = (salt if salt is not None else get_masking_salt()).encode("utf-8")
    return _hmac_prefix(secret, str(value))


def mask_partial(value: Any, sub_type: str = "general") -> str | None:
    """Partially mask an identifier while preserving minimal format/last-4 context."""
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return s

    if sub_type == "card":
        digits = re.sub(r"[\s-]", "", s)
        if len(digits) >= 8:
            return f"{digits[:4]}-XXXX-XXXX-{digits[-4:]}"
        return "XXXX"

    if sub_type in {"aadhaar", "account_no"}:
        digits = re.sub(r"[\s-]", "", s)
        if len(digits) > 4:
            return ("X" * (len(digits) - 4)) + digits[-4:]
        return "X" * len(digits)

    if sub_type == "pan":
        if len(s) == 10:
            return f"XXXXXX{s[-4:]}"
        return "XXXXXX"

    if sub_type == "ssn":
        digits = re.sub(r"[\s-]", "", s)
        if len(digits) >= 4:
            return f"XXX-XX-{digits[-4:]}"
        return "XXX-XX-XXXX"

    if sub_type == "email":
        if "@" in s:
            local, domain = s.split("@", 1)
            prefix = local[0] if local else "*"
            return f"{prefix}***@{domain}"
        return "***"

    if sub_type == "upi":
        if "@" in s:
            local, handle = s.split("@", 1)
            prefix = local[0] if local else "*"
            return f"{prefix}***@{handle}"
        return "***"

    if sub_type == "mobile":
        digits = re.sub(r"\D", "", s)
        if len(digits) >= 4:
            return f"XXXXXX{digits[-4:]}"
        return "XXXXXX"

    if sub_type == "name":
        parts = s.split()
        return " ".join(p[0] + "***" for p in parts)

    if sub_type == "dob":
        if len(s) >= 4 and s[:4].isdigit():
            return f"{s[:4]}-XX-XX"
        return "XXXX-XX-XX"

    if sub_type == "address":
        return f"***{s[-6:]}" if len(s) > 8 else "***"

    # Generic fallback partial mask
    if len(s) <= 4:
        return "X" * len(s)
    return ("X" * (len(s) - 4)) + s[-4:]


def mask_band(value: Any, sub_type: str = "amount") -> str | None:
    """Band numeric financial values or dates of birth into coarse ranges."""
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None

    if sub_type == "dob":
        if len(s) >= 4 and s[:4].isdigit():
            decade = (int(s[:4]) // 10) * 10
            return f"{decade}s"
        return "UNKNOWN"

    try:
        num = float(value)
    except (TypeError, ValueError):
        return REDACTED_TOKEN

    if sub_type == "credit_score":
        if num < 550:
            return "<550"
        if num < 650:
            return "550-649"
        if num < 700:
            return "650-699"
        if num < 750:
            return "700-749"
        if num < 800:
            return "750-799"
        return "800+"

    # Currency / balance / income / limit bands in INR
    if num < 0:
        return "<0"
    if num < 10_000:
        return "0-10K"
    if num < 50_000:
        return "10K-50K"
    if num < 100_000:
        return "50K-1L"
    if num < 500_000:
        return "1L-5L"
    if num < 1_000_000:
        return "5L-10L"
    return "10L+"


def mask_scrub(value: Any) -> str | None:
    """Scrub embedded PII identifiers, names, and addresses from free text or JSON."""
    if value is None:
        return None
    text = str(value)
    for replacement, pattern in _COMPILED_SCRUB_RULES:
        text = pattern.sub(replacement, text)
    return text


def apply_mask(
    value: Any,
    action: str,
    sub_type: str = "general",
    salt: str | None = None,
) -> Any:
    """Dispatch a value to the configured masking action."""
    if value is None or action == "show":
        return value
    if action == "partial":
        return mask_partial(value, sub_type=sub_type)
    if action == "hash":
        return mask_hash(value, salt=salt)
    if action == "band":
        return mask_band(value, sub_type=sub_type)
    if action == "scrub":
        return mask_scrub(value)
    return mask_redact(value)
