"""Unit tests for Phase 2 policy resolution and all masking functions."""

from __future__ import annotations

from policy.masks import (
    REDACTED_TOKEN,
    apply_mask,
    mask_band,
    mask_hash,
    mask_partial,
    mask_redact,
    mask_scrub,
)
from policy.policy_loader import load_policy


def test_mask_partial_all_subtypes() -> None:
    assert mask_partial("4111111199541924", "card") == "4111-XXXX-XXXX-1924"
    assert mask_partial("4111 1111 5465 5149", "card") == "4111-XXXX-XXXX-5149"
    assert mask_partial("2511 2909 9946", "aadhaar") == "XXXXXXXX9946"
    assert mask_partial("16139099060456", "account_no") == "XXXXXXXXXX0456"
    assert mask_partial("QWNPS0000H", "pan") == "XXXXXX000H"
    assert mask_partial("935-22-8793", "ssn") == "XXX-XX-8793"
    assert mask_partial("ravi.kumar@saffronbank.example", "email") == "r***@saffronbank.example"
    assert mask_partial("+91-90000-10044", "mobile") == "XXXXXX0044"
    assert mask_partial("Vikas Rastogi", "name") == "V*** R***"
    assert mask_partial("1992-05-14", "dob") == "1992-XX-XX"
    assert mask_partial("221B Baker Street", "address") == "***Street"
    assert mask_partial(None, "card") is None


def test_mask_hash_deterministic_and_salted() -> None:
    h1 = mask_hash("4111111199541924", salt="saltA")
    h2 = mask_hash("4111111199541924", salt="saltA")
    h3 = mask_hash("4111111199541924", salt="saltB")
    assert h1 == h2
    assert h1 != h3
    assert h1 is not None and h1.startswith("h_")
    assert mask_hash(None, salt="saltA") is None


def test_mask_band() -> None:
    assert mask_band(5000, "balance") == "0-10K"
    assert mask_band(25000, "balance") == "10K-50K"
    assert mask_band(250000, "amount") == "1L-5L"
    assert mask_band(1500000, "income") == "10L+"
    assert mask_band(720, "credit_score") == "700-749"
    assert mask_band("1994-08-19", "dob") == "1990s"
    assert mask_band(None, "balance") is None


def test_mask_scrub_freetext_and_json() -> None:
    ticket = "Card number 5105105184750255. Account 16139099060456. Email ankit@inbox.example"
    scrubbed = mask_scrub(ticket)
    assert "5105105184750255" not in scrubbed
    assert "16139099060456" not in scrubbed
    assert "ankit@inbox.example" not in scrubbed
    assert "[REDACTED_CARD]" in scrubbed

    meta = '{"src": "IN-PERSON", "father_name": "Kuldeep Gill"}'
    scrubbed_meta = mask_scrub(meta)
    assert "Kuldeep Gill" not in scrubbed_meta

    dotted_card = "Please block card 4111.1111.9954.1924 or 4111/1111/9954/1924."
    scrubbed_card = mask_scrub(dotted_card)
    assert "4111.1111.9954.1924" not in scrubbed_card
    assert "4111/1111/9954/1924" not in scrubbed_card
    assert "[REDACTED_CARD]" in scrubbed_card

    name_addr_ticket = (
        "pls update my address to 16, 15th Cross, Neelgiri Lane, Palm Residency New Delhi 110004 "
        "shifted last month\nRegards,\nMelwyn Fernandes"
    )
    scrubbed_na = mask_scrub(name_addr_ticket)
    assert "Melwyn Fernandes" not in scrubbed_na
    assert "Neelgiri Lane" not in scrubbed_na
    assert "110004" not in scrubbed_na

    joint_ticket = "POA holder Mansi Patel, contact 9999988264"
    scrubbed_joint = mask_scrub(joint_ticket)
    assert "Mansi Patel" not in scrubbed_joint
    assert "9999988264" not in scrubbed_joint


def test_mask_redact_and_apply() -> None:
    assert mask_redact("secret") == REDACTED_TOKEN
    assert mask_redact(None) is None
    assert apply_mask("secret", "show") == "secret"
    assert apply_mask("secret", "unknown_action") == REDACTED_TOKEN


def test_policy_resolution_and_fail_closed() -> None:
    policy = load_policy("config/policy.yaml")
    assert policy.resolve_action("Admin", "PII_HIGH", "card") == "show"
    assert policy.resolve_action("Support", "PII_HIGH", "card") == "partial"
    assert policy.resolve_action("Support", "FINANCIAL_CONFIDENTIAL", "balance") == "band"
    assert policy.resolve_action("Support", "FREE_TEXT", "text") == "scrub"
    assert policy.resolve_action("Analyst", "PII_HIGH", "card") == "hash"
    assert policy.resolve_action("Analyst", "PII_MEDIUM", "dob") == "band"
    assert policy.resolve_action("Analyst", "PII_MEDIUM", "name") == "redact"
    assert policy.resolve_action("Analyst", "FREE_TEXT", "text") == "redact"
    # Fail closed on unscanned column or unknown role
    assert policy.resolve_action("Analyst", None) == "redact"
    assert policy.resolve_action("Support", None) == "redact"
    assert policy.resolve_action("UnknownRole", "NONE") == "redact"
