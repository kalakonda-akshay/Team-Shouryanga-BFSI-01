"""HS256 JWT signing/verification and CSV user directory for role binding."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

from policy.masks import get_masking_salt

DEFAULT_USERS_CSV = Path(
    "B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/data/users.csv"
)
FALLBACK_USERS_CSV = Path("demo_data/users.csv")


class AuthError(ValueError):
    """Raised when authentication or JWT verification fails."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _jwt_secret() -> bytes:
    secret = os.environ.get("JWT_SECRET", "").strip()
    if secret:
        return secret.encode("utf-8")
    return hashlib.sha256(b"jwt:" + get_masking_salt().encode("utf-8")).digest()


def load_users(csv_path: str | Path = DEFAULT_USERS_CSV) -> dict[str, dict[str, str]]:
    """Load demo users from users.csv keyed by username."""
    path = Path(csv_path)
    if not path.exists():
        path = FALLBACK_USERS_CSV
    if not path.exists():
        return {}
    users: dict[str, dict[str, str]] = {}
    with path.open("r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            uname = (row.get("username") or "").strip()
            if uname:
                users[uname] = {k: (v or "").strip() for k, v in row.items()}
    return users


def issue_jwt(
    *,
    username: str,
    role: str,
    allowed_branch: str | None = None,
    ttl_seconds: int = 3600,
) -> str:
    """Issue an HS256-signed JWT binding username, role, and optional branch scope."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    if allowed_branch:
        payload["branch"] = allowed_branch

    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(_jwt_secret(), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def verify_jwt(token: str) -> dict[str, Any]:
    """Verify an HS256 JWT strictly (rejects 'none', alg confusion, and expired tokens)."""
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthError("Malformed JWT.")
    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))
        sig = _b64url_decode(s_b64)
    except Exception as exc:
        raise AuthError("Invalid JWT encoding.") from exc

    if header.get("alg") != "HS256":
        raise AuthError("Unsupported JWT algorithm (only HS256 allowed).")

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = hmac.new(_jwt_secret(), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected_sig):
        raise AuthError("Invalid JWT signature.")

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or time.time() > exp:
        raise AuthError("JWT has expired.")
    if not payload.get("sub") or not payload.get("role"):
        raise AuthError("JWT missing required claims.")
    return payload
