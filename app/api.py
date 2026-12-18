"""Thin REST API over MaskingGateway using Starlette (no extra dependencies)."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from adapters.sqlite_adapter import SQLiteAdapter
from agents.orchestrator import AgentOrchestrator
from audit.logger import AuditLogger, sanitize_sql_for_audit
from engine.gateway import MaskingGateway, find_unscanned_columns
from engine.leak_check import compute_leak_score
from engine.validator import QueryValidationError
from policy.auth import AuthError, issue_jwt, load_users, verify_jwt
from policy.break_glass import BreakGlassStore
from policy.masks import get_masking_salt
from policy.policy_loader import load_policy
from scanner.scanner import load_catalog, scan_database, write_catalog

load_dotenv()

DEFAULT_SQLITE_PATH = "B1_Smart_Data_Masking_PII (1)/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db"
FALLBACK_SQLITE_PATH = "demo_data/saffron_bank.db"
_STATE_DIR = Path(os.environ.get("STATE_DIR", "")).expanduser() if os.environ.get("STATE_DIR") else None
CATALOG_PATH = Path(os.environ.get("CATALOG_PATH", str(_STATE_DIR / "catalog.yaml") if _STATE_DIR else "config/catalog.yaml"))
OVERRIDES_PATH = Path(os.environ.get("OVERRIDES_PATH", str(_STATE_DIR / "overrides.yaml") if _STATE_DIR else "config/overrides.yaml"))
POLICY_PATH = Path(os.environ.get("POLICY_PATH", str(_STATE_DIR / "policy.yaml") if _STATE_DIR else "config/policy.yaml"))
FRONTEND_DIST_DIR = Path("frontend/dist")


MAX_SQL_LENGTH = 10_000
MAX_JSON_BODY_BYTES = 65_536
ALLOWED_BACKENDS = frozenset({"sqlite", "postgres", "mysql"})
_BRANCH_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _validate_backend(backend: str) -> str:
    if backend not in ALLOWED_BACKENDS:
        raise ValueError(f"Unsupported backend '{backend}'. Allowed: {sorted(ALLOWED_BACKENDS)}.")
    return backend


def _validate_branch(branch: Any) -> str | None:
    """Validate optional branch scope identifier to prevent malformed scope injection."""
    if branch is None:
        return None
    val = str(branch).strip()
    if not val:
        return None
    if not _BRANCH_RE.match(val):
        raise ValueError("branch must be 1-32 alphanumeric, underscore, or hyphen characters.")
    return val


async def _parse_json_dict(request: Request) -> dict[str, Any]:
    """Parse JSON request body safely, enforcing size limit even without Content-Length."""
    if hasattr(request, "body"):
        raw = await request.body()
        if len(raw) > MAX_JSON_BODY_BYTES:
            raise ValueError("Request payload too large.")
    body = await request.json()
    if not isinstance(body, dict):
        raise ValueError("Request body must be a JSON object.")
    return body


def _get_adapter(backend: str):
    _validate_backend(backend)
    if backend == "sqlite":
        configured = os.environ.get("SQLITE_DB_PATH", DEFAULT_SQLITE_PATH)
        db_path = configured if Path(configured).exists() else FALLBACK_SQLITE_PATH
        return SQLiteAdapter(db_path)
    if backend == "postgres":
        from adapters.postgres_adapter import PostgresAdapter

        dsn = os.environ.get(
            "POSTGRES_DSN",
            "postgresql://postgres:postgres@127.0.0.1:5432/saffron_bank",
        )
        return PostgresAdapter(dsn)
    if backend == "mysql":
        from adapters.mysql_adapter import MySQLAdapter

        return MySQLAdapter(
            host=os.environ.get("MYSQL_HOST", "127.0.0.1"),
            port=int(os.environ.get("MYSQL_PORT", "53306")),
            user=os.environ.get("MYSQL_USER", "saffron"),
            password=os.environ.get("MYSQL_PASSWORD", "saffron_local_only"),
            database=os.environ.get("MYSQL_DATABASE", "saffron_bank"),
        )
    raise ValueError(f"Unsupported backend: {backend}")


def _safe_get_adapter(backend: str):
    """Open a database adapter or return a clean 503 JSONResponse if unavailable."""
    try:
        return _get_adapter(backend), None
    except Exception as exc:
        return None, JSONResponse({"error": f"{backend} backend unavailable: {exc}"}, status_code=503)


def _audit_logger() -> AuditLogger:
    default_audit = str(_STATE_DIR / "audit.jsonl") if _STATE_DIR else "audit_logs/audit.jsonl"
    return AuditLogger(os.environ.get("AUDIT_LOG_PATH", default_audit))


def _break_glass_store() -> BreakGlassStore:
    default_bg = str(_STATE_DIR / "break_glass.json") if _STATE_DIR else "audit_logs/break_glass.json"
    return BreakGlassStore(os.environ.get("BREAK_GLASS_PATH", default_bg))


async def health(_request: Request) -> JSONResponse:
    """Health check verifying MASKING_SALT is configured."""
    get_masking_salt()
    return JSONResponse({"status": "ok", "service": "saffron-masking-gateway"})


async def login_endpoint(request: Request) -> JSONResponse:
    """Issue an HS256 JWT for a valid user from users.csv."""
    try:
        body = await _parse_json_dict(request)
        branch = _validate_branch(body.get("branch"))
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body or branch parameter."}, status_code=400)
    username = str(body.get("username", "")).strip()
    users = load_users()
    if username not in users:
        return JSONResponse({"error": "Unknown user."}, status_code=401)
    role = users[username]["role"]
    if role == "Admin" or os.environ.get("AKSHAY_PASSWORD", "").strip():
        claims, err = _authenticate_bearer(request)
        if err is not None or claims is None or claims.get("role") not in {"Owner", "Admin"}:
            return JSONResponse(
                {"error": "Persona switching requires Owner (akshay) Bearer JWT."},
                status_code=401,
            )
    token = issue_jwt(username=username, role=role, allowed_branch=branch)
    return JSONResponse({"access_token": token, "token_type": "bearer", "role": role})


async def akshay_login_endpoint(request: Request) -> JSONResponse:
    """Real password-authenticated HS256 JWT login restricted exclusively to 'akshay'."""
    expected_pw = os.environ.get("AKSHAY_PASSWORD", "")
    if not expected_pw:
        return JSONResponse(
            {"error": "Owner login is not configured (set AKSHAY_PASSWORD in environment)."},
            status_code=503,
        )
    try:
        body = await _parse_json_dict(request)
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)

    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", ""))
    user_ok = hmac.compare_digest(username.encode("utf-8"), b"akshay")
    pw_ok = hmac.compare_digest(
        hashlib.sha256(password.encode("utf-8")).digest(),
        hashlib.sha256(expected_pw.encode("utf-8")).digest(),
    )
    if not (user_ok and pw_ok):
        _audit_logger().log(
            user=username or "unknown",
            role="Owner",
            dialect="auth",
            status="rejected",
            original_query="OWNER_LOGIN_FAILED",
            rewritten_query=None,
            tables=[],
            row_count=0,
            latency_ms=0.0,
        )
        return JSONResponse({"error": "Invalid credentials. Access restricted to akshay."}, status_code=401)

    token = issue_jwt(username="akshay", role="Owner")
    _audit_logger().log(
        user="akshay",
        role="Owner",
        dialect="auth",
        status="allowed",
        original_query="OWNER_LOGIN_SUCCESS",
        rewritten_query=None,
        tables=[],
        row_count=0,
        latency_ms=0.0,
    )
    return JSONResponse({"access_token": token, "token_type": "bearer", "username": "akshay", "role": "Owner"})


async def akshay_verify_endpoint(request: Request) -> JSONResponse:
    """Verify an active 'akshay' Owner HS256 JWT."""
    claims, err = _authenticate_bearer(request)
    if err is not None or claims is None:
        return err  # type: ignore[return-value]
    if str(claims.get("sub", "")) != "akshay":
        return JSONResponse({"error": "Forbidden: only akshay is authorized."}, status_code=403)
    return JSONResponse({"authenticated": True, "username": "akshay", "role": claims.get("role")})


async def break_glass_endpoint(request: Request) -> JSONResponse:
    """Grant time-bound temporary Admin elevation with ticket_id and reason (Owner/Admin JWT required)."""
    claims, err = _require_privileged(request)
    if err is not None or claims is None:
        return err  # type: ignore[return-value]

    try:
        body = await _parse_json_dict(request)
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)
    user = str(body.get("target_user") or claims["sub"]).strip()
    ticket_id = str(body.get("ticket_id", "")).strip()
    reason = str(body.get("reason", "")).strip()
    try:
        ttl = int(body.get("ttl_minutes", 15))
    except (TypeError, ValueError):
        return JSONResponse({"error": "ttl_minutes must be an integer."}, status_code=400)
    if not (1 <= ttl <= 60):
        return JSONResponse({"error": "ttl_minutes must be between 1 and 60."}, status_code=400)
    if len(ticket_id) > 64 or len(reason) > 500:
        return JSONResponse({"error": "ticket_id or reason exceeds maximum length."}, status_code=400)
    try:
        rec = _break_glass_store().grant(user=user, ticket_id=ticket_id, reason=reason, ttl_minutes=ttl)
        _audit_logger().log(
            user=user,
            role="BreakGlass->Admin",
            dialect="system",
            status="allowed",
            original_query=f"BREAK_GLASS ticket={ticket_id}",
            rewritten_query=None,
            tables=[],
            row_count=0,
            latency_ms=0.0,
        )
        return JSONResponse(rec)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def query_endpoint(request: Request) -> JSONResponse:
    """Execute a masked SELECT query (requires valid Bearer JWT)."""
    headers_lower = {k.lower(): v for k, v in getattr(request, "headers", {}).items()}
    auth_header = headers_lower.get("authorization", "")
    if not auth_header.lower().startswith("bearer "):
        return JSONResponse({"error": "Authentication required (Bearer JWT)."}, status_code=401)
    token = auth_header.split(" ", 1)[1].strip()
    try:
        claims = verify_jwt(token)
    except AuthError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)

    try:
        body = await _parse_json_dict(request)
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)
    sql = str(body.get("sql", ""))
    if not sql.strip() or len(sql) > MAX_SQL_LENGTH:
        return JSONResponse(
            {"error": f"SQL must be non-empty and at most {MAX_SQL_LENGTH} characters."},
            status_code=400,
        )
    backend = str(body.get("backend", "sqlite"))
    try:
        _validate_backend(backend)
        raw_branch = claims.get("branch") or body.get("branch")
        branch = _validate_branch(raw_branch)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    user = str(claims["sub"])
    role = str(claims["role"])

    role = _break_glass_store().effective_role(user, role)
    row_filter = {"branch": branch} if branch else None

    adapter, err_resp = _safe_get_adapter(backend)
    if err_resp is not None or adapter is None:
        return err_resp  # type: ignore[return-value]
    try:
        gw = MaskingGateway(
            adapter=adapter,
            catalog=load_catalog(CATALOG_PATH),
            policy=load_policy(POLICY_PATH),
            audit_logger=_audit_logger(),
        )
        res = gw.execute(sql, user=user, role=role, row_filter=row_filter)
        return JSONResponse(
            {
                "columns": res.columns,
                "rows": [list(r) for r in res.rows],
                "row_count": res.row_count,
                "latency_ms": res.latency_ms,
                "tables": res.tables,
                "rewritten_sql": sanitize_sql_for_audit(res.rewritten_sql),
            }
        )
    except QueryValidationError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    finally:
        adapter.close()


async def catalog_endpoint(request: Request) -> JSONResponse:
    """Return the current tag catalog and any unscanned-column alarms (Bearer JWT required)."""
    _claims, err = _authenticate_bearer(request)
    if err is not None:
        return err
    backend = request.query_params.get("backend", "sqlite")
    try:
        _validate_backend(backend)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    cat = load_catalog(CATALOG_PATH)
    adapter, err_resp = _safe_get_adapter(backend)
    if err_resp is not None or adapter is None:
        return err_resp  # type: ignore[return-value]
    try:
        alarms = [f"{t}.{c}" for t, c in find_unscanned_columns(adapter, cat)]
    finally:
        adapter.close()
    return JSONResponse({"catalog": cat, "unscanned_alarms": alarms})


async def audit_verify_endpoint(request: Request) -> JSONResponse:
    """Verify the tamper-evident audit hash chain (Bearer JWT required)."""
    _claims, err = _authenticate_bearer(request)
    if err is not None:
        return err
    return JSONResponse(_audit_logger().verify_chain())


async def audit_logs_endpoint(request: Request) -> JSONResponse:
    """Return recent sanitized, hash-chained audit log entries (Bearer JWT required)."""
    _claims, err = _authenticate_bearer(request)
    if err is not None:
        return err
    try:
        limit = int(request.query_params.get("limit", "25"))
    except ValueError:
        return JSONResponse({"error": "limit must be an integer."}, status_code=400)
    if not (1 <= limit <= 100):
        return JSONResponse({"error": "limit must be between 1 and 100."}, status_code=400)
    return JSONResponse({"entries": _audit_logger().read_recent(limit=limit)})


def _authenticate_bearer(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Extract and verify a Bearer HS256 JWT from the Authorization header."""
    headers_lower = {k.lower(): v for k, v in getattr(request, "headers", {}).items()}
    auth_header = headers_lower.get("authorization", "")
    if not auth_header.lower().startswith("bearer "):
        return None, JSONResponse({"error": "Authentication required (Bearer JWT)."}, status_code=401)
    try:
        return verify_jwt(auth_header.split(" ", 1)[1].strip()), None
    except AuthError as exc:
        return None, JSONResponse({"error": str(exc)}, status_code=401)


def _require_privileged(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    """Require a valid Bearer JWT with Owner or Admin role."""
    claims, err = _authenticate_bearer(request)
    if err is not None or claims is None:
        return None, err
    if claims.get("role") not in {"Owner", "Admin"}:
        return None, JSONResponse({"error": "Forbidden: Owner or Admin role required."}, status_code=403)
    return claims, None


async def break_glass_revoke_endpoint(request: Request) -> JSONResponse:
    """Revoke any active Break-Glass temporary Admin elevation."""
    claims, err = _authenticate_bearer(request)
    if err is not None or claims is None:
        return err  # type: ignore[return-value]
    user = str(claims["sub"])
    try:
        body = await _parse_json_dict(request)
        if body.get("target_user") and claims.get("role") in {"Owner", "Admin"}:
            user = str(body["target_user"]).strip()
    except Exception:
        pass
    _break_glass_store().revoke(user)
    _audit_logger().log(
        user=user,
        role="BreakGlass->Revoked",
        dialect="system",
        status="allowed",
        original_query="BREAK_GLASS_REVOKE",
        rewritten_query=None,
        tables=[],
        row_count=0,
        latency_ms=0.0,
    )
    return JSONResponse({"revoked": True, "user": user})


async def catalog_rescan_endpoint(request: Request) -> JSONResponse:
    """Rescan the selected backend and update config/catalog.yaml (Owner/Admin JWT required)."""
    claims, err = _require_privileged(request)
    if err is not None or claims is None:
        return err  # type: ignore[return-value]
    backend = request.query_params.get("backend", "sqlite")
    try:
        _validate_backend(backend)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    adapter, err_resp = _safe_get_adapter(backend)
    if err_resp is not None or adapter is None:
        return err_resp  # type: ignore[return-value]
    try:
        cat = scan_database(adapter, sample_limit=100, overrides_path=OVERRIDES_PATH)
        write_catalog(cat, CATALOG_PATH)
        alarms = [f"{t}.{c}" for t, c in find_unscanned_columns(adapter, cat)]
    finally:
        adapter.close()
    _audit_logger().log(
        user=str(claims["sub"]),
        role=str(claims["role"]),
        dialect=backend,
        status="allowed",
        original_query="CATALOG_RESCAN",
        rewritten_query=None,
        tables=list(cat.get("tables", {}).keys()),
        row_count=len(cat.get("tables", {})),
        latency_ms=0.0,
    )
    return JSONResponse({"tables_scanned": len(cat.get("tables", {})), "backend": backend, "unscanned_alarms": alarms})


_ALLOWED_TAGS = frozenset({"PII_HIGH", "PII_MEDIUM", "FINANCIAL_CONFIDENTIAL", "FREE_TEXT", "NONE"})


async def catalog_override_endpoint(request: Request) -> JSONResponse:
    """Persist a manual PII tag override to overrides.yaml and catalog.yaml (Owner/Admin JWT required)."""
    claims, err = _require_privileged(request)
    if err is not None or claims is None:
        return err  # type: ignore[return-value]
    try:
        body = await _parse_json_dict(request)
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)

    table = str(body.get("table", "")).strip()
    column = str(body.get("column", "")).strip()
    tag = str(body.get("tag", "")).strip()
    sub_type = str(body.get("sub_type", "manual_override")).strip() or "manual_override"
    reason = str(body.get("reason", "Manual governance override")).strip() or "Manual governance override"
    if not table or not column or tag not in _ALLOWED_TAGS:
        return JSONResponse({"error": "Valid table, column, and tag are required."}, status_code=400)
    if len(sub_type) > 64 or len(reason) > 256:
        return JSONResponse({"error": "sub_type or reason exceeds maximum length."}, status_code=400)

    cat = load_catalog(CATALOG_PATH)
    cols = cat.get("tables", {}).get(table, {}).get("columns", {})
    if column not in cols:
        return JSONResponse({"error": f"Unknown column {table}.{column}."}, status_code=404)

    overrides_doc: dict[str, Any] = {}
    if OVERRIDES_PATH.exists():
        overrides_doc = yaml.safe_load(OVERRIDES_PATH.read_text(encoding="utf-8")) or {}
    overrides_doc.setdefault("overrides", {})[f"{table}.{column}"] = {
        "tag": tag,
        "sub_type": sub_type,
        "reason": reason,
    }
    OVERRIDES_PATH.parent.mkdir(parents=True, exist_ok=True)
    OVERRIDES_PATH.write_text(yaml.safe_dump(overrides_doc, sort_keys=False), encoding="utf-8")

    cols[column].update({"tag": tag, "sub_type": sub_type, "confidence": 1.0, "reason": reason, "overridden": True})
    write_catalog(cat, CATALOG_PATH)

    _audit_logger().log(
        user=str(claims["sub"]),
        role=str(claims["role"]),
        dialect="policy",
        status="allowed",
        original_query=f"CATALOG_OVERRIDE {table}.{column}->{tag}",
        rewritten_query=None,
        tables=[table],
        row_count=1,
        latency_ms=0.0,
    )
    return JSONResponse({"updated": True, "table": table, "column": column, "tag": tag, "sub_type": sub_type})


async def leak_score_endpoint(request: Request) -> JSONResponse:
    """Run automated leak-score check across all catalog tables (Bearer JWT required)."""
    _claims, err = _authenticate_bearer(request)
    if err is not None:
        return err
    backend = request.query_params.get("backend", "sqlite")
    try:
        _validate_backend(backend)
        limit = int(request.query_params.get("limit", "10"))
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if not (1 <= limit <= 100):
        return JSONResponse({"error": "limit must be between 1 and 100."}, status_code=400)
    adapter, err_resp = _safe_get_adapter(backend)
    if err_resp is not None or adapter is None:
        return err_resp  # type: ignore[return-value]
    try:
        report = compute_leak_score(
            adapter,
            load_catalog(CATALOG_PATH),
            load_policy(POLICY_PATH),
            _audit_logger(),
            sample_limit=limit,
        )
        return JSONResponse(report)
    finally:
        adapter.close()


async def agents_run_endpoint(request: Request) -> JSONResponse:
    """Run all 4 autonomous governance, red-team, audit, and steward agents (Bearer JWT required)."""
    _claims, err = _authenticate_bearer(request)
    if err is not None:
        return err
    backend = request.query_params.get("backend", "sqlite")
    try:
        _validate_backend(backend)
        limit = int(request.query_params.get("limit", "10"))
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if not (1 <= limit <= 100):
        return JSONResponse({"error": "limit must be between 1 and 100."}, status_code=400)
    adapter, err_resp = _safe_get_adapter(backend)
    if err_resp is not None or adapter is None:
        return err_resp  # type: ignore[return-value]
    try:
        res = AgentOrchestrator(
            adapter,
            load_catalog(CATALOG_PATH),
            load_policy(POLICY_PATH),
            _audit_logger(),
            sample_limit=limit,
        ).run_all()
        return JSONResponse(res)
    finally:
        adapter.close()


class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()"
        )
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        return response


class _RateLimitAndBodySizeMiddleware(BaseHTTPMiddleware):
    """Per-IP sliding-window rate limiter and request body size guard."""

    _SENSITIVE_PREFIXES = (
        "/auth/login",
        "/auth/akshay",
        "/break-glass",
        "/agents/run",
        "/leak-score",
        "/policy/update",
        "/catalog/override",
        "/catalog/rescan",
    )
    _API_PREFIXES = (
        "/api",
        "/auth/",
        "/break-glass",
        "/query",
        "/catalog",
        "/audit/",
        "/leak-score",
        "/agents/",
        "/policy",
        "/local/",
    )

    def __init__(self, app, window_seconds: int = 60, general_limit: int = 120, sensitive_limit: int = 20):
        super().__init__(app)
        self._window = window_seconds
        self._general_limit = general_limit
        self._sensitive_limit = sensitive_limit
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        content_len = request.headers.get("content-length")
        if content_len:
            try:
                if int(content_len) > MAX_JSON_BODY_BYTES:
                    return JSONResponse({"error": "Request payload too large."}, status_code=413)
            except ValueError:
                return JSONResponse({"error": "Invalid Content-Length header."}, status_code=400)

        path = request.url.path
        normalized = path[4:] if path.startswith("/api") else path
        if path != "/health" and normalized != "/health" and path.startswith(self._API_PREFIXES):
            direct_ip = request.client.host if request.client else "unknown"
            trust_proxy = os.environ.get("TRUST_PROXY_HEADERS", "0") == "1"
            forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip() if trust_proxy else ""
            client_ip = forwarded or direct_ip
            is_sensitive = normalized.startswith(self._SENSITIVE_PREFIXES)
            bucket_name = "sensitive" if is_sensitive else "general"
            limit = self._sensitive_limit if is_sensitive else self._general_limit
            key = (client_ip, bucket_name)
            now = time.monotonic()
            if len(self._hits) > 2048 and key not in self._hits:
                self._hits.pop(next(iter(self._hits)), None)
            q = self._hits[key]
            cutoff = now - self._window
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                return JSONResponse(
                    {"error": "Rate limit exceeded. Try again shortly."},
                    status_code=429,
                    headers={"Retry-After": str(self._window)},
                )
            q.append(now)

        return await call_next(request)


async def _unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Return a generic error without leaking stack traces or internal paths."""
    return JSONResponse({"error": "Internal server error."}, status_code=500)


_ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get("ALLOWED_ORIGINS", "http://localhost:8501,http://127.0.0.1:8501").split(",")
    if o.strip()
]

_ALLOWED_ACTIONS = frozenset({"show", "partial", "hash", "band", "scrub", "redact"})
_ALLOWED_POLICY_ROLES = frozenset({"Admin", "Support", "Analyst"})


async def policy_update_endpoint(request: Request) -> JSONResponse:
    """Update a Role x Tag default masking action in policy.yaml (Owner/Admin JWT required)."""
    claims, err = _require_privileged(request)
    if err is not None or claims is None:
        return err  # type: ignore[return-value]
    try:
        body = await _parse_json_dict(request)
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)

    role_name = str(body.get("role", "")).strip()
    tag = str(body.get("tag", "")).strip()
    action = str(body.get("action", "")).strip()
    if role_name not in _ALLOWED_POLICY_ROLES or tag not in _ALLOWED_TAGS or action not in _ALLOWED_ACTIONS:
        return JSONResponse({"error": "Valid role, tag, and masking action are required."}, status_code=400)
    if not POLICY_PATH.exists():
        return JSONResponse({"error": "policy.yaml not found."}, status_code=404)

    doc = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8")) or {}
    doc.setdefault("roles", {}).setdefault(role_name, {}).setdefault("tags", {}).setdefault(tag, {})["default"] = action
    POLICY_PATH.parent.mkdir(parents=True, exist_ok=True)
    POLICY_PATH.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    load_policy(POLICY_PATH)

    _audit_logger().log(
        user=str(claims["sub"]),
        role=str(claims["role"]),
        dialect="policy",
        status="allowed",
        original_query=f"POLICY_UPDATE {role_name}.{tag}->{action}",
        rewritten_query=None,
        tables=[],
        row_count=1,
        latency_ms=0.0,
    )
    return JSONResponse({"updated": True, "role": role_name, "tag": tag, "action": action})


async def local_policy_endpoint(request: Request) -> JSONResponse:
    """Serve parsed config/policy.yaml for the React Policy Matrix view (Bearer JWT required)."""
    _claims, err = _authenticate_bearer(request)
    if err is not None:
        return err
    if not POLICY_PATH.exists():
        return JSONResponse({"error": "policy.yaml not found."}, status_code=404)
    doc = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8")) or {}
    return JSONResponse(doc)


_API_ROUTES = [
    Route("/health", health, methods=["GET"]),
    Route("/auth/login", login_endpoint, methods=["POST"]),
    Route("/auth/akshay", akshay_login_endpoint, methods=["POST"]),
    Route("/auth/akshay/verify", akshay_verify_endpoint, methods=["GET"]),
    Route("/break-glass", break_glass_endpoint, methods=["POST"]),
    Route("/break-glass/revoke", break_glass_revoke_endpoint, methods=["POST"]),
    Route("/query", query_endpoint, methods=["POST"]),
    Route("/catalog", catalog_endpoint, methods=["GET"]),
    Route("/catalog/rescan", catalog_rescan_endpoint, methods=["POST"]),
    Route("/catalog/override", catalog_override_endpoint, methods=["POST"]),
    Route("/audit/verify", audit_verify_endpoint, methods=["GET"]),
    Route("/audit/logs", audit_logs_endpoint, methods=["GET"]),
    Route("/leak-score", leak_score_endpoint, methods=["GET"]),
    Route("/agents/run", agents_run_endpoint, methods=["GET"]),
    Route("/policy", local_policy_endpoint, methods=["GET"]),
    Route("/policy/update", policy_update_endpoint, methods=["POST"]),
]

_ROUTES: list[Route | Mount] = [
    *_API_ROUTES,
    Mount("/api", routes=_API_ROUTES),
    Route("/local/policy", local_policy_endpoint, methods=["GET"]),
]
if FRONTEND_DIST_DIR.exists():
    _ROUTES.append(Mount("/", app=StaticFiles(directory=str(FRONTEND_DIST_DIR), html=True)))

app = Starlette(
    debug=False,
    middleware=[
        Middleware(
            CORSMiddleware,
            allow_origins=_ALLOWED_ORIGINS,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
        ),
        Middleware(_RateLimitAndBodySizeMiddleware),
        Middleware(_SecurityHeadersMiddleware),
    ],
    routes=_ROUTES,
    exception_handlers={Exception: _unhandled_exception_handler},
)
