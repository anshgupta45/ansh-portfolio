#!/usr/bin/env python3
"""WSGI entrypoint for PythonAnywhere (zero external packages required).

Reuses the SQLite database logic from server.py so both local (`python server.py`)
and PythonAnywhere share the exact same schema (`visitors` and `login_events`).
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import mimetypes
import os
import sqlite3
import sys
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, unquote

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import server  # noqa: E402

# Ensure DB is initialized on import/startup.
server.init_db()

# Read password dynamically so changing ADMIN_PASSWORD env var or wsgi config works cleanly.
def _admin_password() -> str:
    return os.environ.get("ADMIN_PASSWORD") or server.ADMIN_PASSWORD


def _sign_token(expiry: int) -> str:
    secret = hashlib.sha256(f"portfolio-admin:{_admin_password()}".encode("utf-8")).digest()
    msg = str(expiry).encode("ascii")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return f"{expiry}.{sig}"


def _verify_token(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    exp_str, sig = token.split(".", 1)
    if not exp_str.isdigit():
        return False
    expiry = int(exp_str)
    if expiry <= int(time.time()):
        return False
    expected = _sign_token(expiry).split(".", 1)[1]
    return hmac.compare_digest(sig, expected)


def _get_cookie(environ: dict, name: str) -> str | None:
    raw = environ.get("HTTP_COOKIE")
    if not raw:
        return None
    cookie = SimpleCookie()
    try:
        cookie.load(raw)
    except Exception:
        return None
    morsel = cookie.get(name)
    return morsel.value if morsel else None


def _is_https(environ: dict) -> bool:
    proto = (environ.get("HTTP_X_FORWARDED_PROTO") or "").split(",")[0].strip().lower()
    return proto == "https" or environ.get("wsgi.url_scheme") == "https" or server.SECURE_COOKIES


def _cookie_header(token: str, max_age: int, is_https: bool) -> str:
    parts = [
        f"{server.SESSION_COOKIE_NAME}={token}",
        "Path=/",
        f"Max-Age={max_age}",
        "HttpOnly",
        "SameSite=Lax",
    ]
    if is_https:
        parts.append("Secure")
    return "; ".join(parts)


def _read_json(environ: dict) -> dict | None:
    try:
        length = int(environ.get("CONTENT_LENGTH") or "0")
    except ValueError:
        return None
    if length <= 0 or length > server.MAX_BODY_BYTES:
        return None
    raw = environ["wsgi.input"].read(length)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _client_ip(environ: dict) -> str:
    forwarded = (environ.get("HTTP_X_FORWARDED_FOR") or "").split(",")[0].strip()
    if forwarded:
        return forwarded
    return environ.get("REMOTE_ADDR") or ""


def _security_headers() -> list[tuple[str, str]]:
    return [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ]


def _respond(start_response, status: HTTPStatus, body: bytes, content_type: str, cache: str = "no-cache", extra=None):
    headers = [
        ("Content-Type", content_type),
        ("Content-Length", str(len(body))),
        ("Cache-Control", cache),
        *_security_headers(),
    ]
    if extra:
        headers.extend(extra)
    start_response(f"{status.value} {status.phrase}", headers)
    return [body]


def _respond_json(start_response, status: HTTPStatus, payload: dict, extra=None):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return _respond(start_response, status, body, "application/json; charset=utf-8", cache="no-store", extra=extra)


def application(environ: dict, start_response):
    method = (environ.get("REQUEST_METHOD") or "GET").upper()
    path = unquote(environ.get("PATH_INFO") or "/")
    query = environ.get("QUERY_STRING") or ""
    is_https = _is_https(environ)

    if method in ("GET", "HEAD"):
        def finish(status, body, ctype, cache="no-cache", extra=None):
            res = _respond(start_response, status, body, ctype, cache=cache, extra=extra)
            return [b""] if method == "HEAD" else res

        if path == "/api/health":
            try:
                conn = server.get_db()
                conn.execute("SELECT 1").fetchone()
                conn.close()
                return _respond_json(start_response, HTTPStatus.OK, {"ok": True, "db": "connected"})
            except sqlite3.Error as exc:
                return _respond_json(start_response, HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})

        if path == "/api/admin/me":
            authed = _verify_token(_get_cookie(environ, server.SESSION_COOKIE_NAME))
            return _respond_json(start_response, HTTPStatus.OK, {"ok": True, "authenticated": authed})

        if path == "/api/admin/visitors":
            if not _verify_token(_get_cookie(environ, server.SESSION_COOKIE_NAME)):
                return _respond_json(start_response, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please log in as admin."})
            q = parse_qs(query).get("q", [""])[0]
            try:
                return _respond_json(start_response, HTTPStatus.OK, server.fetch_visitors(q))
            except sqlite3.Error as exc:
                return _respond_json(start_response, HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Database error: {exc}"})

        if path == "/api/admin/export.csv":
            if not _verify_token(_get_cookie(environ, server.SESSION_COOKIE_NAME)):
                return _respond_json(start_response, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please log in as admin."})
            data = server.fetch_visitors("")
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["Email", "Login Count", "First Login (UTC)", "Last Login (UTC)", "All Login Times (UTC)", "Last View"]
            )
            for v in data["visitors"]:
                times = " | ".join(ev["logged_in_at"] for ev in v["login_times"])
                writer.writerow(
                    [v["email"], v["login_count"], v["first_login_at"], v["last_login_at"], times, v["last_view"] or ""]
                )
            return finish(
                HTTPStatus.OK,
                buf.getvalue().encode("utf-8-sig"),
                "text/csv; charset=utf-8",
                cache="no-store",
                extra=[("Content-Disposition", 'attachment; filename="visitor-logins.csv"')],
            )

        if path in ("/admin", "/admin/"):
            admin_file = BASE_DIR / "admin.html"
            if admin_file.is_file():
                return finish(HTTPStatus.OK, admin_file.read_bytes(), "text/html; charset=utf-8", cache="no-store")
            return _respond_json(start_response, HTTPStatus.NOT_FOUND, {"ok": False, "error": "admin.html not found"})

        # Static file serving (strictly allowlisted)
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        if rel in server.PUBLIC_FILES:
            target = (BASE_DIR / rel).resolve()
        elif rel.split("/", 1)[0] in server.PUBLIC_DIRS:
            target = (BASE_DIR / rel).resolve()
            if BASE_DIR not in target.parents:
                return _respond_json(start_response, HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden"})
        else:
            return _respond_json(start_response, HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})

        if not target.is_file():
            return _respond_json(start_response, HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})

        mime, _ = mimetypes.guess_type(str(target))
        if target.suffix.lower() == ".webp":
            mime = "image/webp"
        elif target.suffix.lower() == ".svg":
            mime = "image/svg+xml"
        if not mime:
            mime = "application/octet-stream"
        if mime.startswith("text/"):
            mime += "; charset=utf-8"

        cache = "public, max-age=3600" if rel.startswith("img/") else "no-cache"
        return finish(HTTPStatus.OK, target.read_bytes(), mime, cache=cache)

    if method == "POST":
        if path == "/api/login":
            data = _read_json(environ)
            if not data:
                return _respond_json(start_response, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid JSON body."})

            email = str(data.get("email") or "").strip().lower()
            if len(email) > 254 or not server.EMAIL_RE.match(email):
                return _respond_json(
                    start_response,
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "Enter a valid email, like name@example.com."},
                )

            try:
                result = server.record_login(
                    email=email,
                    view_mode=str(data.get("view") or "").strip().lower(),
                    color_theme=str(data.get("color") or "").strip().lower(),
                    ip_address=_client_ip(environ),
                    user_agent=environ.get("HTTP_USER_AGENT") or "",
                )
                return _respond_json(start_response, HTTPStatus.OK, result)
            except sqlite3.Error as exc:
                return _respond_json(start_response, HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Database error: {exc}"})

        if path == "/api/admin/login":
            data = _read_json(environ)
            if not data:
                return _respond_json(start_response, HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid JSON body."})
            password = str(data.get("password") or "")
            if not hmac.compare_digest(password.encode("utf-8"), _admin_password().encode("utf-8")):
                return _respond_json(start_response, HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Wrong password."})
            expiry = int(time.time()) + server.SESSION_TTL_SECONDS
            token = _sign_token(expiry)
            return _respond_json(
                start_response,
                HTTPStatus.OK,
                {"ok": True},
                extra=[("Set-Cookie", _cookie_header(token, server.SESSION_TTL_SECONDS, is_https))],
            )

        if path == "/api/admin/logout":
            return _respond_json(
                start_response,
                HTTPStatus.OK,
                {"ok": True},
                extra=[("Set-Cookie", _cookie_header("", 0, is_https))],
            )

    return _respond_json(start_response, HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
