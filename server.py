#!/usr/bin/env python3
"""Lightweight production-ready HTTP server + SQLite login tracker for Ansh's portfolio.

Uses only Python's standard library (zero external packages required).
Environment variables:
  PORT            Port to listen on (default: 8000)
  HOST            Bind address (default: 127.0.0.1 locally, 0.0.0.0 when PORT is set)
  DB_PATH         Path to SQLite database file (default: ./data/visitors.db)
  ADMIN_PASSWORD  Password for /admin dashboard (default: ansh2027 - CHANGE before hosting!)
  SECURE_COOKIES  Set to "1" when serving over HTTPS in production
"""

from __future__ import annotations

import csv
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = Path(os.environ.get("DB_PATH") or (DATA_DIR / "visitors.db")).resolve()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or "ansh2027"
USING_DEFAULT_PASSWORD = "ADMIN_PASSWORD" not in os.environ
SECURE_COOKIES = os.environ.get("SECURE_COOKIES", "").lower() in ("1", "true", "yes")
SESSION_COOKIE_NAME = "portfolio_admin_session"
SESSION_TTL_SECONDS = 24 * 60 * 60  # 24 hours
MAX_BODY_BYTES = 16 * 1024  # 16 KB

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
ALLOWED_VIEWS = {"portfolio", "freelance"}
ALLOWED_COLORS = {"blue", "teal", "violet"}

# Only serve safe frontend assets; never expose DB, Python source, or hidden files.
PUBLIC_FILES = {"index.html"}
PUBLIC_DIRS = {"img"}

_sessions_lock = threading.Lock()
_sessions: dict[str, float] = {}  # token -> expiry unix timestamp

_db_init_lock = threading.Lock()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db() -> None:
    with _db_init_lock:
        conn = get_db()
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS visitors (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                        first_login_at TEXT NOT NULL,
                        last_login_at TEXT NOT NULL,
                        login_count INTEGER NOT NULL DEFAULT 1,
                        last_view TEXT,
                        last_color TEXT
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS login_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        visitor_id INTEGER NOT NULL,
                        logged_in_at TEXT NOT NULL,
                        view_mode TEXT,
                        color_theme TEXT,
                        ip_address TEXT,
                        user_agent TEXT,
                        FOREIGN KEY (visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_login_events_visitor_time
                    ON login_events(visitor_id, logged_in_at DESC)
                    """
                )
        finally:
            conn.close()


def record_login(
    email: str,
    view_mode: str | None,
    color_theme: str | None,
    ip_address: str,
    user_agent: str,
) -> dict:
    clean_email = email.strip().lower()
    now = utc_now_iso()
    clean_view = view_mode if view_mode in ALLOWED_VIEWS else None
    clean_color = color_theme if color_theme in ALLOWED_COLORS else None
    clean_ua = (user_agent or "")[:300]
    clean_ip = (ip_address or "")[:100]

    conn = get_db()
    try:
        with conn:
            row = conn.execute(
                "SELECT id, first_login_at, login_count FROM visitors WHERE email = ? COLLATE NOCASE",
                (clean_email,),
            ).fetchone()

            if row is None:
                cur = conn.execute(
                    """
                    INSERT INTO visitors (email, first_login_at, last_login_at, login_count, last_view, last_color)
                    VALUES (?, ?, ?, 1, ?, ?)
                    """,
                    (clean_email, now, now, clean_view, clean_color),
                )
                visitor_id = cur.lastrowid
                first_login_at = now
                login_count = 1
                is_returning = False
            else:
                visitor_id = row["id"]
                first_login_at = row["first_login_at"]
                login_count = int(row["login_count"]) + 1
                is_returning = True
                conn.execute(
                    """
                    UPDATE visitors
                    SET last_login_at = ?, login_count = ?, last_view = COALESCE(?, last_view),
                        last_color = COALESCE(?, last_color)
                    WHERE id = ?
                    """,
                    (now, login_count, clean_view, clean_color, visitor_id),
                )

            conn.execute(
                """
                INSERT INTO login_events (visitor_id, logged_in_at, view_mode, color_theme, ip_address, user_agent)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (visitor_id, now, clean_view, clean_color, clean_ip, clean_ua),
            )
    finally:
        conn.close()

    return {
        "ok": True,
        "email": clean_email,
        "is_returning": is_returning,
        "login_count": login_count,
        "first_login_at": first_login_at,
        "last_login_at": now,
    }


def fetch_visitors(search: str = "") -> dict:
    conn = get_db()
    try:
        summary_row = conn.execute(
            """
            SELECT
                COUNT(*) AS unique_emails,
                COALESCE(SUM(login_count), 0) AS total_logins,
                COALESCE(SUM(CASE WHEN login_count >= 2 THEN 1 ELSE 0 END), 0) AS repeat_visitors
            FROM visitors
            """
        ).fetchone()

        q = search.strip().lower()
        if q:
            visitors_rows = conn.execute(
                """
                SELECT id, email, first_login_at, last_login_at, login_count, last_view, last_color
                FROM visitors
                WHERE LOWER(email) LIKE ?
                ORDER BY last_login_at DESC, id DESC
                """,
                (f"%{q}%",),
            ).fetchall()
        else:
            visitors_rows = conn.execute(
                """
                SELECT id, email, first_login_at, last_login_at, login_count, last_view, last_color
                FROM visitors
                ORDER BY last_login_at DESC, id DESC
                """
            ).fetchall()

        events_by_visitor: dict[int, list[dict]] = {}
        if visitors_rows:
            ids = [int(r["id"]) for r in visitors_rows]
            placeholders = ",".join("?" for _ in ids)
            event_rows = conn.execute(
                f"""
                SELECT id, visitor_id, logged_in_at, view_mode, color_theme, ip_address
                FROM login_events
                WHERE visitor_id IN ({placeholders})
                ORDER BY logged_in_at DESC, id DESC
                """,
                ids,
            ).fetchall()
            for ev in event_rows:
                vid = int(ev["visitor_id"])
                events_by_visitor.setdefault(vid, []).append(
                    {
                        "id": ev["id"],
                        "logged_in_at": ev["logged_in_at"],
                        "view_mode": ev["view_mode"],
                        "color_theme": ev["color_theme"],
                        "ip_address": ev["ip_address"],
                    }
                )

        visitors = []
        for r in visitors_rows:
            vid = int(r["id"])
            visitors.append(
                {
                    "id": vid,
                    "email": r["email"],
                    "first_login_at": r["first_login_at"],
                    "last_login_at": r["last_login_at"],
                    "login_count": int(r["login_count"]),
                    "last_view": r["last_view"],
                    "last_color": r["last_color"],
                    "login_times": events_by_visitor.get(vid, []),
                }
            )

        return {
            "ok": True,
            "summary": {
                "unique_emails": int(summary_row["unique_emails"]),
                "total_logins": int(summary_row["total_logins"]),
                "repeat_visitors": int(summary_row["repeat_visitors"]),
            },
            "visitors": visitors,
        }
    finally:
        conn.close()


def create_session() -> str:
    token = secrets.token_urlsafe(32)
    expiry = time.time() + SESSION_TTL_SECONDS
    with _sessions_lock:
        now = time.time()
        expired = [k for k, exp in _sessions.items() if exp <= now]
        for k in expired:
            del _sessions[k]
        _sessions[token] = expiry
    return token


def is_valid_session(token: str | None) -> bool:
    if not token:
        return False
    with _sessions_lock:
        expiry = _sessions.get(token)
        if expiry is None:
            return False
        if expiry <= time.time():
            del _sessions[token]
            return False
        return True


def delete_session(token: str | None) -> None:
    if not token:
        return
    with _sessions_lock:
        _sessions.pop(token, None)


class PortfolioHandler(BaseHTTPRequestHandler):
    server_version = "PortfolioServer/1.0"

    def log_message(self, format: str, *args) -> None:
        # Keep logs concise and readable.
        print(f"[{utc_now_iso()}] {self.address_string()} - {format % args}", flush=True)

    def _add_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")

    def _send_json(self, status: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._add_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        cache_control: str = "no-cache",
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self._add_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_json(self) -> dict | None:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return None
        try:
            length = int(length_header)
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def _get_session_token(self) -> str | None:
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else None

    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if forwarded:
            return forwarded
        return self.client_address[0] if self.client_address else ""

    def _cookie_header(self, token: str, max_age: int) -> str:
        parts = [
            f"{SESSION_COOKIE_NAME}={token}",
            "Path=/",
            f"Max-Age={max_age}",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if SECURE_COOKIES:
            parts.append("Secure")
        return "; ".join(parts)

    def _require_admin(self) -> bool:
        if is_valid_session(self._get_session_token()):
            return True
        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please log in as admin."})
        return False

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path == "/api/health":
            try:
                conn = get_db()
                conn.execute("SELECT 1").fetchone()
                conn.close()
                self._send_json(HTTPStatus.OK, {"ok": True, "db": "connected"})
            except sqlite3.Error as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            return

        if path == "/api/admin/me":
            authed = is_valid_session(self._get_session_token())
            self._send_json(HTTPStatus.OK, {"ok": True, "authenticated": authed})
            return

        if path == "/api/admin/visitors":
            if not self._require_admin():
                return
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            try:
                data = fetch_visitors(q)
                self._send_json(HTTPStatus.OK, data)
            except sqlite3.Error as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Database error: {exc}"})
            return

        if path == "/api/admin/export.csv":
            if not self._require_admin():
                return
            data = fetch_visitors("")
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
            csv_bytes = buf.getvalue().encode("utf-8-sig")
            self._send_bytes(
                HTTPStatus.OK,
                csv_bytes,
                "text/csv; charset=utf-8",
                cache_control="no-store",
                extra_headers=[("Content-Disposition", 'attachment; filename="visitor-logins.csv"')],
            )
            return

        if path in ("/admin", "/admin/"):
            admin_file = BASE_DIR / "admin.html"
            if admin_file.is_file():
                self._send_bytes(
                    HTTPStatus.OK,
                    admin_file.read_bytes(),
                    "text/html; charset=utf-8",
                    cache_control="no-store",
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "admin.html not found"})
            return

        # Static file serving (strictly allowlisted)
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        if rel in PUBLIC_FILES:
            target = (BASE_DIR / rel).resolve()
        elif rel.split("/", 1)[0] in PUBLIC_DIRS:
            target = (BASE_DIR / rel).resolve()
            if BASE_DIR not in target.parents:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden"})
                return
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
            return

        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
            return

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
        self._send_bytes(HTTPStatus.OK, target.read_bytes(), mime, cache_control=cache)

    def do_POST(self) -> None:
        path = unquote(urlparse(self.path).path)

        if path == "/api/login":
            data = self._read_json()
            if not data:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid JSON body."})
                return

            email = str(data.get("email") or "").strip().lower()
            if len(email) > 254 or not EMAIL_RE.match(email):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "Enter a valid email, like name@example.com."},
                )
                return

            view_mode = str(data.get("view") or "").strip().lower()
            color_theme = str(data.get("color") or "").strip().lower()
            try:
                result = record_login(
                    email=email,
                    view_mode=view_mode,
                    color_theme=color_theme,
                    ip_address=self._client_ip(),
                    user_agent=self.headers.get("User-Agent", ""),
                )
                self._send_json(HTTPStatus.OK, result)
            except sqlite3.Error as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Database error: {exc}"})
            return

        if path == "/api/admin/login":
            data = self._read_json()
            if not data:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid JSON body."})
                return
            password = str(data.get("password") or "")
            if not hmac.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Wrong password."})
                return
            token = create_session()
            self._send_json(
                HTTPStatus.OK,
                {"ok": True},
                extra_headers=[("Set-Cookie", self._cookie_header(token, SESSION_TTL_SECONDS))],
            )
            return

        if path == "/api/admin/logout":
            delete_session(self._get_session_token())
            self._send_json(
                HTTPStatus.OK,
                {"ok": True},
                extra_headers=[("Set-Cookie", self._cookie_header("", 0))],
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})


def main() -> None:
    init_db()
    port = int(os.environ.get("PORT") or "8000")
    host = os.environ.get("HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")

    server = ThreadingHTTPServer((host, port), PortfolioHandler)
    print(f"Portfolio server running at http://{host}:{port}", flush=True)
    print(f"Admin dashboard: http://{host}:{port}/admin", flush=True)
    print(f"SQLite DB path : {DB_PATH}", flush=True)
    if USING_DEFAULT_PASSWORD:
        print("WARNING: Using default ADMIN_PASSWORD. Set ADMIN_PASSWORD env var before hosting publicly!", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
