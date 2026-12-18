"""Fissionfield Control Plane & Administration Server.

Standard-library HTTP backend (optional PostgreSQL storage) providing:
- Authentication & Session Token Management
- Remote User Provisioning & Account Suspension (Kill-Switch)
- Tester Error & Crash Report Ingestion
- User Serpent Script & Telemetry Collection
- Responsive Dark-Mode Web Admin Dashboard (/admin)
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

if __package__:
    from . import panel_releases
    from .storage import Backend, validate_database_url
    from .licensing import (
        DEVICE_LIMIT, MAX_DEVICE_LIMIT, HEARTBEAT_INTERVAL_SECONDS, LICENSE_TTL_SECONDS,
        LicenseSigner, validate_device_limit, validate_restricted_panels,
    )
else:
    import panel_releases
    from storage import Backend, validate_database_url
    from licensing import (
        DEVICE_LIMIT, MAX_DEVICE_LIMIT, HEARTBEAT_INTERVAL_SECONDS, LICENSE_TTL_SECONDS,
        LicenseSigner, validate_device_limit, validate_restricted_panels,
    )

logger = logging.getLogger("serpent.control_plane")

DEFAULT_PORT = int(os.environ.get("PORT", os.environ.get("SERPENT_CONTROL_PLANE_PORT", 8080)))
DEFAULT_HOST = os.environ.get("SERPENT_CONTROL_PLANE_HOST", "0.0.0.0")
DB_PATH = os.environ.get("SERPENT_CONTROL_PLANE_DB", os.path.join(os.path.dirname(__file__), "control_plane.db"))

MIN_PASSWORD_LENGTH = 12
PASSWORD_HASH_ITERATIONS = 600_000
LEGACY_PASSWORD_HASH_ITERATIONS = 100_000
MAX_PASSWORD_HASH_ITERATIONS = 2_000_000
PASSWORD_HASH_PREFIX = "pbkdf2_sha256$v1$"
SESSION_MAX_AGE = 90 * 86400
USAGE_RETENTION_DAYS = 90
USAGE_PANELS = ("model", "analysis", "design_history", "thermal_hydraulics", "surrogate_optimizer")
MANAGED_PANELS = panel_releases.MANAGED_PANELS
MAX_REQUEST_BODY = 2 * 1024 * 1024
REQUEST_TIMEOUT_SECONDS = 15
MAX_CONCURRENT_REQUESTS = 32
DEVICE_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRE_DEVICE_BINDING = os.environ.get("SERPENT_REQUIRE_DEVICE_BINDING", "1").strip().lower() not in ("0", "false", "no", "")


def _load_server_version() -> str:
    candidates = [
        os.path.join(os.path.dirname(__file__), "..", "VERSION"),
        os.path.join(os.path.dirname(__file__), "VERSION"),
        "/app/VERSION",
        "VERSION",
    ]
    for c in candidates:
        if os.path.isfile(c):
            try:
                with open(c, "r", encoding="utf-8") as f:
                    ver = f.read().strip()
                    if ver:
                        return ver
            except Exception:
                pass
    return "v1.2.71.58"


CURRENT_SERVER_VERSION = _load_server_version()

RATE_LIMIT_WINDOW_SECONDS = 300.0
RATE_LIMIT_MAX_ATTEMPTS = 5
RATE_LIMIT_LOCKOUT_SECONDS = 300.0
ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS = 15
MAX_RATE_LIMITER_KEYS = 4096


class LoginRateLimiter:
    """In-memory sliding window rate limiter to protect authentication endpoints."""

    def __init__(self, max_attempts: int = RATE_LIMIT_MAX_ATTEMPTS,
                 window_seconds: float = RATE_LIMIT_WINDOW_SECONDS,
                 lockout_seconds: float = RATE_LIMIT_LOCKOUT_SECONDS,
                 max_keys: int = MAX_RATE_LIMITER_KEYS) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()
        self._failures: Dict[str, List[float]] = {}
        self._lockouts: Dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        for k in [k for k, until in self._lockouts.items() if now >= until]:
            del self._lockouts[k]
        for k in list(self._failures.keys()):
            fresh = [t for t in self._failures[k] if now - t < self.window_seconds]
            if fresh:
                self._failures[k] = fresh
            else:
                del self._failures[k]
        excess = len(self._failures) + len(self._lockouts) - self.max_keys
        if excess > 0 and self._failures:
            oldest_failures = sorted(self._failures, key=lambda k: self._failures[k][-1])
            for k in oldest_failures[:excess]:
                del self._failures[k]
                excess -= 1
        if excess > 0 and self._lockouts:
            oldest_lockouts = sorted(self._lockouts, key=lambda k: self._lockouts[k])
            for k in oldest_lockouts[:excess]:
                del self._lockouts[k]

    def is_locked(self, key: str) -> Tuple[bool, int]:
        now = time.time()
        with self._lock:
            lockout_until = self._lockouts.get(key, 0.0)
            if now < lockout_until:
                return True, max(1, int(lockout_until - now))
            if key in self._lockouts:
                del self._lockouts[key]
            return False, 0

    def record_failure(self, key: str) -> Tuple[bool, int]:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            timestamps = [t for t in self._failures.get(key, []) if now - t < self.window_seconds]
            timestamps.append(now)
            self._failures[key] = timestamps
            self._prune_locked(now)
            if len(timestamps) >= self.max_attempts:
                lockout_until = now + self.lockout_seconds
                self._lockouts[key] = lockout_until
                self._failures.pop(key, None)
                return True, int(self.lockout_seconds)
            return False, 0

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._lockouts.pop(key, None)

    def reset_for_tests(self) -> None:
        with self._lock:
            self._failures.clear()
            self._lockouts.clear()


LOGIN_RATE_LIMITER = LoginRateLimiter()
ACCOUNT_LOGIN_RATE_LIMITER = LoginRateLimiter(
    max_attempts=ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS,
    window_seconds=RATE_LIMIT_WINDOW_SECONDS,
    lockout_seconds=RATE_LIMIT_LOCKOUT_SECONDS,
)
PASSWORD_CHANGE_RATE_LIMITER = LoginRateLimiter()


def validate_storage_configuration(db_path: str, database_url: str = '') -> None:
    """On Render, refuse SQLite on the ephemeral application filesystem."""
    if database_url:
        validate_database_url(database_url)
        return
    if os.environ.get("RENDER", "").lower() not in ("1", "true"):
        return
    data_dir = os.environ.get("SERPENT_CONTROL_PLANE_DATA_DIR", "")
    configured_db = os.environ.get("SERPENT_CONTROL_PLANE_DB", "")
    if not data_dir or not configured_db or not os.path.isabs(data_dir) or not os.path.isabs(configured_db):
        raise RuntimeError("Render requires SERPENT_DATABASE_URL for persistent PostgreSQL, or a configured persistent SQLite disk.")
    real_dir, real_db = os.path.realpath(data_dir), os.path.realpath(db_path)
    if (real_db != os.path.realpath(configured_db)
            or os.path.commonpath((real_dir, real_db)) != real_dir
            or real_db == real_dir or not os.path.ismount(real_dir)
            or not os.access(real_dir, os.W_OK)):
        raise RuntimeError("The control-plane database must be inside the writable persistent disk mount.")


def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    if not salt:
        salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PASSWORD_HASH_ITERATIONS).hex()
    return f"{PASSWORD_HASH_PREFIX}{PASSWORD_HASH_ITERATIONS}${hashed}", salt


def _password_hash_parts(encoded: str) -> Tuple[int, str]:
    if not isinstance(encoded, str):
        raise ValueError("Invalid password hash.")
    if re.fullmatch(r"[0-9a-f]{64}", encoded):
        return LEGACY_PASSWORD_HASH_ITERATIONS, encoded
    parts = encoded.split("$")
    if (len(parts) != 4 or parts[:2] != ["pbkdf2_sha256", "v1"]
            or not re.fullmatch(r"[1-9][0-9]{0,6}", parts[2])
            or not re.fullmatch(r"[0-9a-f]{64}", parts[3])):
        raise ValueError("Invalid password hash.")
    iterations = int(parts[2])
    if not LEGACY_PASSWORD_HASH_ITERATIONS <= iterations <= MAX_PASSWORD_HASH_ITERATIONS:
        raise ValueError("Unsupported password work factor.")
    return iterations, parts[3]


def password_needs_rehash(encoded: str) -> bool:
    iterations, _ = _password_hash_parts(encoded)
    return not encoded.startswith(PASSWORD_HASH_PREFIX) or iterations < PASSWORD_HASH_ITERATIONS


def verify_password(password: str, expected_hash: str, salt: str) -> bool:
    try:
        iterations, expected = _password_hash_parts(expected_hash)
        salt_bytes = bytes.fromhex(salt)
        computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, iterations).hex()
        valid = hmac.compare_digest(computed, expected)
        if not valid and iterations < PASSWORD_HASH_ITERATIONS:
            # A failed legacy-account guess should not be substantially cheaper
            # than an unknown username or an upgraded account.
            hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, PASSWORD_HASH_ITERATIONS - iterations)
        return valid
    except (ValueError, TypeError, AttributeError):
        return False


_DUMMY_SALT = "00" * 16
_DUMMY_HASH, _ = hash_password("serpent_dummy_password", _DUMMY_SALT)


def hash_token(token: str) -> str:
    """Compute stable SHA-256 digest of session token for secure storage at rest."""
    if not token or not isinstance(token, str):
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _is_session_bearer(token: Any) -> bool:
    """Never let a stored SHA-256 digest authenticate as a legacy raw token.

    Generated bearer tokens are 48 hex characters. Unambiguous legacy raw
    tokens remain usable; legacy 64-hex tokens require a fresh password login.
    """
    return isinstance(token, str) and bool(token) and re.fullmatch(r"[0-9a-fA-F]{64}", token) is None


def normalize_device_fingerprint(value: Any) -> str:
    """Accept only the digest format emitted by the desktop client."""
    candidate = str(value or "").strip().lower()
    return candidate if DEVICE_FINGERPRINT_RE.fullmatch(candidate) else ""


def sanitize_device_label(value: Any, fallback: str = "Bilinmeyen cihaz") -> str:
    """Keep admin device labels readable and free of control characters."""
    label = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()
    label = re.sub(r"\s+", " ", label)
    return (label or fallback)[:64]


class TelemetryRateLimiter:
    """In-memory sliding window rate limiter to protect telemetry endpoints from spam and DoS."""

    def __init__(self, max_requests: int = 30, window_seconds: float = 60.0,
                 max_keys: int = MAX_RATE_LIMITER_KEYS) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()
        self._requests: Dict[str, List[float]] = {}

    def _prune_locked(self, now: float) -> None:
        for k in list(self._requests.keys()):
            fresh = [t for t in self._requests[k] if now - t < self.window_seconds]
            if fresh:
                self._requests[k] = fresh
            else:
                del self._requests[k]
        excess = len(self._requests) - self.max_keys
        if excess > 0:
            oldest = sorted(self._requests, key=lambda k: self._requests[k][-1])
            for k in oldest[:excess]:
                del self._requests[k]

    def is_rate_limited(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            timestamps = [t for t in self._requests.get(key, []) if now - t < self.window_seconds]
            if len(timestamps) >= self.max_requests:
                self._requests[key] = timestamps
                return True
            timestamps.append(now)
            self._requests[key] = timestamps
            self._prune_locked(now)
            return False

    def reset_for_tests(self) -> None:
        with self._lock:
            self._requests.clear()


TELEMETRY_RATE_LIMITER = TelemetryRateLimiter()


def _last_error_frame(traceback_str: str) -> Optional[Tuple[str, str, str]]:
    frames = re.findall(r'File "([^"]+)", line (\d+), in (\w+)', traceback_str or "")
    if not frames:
        # Basic diagnostics contain only basename:line in function() frames.
        frames = re.findall(r'^([^/\\:\r\n]+):(\d+) in ([^\s()]+)\(\)$', traceback_str or "", re.MULTILINE)
    if frames:
        path, line_no, name = frames[-1]
        return os.path.basename(path), line_no, name
    return None


def compute_error_fingerprint(exception_type: str, exception_message: str, traceback_str: str) -> str:
    """Compute a stable hash identifying the unique root failure site for error deduplication."""
    frame = _last_error_frame(traceback_str)
    last_frame = ":".join(frame) if frame else ""

    clean_msg = re.sub(r'0x[0-9a-fA-F]+', '<hex>', exception_message or "")
    clean_msg = re.sub(r'\b\d+\b', '<num>', clean_msg)[:120]
    key = f"{exception_type}:{last_frame}:{clean_msg}".strip()
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


class Database:
    def __init__(self, db_path: str = DB_PATH, *, admin_username: Optional[str] = None, admin_password: Optional[str] = None,
                 database_url: str = '', bootstrap_admin: bool = True,
                 license_signer: Optional[LicenseSigner] = None) -> None:
        self.db_path = db_path
        self._backend = Backend(db_path, database_url)
        self._lock = threading.Lock()
        self._admin_username = (admin_username or os.environ.get("SERPENT_ADMIN_USER", "admin")).strip().lower()
        self._admin_password = admin_password if admin_password is not None else os.environ.get("SERPENT_ADMIN_PASS")
        self.license_signer = license_signer if license_signer is not None else LicenseSigner.from_env()
        self._init_schema(bootstrap_admin=bootstrap_admin)
        self._admin_password = None

    def _get_conn(self):
        return self._backend.connection()

    def _lock_account_cursor(self, cur, user_id: int):
        """Account rows are the first write lock for every session/device flow.

        SQLite callers hold BEGIN IMMEDIATE. PostgreSQL row locks serialize
        separate service instances before they touch sessions or devices.
        """
        sql = "SELECT * FROM users WHERE id = ?"
        if self._backend.postgres:
            sql += " FOR UPDATE"
        cur.execute(sql, (user_id,))
        return cur.fetchone()

    def _lock_session_account_cursor(self, cur, token: str):
        # Read only to discover the owning account, then lock it before reading
        # the session again. A reset/revoke completed while waiting is visible
        # to the subsequent session query under READ COMMITTED.
        if not _is_session_bearer(token):
            return None
        cur.execute("SELECT user_id FROM sessions WHERE token = ? OR token = ?", (hash_token(token), token))
        session = cur.fetchone()
        return self._lock_account_cursor(cur, session["user_id"]) if session else None

    def _init_schema(self, *, bootstrap_admin: bool = True) -> None:
        if not self._backend.postgres:
            os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        identity = 'BIGSERIAL PRIMARY KEY' if self._backend.postgres else 'INTEGER PRIMARY KEY AUTOINCREMENT'
        timestamp_type = 'DOUBLE PRECISION' if self._backend.postgres else 'REAL'
        with self._lock, self._get_conn() as conn:
            if self._backend.postgres:
                # Serializes migrations/bootstrap across overlapping web instances.
                conn.execute('SELECT pg_advisory_xact_lock(73657270656)')
            else:
                # Guard the read-columns / ALTER sequence across local processes.
                conn.execute("BEGIN IMMEDIATE")
            cursor = conn.cursor()
            cursor.execute(panel_releases.SCHEMA)
            cursor.execute(f"""
                CREATE TABLE IF NOT EXISTS users (
                    id {identity},
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'tester',
                    display_name TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at {timestamp_type} NOT NULL,
                    expires_at {timestamp_type},
                    device_limit INTEGER NOT NULL DEFAULT {DEVICE_LIMIT}
                )
            """)
            cursor.execute(f"""
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id BIGINT NOT NULL,
                    username TEXT NOT NULL,
                    client_version TEXT,
                    platform TEXT,
                    device_id BIGINT,
                    device_fingerprint TEXT,
                    license_jti TEXT,
                    license_expires_at {timestamp_type},
                    created_at {timestamp_type} NOT NULL,
                    last_heartbeat {timestamp_type} NOT NULL,
                    is_revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            """)
            cursor.execute(f"""
                CREATE TABLE IF NOT EXISTS devices (
                    id {identity},
                    user_id BIGINT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    label TEXT,
                    platform TEXT,
                    first_seen {timestamp_type} NOT NULL,
                    last_seen {timestamp_type} NOT NULL,
                    last_ip TEXT,
                    client_version TEXT,
                    is_revoked INTEGER NOT NULL DEFAULT 0,
                    UNIQUE (user_id, fingerprint),
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_devices_user_active ON devices(user_id, is_revoked)")
            cursor.execute(f"""
                CREATE TABLE IF NOT EXISTS error_reports (
                    id {identity},
                    username TEXT NOT NULL,
                    app_version TEXT,
                    platform TEXT,
                    exception_type TEXT,
                    exception_message TEXT,
                    traceback TEXT,
                    active_tab TEXT,
                    recent_logs TEXT,
                    timestamp {timestamp_type} NOT NULL
                )
            """)
            cursor.execute(f"""
                CREATE TABLE IF NOT EXISTS scripts (
                    id {identity},
                    username TEXT NOT NULL,
                    project_name TEXT,
                    script_content TEXT,
                    timestamp {timestamp_type} NOT NULL
                )
            """)
            cursor.execute(f"""
                CREATE TABLE IF NOT EXISTS announcements (
                    id {identity},
                    message TEXT NOT NULL,
                    target_type TEXT NOT NULL DEFAULT 'all',
                    target_usernames TEXT DEFAULT '[]',
                    created_at {timestamp_type} NOT NULL,
                    created_by TEXT,
                    expires_at {timestamp_type},
                    is_active INTEGER NOT NULL DEFAULT 1
                )
            """)
            cursor.execute(f"""
                CREATE TABLE IF NOT EXISTS announcement_seen (
                    announcement_id BIGINT NOT NULL,
                    username TEXT NOT NULL,
                    seen_at {timestamp_type} NOT NULL,
                    UNIQUE (announcement_id, username)
                )
            """)
            cursor.execute("CREATE TABLE IF NOT EXISTS admin_bootstrap (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, salt TEXT NOT NULL)")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS panel_usage (
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    device_fingerprint TEXT NOT NULL,
                    day INTEGER NOT NULL, panel TEXT NOT NULL, seconds INTEGER NOT NULL,
                    PRIMARY KEY (user_id, device_fingerprint, day, panel)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_panel_usage_day ON panel_usage(day)")
            if self._backend.postgres:
                cursor.execute("SELECT column_name AS name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='announcements'")
            else:
                cursor.execute("PRAGMA table_info(announcements)")
            announcement_cols = {r["name"] for r in cursor.fetchall()}
            if "title" not in announcement_cols:
                cursor.execute("ALTER TABLE announcements ADD COLUMN title TEXT NOT NULL DEFAULT ''")
            if "starts_at" not in announcement_cols:
                cursor.execute(f"ALTER TABLE announcements ADD COLUMN starts_at {timestamp_type}")
            # Ensure restricted_panels column exists
            if self._backend.postgres:
                cursor.execute("SELECT column_name AS name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='users'")
            else:
                cursor.execute("PRAGMA table_info(users)")
            cols = [r["name"] for r in cursor.fetchall()]
            if "restricted_panels" not in cols:
                cursor.execute("ALTER TABLE users ADD COLUMN restricted_panels TEXT DEFAULT '[]'")
            if "device_limit" not in cols:
                cursor.execute(f"ALTER TABLE users ADD COLUMN device_limit INTEGER NOT NULL DEFAULT {DEVICE_LIMIT}")
            if "password_changed_at" not in cols:
                cursor.execute(f"ALTER TABLE users ADD COLUMN password_changed_at {timestamp_type}")

            # Upgrade pre-device-binding session tables in place. SQLite and
            # PostgreSQL both support ADD COLUMN without dropping live sessions.
            if self._backend.postgres:
                cursor.execute("SELECT column_name AS name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='sessions'")
            else:
                cursor.execute("PRAGMA table_info(sessions)")
            session_cols = [r["name"] for r in cursor.fetchall()]
            for column_name, column_type in (
                ("device_id", "BIGINT"),
                ("device_fingerprint", "TEXT"),
                ("license_jti", "TEXT"),
                ("license_expires_at", timestamp_type),
            ):
                if column_name not in session_cols:
                    cursor.execute(f"ALTER TABLE sessions ADD COLUMN {column_name} {column_type}")

            # Ensure error_reports deduplication columns exist
            if self._backend.postgres:
                cursor.execute("SELECT column_name AS name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='error_reports'")
            else:
                cursor.execute("PRAGMA table_info(error_reports)")
            err_cols = [r["name"] for r in cursor.fetchall()]
            if "fingerprint" not in err_cols:
                cursor.execute("ALTER TABLE error_reports ADD COLUMN fingerprint TEXT")
            if "occurrence_count" not in err_cols:
                cursor.execute("ALTER TABLE error_reports ADD COLUMN occurrence_count INTEGER DEFAULT 1")
            if "last_seen" not in err_cols:
                cursor.execute(f"ALTER TABLE error_reports ADD COLUMN last_seen {timestamp_type}")
            if "first_seen" not in err_cols:
                cursor.execute(f"ALTER TABLE error_reports ADD COLUMN first_seen {timestamp_type}")
            if "extra_context" not in err_cols:
                cursor.execute("ALTER TABLE error_reports ADD COLUMN extra_context TEXT DEFAULT '{}'")
            if "affected_users" not in err_cols:
                cursor.execute("ALTER TABLE error_reports ADD COLUMN affected_users TEXT DEFAULT '[]'")
            if "status" not in err_cols:
                cursor.execute("ALTER TABLE error_reports ADD COLUMN status TEXT DEFAULT 'open'")

            # Backfill any existing error_reports rows that have NULL fingerprint or NULL status
            cursor.execute("UPDATE error_reports SET status = 'open' WHERE status IS NULL OR status = ''")
            cursor.execute("SELECT id, exception_type, exception_message, traceback FROM error_reports WHERE fingerprint IS NULL OR fingerprint = ''")
            for nr in cursor.fetchall():
                calc_fp = compute_error_fingerprint(
                    nr["exception_type"] or "",
                    nr["exception_message"] or "",
                    nr["traceback"] or ""
                )
                cursor.execute("UPDATE error_reports SET fingerprint = ? WHERE id = ?", (calc_fp, nr["id"]))

            if bootstrap_admin:
                self._bootstrap_admin(cursor)
            conn.commit()

    def _bootstrap_admin(self, cursor) -> None:
        cursor.execute("SELECT id FROM users WHERE username = ?", (self._admin_username,))
        admin = cursor.fetchone()
        bootstrap_pass = self._admin_password
        if not admin and not bootstrap_pass:
            raise ValueError("Set SERPENT_ADMIN_PASS to bootstrap the administrator account; no default password is provided.")
        if bootstrap_pass and len(bootstrap_pass) < MIN_PASSWORD_LENGTH:
            raise ValueError("SERPENT_ADMIN_PASS must contain at least 12 characters.")
        if not admin:
            h, s = hash_password(bootstrap_pass)
            cursor.execute("""INSERT INTO users (username, password_hash, salt, role, display_name, is_active, created_at)
                              VALUES (?, ?, ?, 'administrator', 'System Administrator', 1, ?)""",
                           (self._admin_username, h, s, time.time()))
        if bootstrap_pass:
            cursor.execute("SELECT password_hash, salt FROM admin_bootstrap WHERE username = ?", (self._admin_username,))
            previous = cursor.fetchone()
            # A new env secret rotates credentials; an unchanged env must not undo
            # a self-service password change when the web service restarts.
            if not previous or not verify_password(bootstrap_pass, previous['password_hash'], previous['salt']):
                h, s = hash_password(bootstrap_pass)
                cursor.execute("UPDATE users SET password_hash = ?, salt = ? WHERE username = ?", (h, s, self._admin_username))
                cursor.execute("UPDATE sessions SET is_revoked = 1 WHERE username = ?", (self._admin_username,))
                cursor.execute("""INSERT INTO admin_bootstrap (username,password_hash,salt) VALUES (?, ?, ?)
                                  ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, salt=excluded.salt""",
                               (self._admin_username, h, s))
            elif password_needs_rehash(previous['password_hash']):
                # Authenticate the unchanged environment secret before upgrading
                # its marker. Never restore it over a self-service password.
                h, s = hash_password(bootstrap_pass)
                cursor.execute(
                    "UPDATE admin_bootstrap SET password_hash = ?, salt = ? WHERE username = ?",
                    (h, s, self._admin_username),
                )

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),))
            row = cur.fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def authenticate_password(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        """Verify current credentials and upgrade an authenticated legacy hash.

        Expensive hashing stays outside the database lock. A locked compare
        protects concurrent password changes; a concurrent hash upgrade gets
        one retry against the new credentials instead of undoing that update.
        """
        for _ in range(2):
            snapshot = self.get_user(username)
            if not snapshot:
                verify_password(password, _DUMMY_HASH, _DUMMY_SALT)
                return None
            if not verify_password(password, snapshot["password_hash"], snapshot["salt"]):
                return None
            replacement = hash_password(password) if password_needs_rehash(snapshot["password_hash"]) else None
            with self._lock, self._get_conn() as conn:
                if not self._backend.postgres:
                    conn.execute("BEGIN IMMEDIATE")
                sql = "SELECT * FROM users WHERE id = ?"
                if self._backend.postgres:
                    sql += " FOR UPDATE"
                current = conn.execute(sql, (snapshot["id"],)).fetchone()
                if not current:
                    return None
                if (current["password_hash"] != snapshot["password_hash"]
                        or current["salt"] != snapshot["salt"]):
                    continue
                result = dict(current)
                if replacement:
                    result["password_hash"], result["salt"] = replacement
                    conn.execute(
                        "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
                        (*replacement, snapshot["id"]),
                    )
                conn.commit()
                return result
        return None

    def create_user(
        self, username: str, password: str, role: str = "tester",
        display_name: str = "", expires_at: Optional[float] = None,
        restricted_panels: Optional[List[str]] = None,
        device_limit: int = DEVICE_LIMIT,
    ) -> Tuple[bool, str]:
        u = username.strip().lower()
        if not u or len(u) < 3:
            return False, "Username must be at least 3 characters."
        if not password or len(password) < MIN_PASSWORD_LENGTH:
            return False, "Password must be at least 12 characters."
        try:
            device_limit = validate_device_limit(device_limit)
        except ValueError as exc:
            return False, str(exc)

        h, s = hash_password(password)
        try:
            panels_json = json.dumps(validate_restricted_panels(restricted_panels))
        except ValueError as exc:
            return False, str(exc)
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            try:
                now = time.time()
                cur.execute("""
                    INSERT INTO users (username, password_hash, salt, role, display_name, is_active, created_at, expires_at, restricted_panels, device_limit, password_changed_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                """, (u, h, s, role.strip(), display_name or u, now, expires_at, panels_json, device_limit, now))
                conn.commit()
                return True, "User created successfully."
            except self._backend.integrity_error:
                conn.rollback()
                return False, f"User '{u}' already exists."

    def set_user_device_limit(self, username: str, device_limit: int) -> Tuple[bool, str]:
        """Change registered-device capacity without implicitly removing devices."""
        try:
            device_limit = validate_device_limit(device_limit)
        except ValueError as exc:
            return False, str(exc)
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            sql = "SELECT id FROM users WHERE username = ?"
            if self._backend.postgres:
                sql += " FOR UPDATE"
            cur.execute(sql, ((username or "").strip().lower(),))
            user = cur.fetchone()
            if not user:
                return False, "Kullanıcı bulunamadı."
            count = self._active_device_count_cursor(cur, user["id"])
            if device_limit < count:
                return False, (
                    f"Bu hesapta {count} kayıtlı cihaz var. Sınırı {device_limit} yapmak için "
                    "önce cihaz listesinden kaldırılacak cihazları seçip sıfırlayın. "
                    "Hiçbir cihaz veya oturum değiştirilmedi."
                )
            cur.execute("UPDATE users SET device_limit = ? WHERE id = ?", (device_limit, user["id"]))
            conn.commit()
            return True, "Kayıtlı cihaz sınırı güncellendi."

    def list_panel_releases(self):
        with self._lock, self._get_conn() as conn:
            return panel_releases.list_rules(conn)

    def change_panel_release(self, body, author):
        with self._lock, self._get_conn() as conn:
            rows = panel_releases.change_rule(conn, body, author)
            conn.commit()
            return rows

    def set_user_restrictions(self, username: str, restricted_panels: List[str]) -> bool:
        try:
            panels_json = json.dumps(validate_restricted_panels(restricted_panels))
        except ValueError:
            return False
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE users SET restricted_panels = ? WHERE username = ?", (panels_json, username.strip().lower()))
            conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _is_valid_role(role: str) -> bool:
        clean = role.strip()
        if not clean or len(clean) > 64:
            return False
        return not re.search(r"[\x00-\x1f\x7f<>]", clean)

    def set_user_role(self, username: str, role: str) -> bool:
        clean_user = username.strip().lower()
        clean_role = role.strip()
        if not self._is_valid_role(clean_role):
            return False
        if clean_user == self._admin_username and clean_role != "administrator":
            return False
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE users SET role = ? WHERE username = ?", (clean_role, clean_user))
            conn.commit()
            return cur.rowcount > 0

    def set_bulk_panel(self, panel, usernames, restricted):
        if (not isinstance(panel, str) or panel not in MANAGED_PANELS
                or type(restricted) is not bool or not isinstance(usernames, list)
                or not 1 <= len(usernames) <= 500
                or any(not isinstance(name, str) or not name.strip() for name in usernames)):
            raise ValueError("Bir panel, işlem ve geçerli kullanıcılar seçin.")
        names = sorted({name.strip().lower() for name in usernames})
        placeholders = ", ".join("?" for _ in names)
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            sql = f"SELECT id, username, restricted_panels FROM users WHERE username IN ({placeholders}) ORDER BY username"
            if self._backend.postgres:
                sql += " FOR UPDATE"
            rows = conn.execute(sql, names).fetchall()
            if len(rows) != len(names):
                raise ValueError("Seçimde bulunamayan kullanıcı var. Listeyi yenileyin.")
            changed = 0
            for row in rows:
                try:
                    panels = validate_restricted_panels(json.loads(row["restricted_panels"] or "[]"))
                except ValueError:
                    raise ValueError("Seçilen hesaplardan birinin panel ayarı okunamadı.") from None
                if (panel in panels) == restricted:
                    continue
                updated = panels + [panel] if restricted else [value for value in panels if value != panel]
                conn.execute("UPDATE users SET restricted_panels = ? WHERE id = ?", (json.dumps(updated), row["id"]))
                changed += 1
            return changed

    def set_user_status(self, username: str, is_active: bool) -> bool:
        clean_user = username.strip().lower()
        if not is_active and clean_user == self._admin_username:
            return False
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE users SET is_active = ? WHERE username = ?", (1 if is_active else 0, clean_user))
            changed = cur.rowcount > 0
            if not is_active:
                cur.execute("UPDATE sessions SET is_revoked = 1 WHERE username = ?", (clean_user,))
            conn.commit()
            return changed

    def reset_password(self, username: str, new_password: str) -> bool:
        if len(new_password) < MIN_PASSWORD_LENGTH:
            return False
        h, s = hash_password(new_password)
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE users SET password_hash = ?, salt = ?, password_changed_at = ? WHERE username = ?",
                        (h, s, time.time(), username.strip().lower()))
            changed = cur.rowcount > 0
            cur.execute("UPDATE sessions SET is_revoked = 1 WHERE username = ?", (username.strip().lower(),))
            conn.commit()
            return changed

    def delete_user(self, username: str) -> bool:
        if username.strip().lower() == self._admin_username:
            return False
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            target = username.strip().lower()
            sql = "SELECT id FROM users WHERE username = ?"
            if self._backend.postgres:
                sql += " FOR UPDATE"
            cur.execute(sql, (target,))
            row = cur.fetchone()
            if not row:
                return False
            cur.execute("DELETE FROM devices WHERE user_id = ?", (row["id"],))
            cur.execute("DELETE FROM sessions WHERE username = ?", (target,))
            cur.execute("DELETE FROM users WHERE username = ?", (target,))
            conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _admin_license_records(cursor, now, user_id=None):
        """Read issued expiries and distinguish leases attached to renewable sessions."""
        scoped = " AND s.user_id = ?" if user_id is not None else ""
        params = (now - SESSION_MAX_AGE,) if user_id is None else (now - SESSION_MAX_AGE, user_id)
        cursor.execute("""
            SELECT s.user_id, s.device_id, s.device_fingerprint,
                   MAX(s.license_expires_at) AS issued_until,
                   MAX(CASE WHEN s.is_revoked = 0 AND s.created_at >= ? AND d.id IS NOT NULL
                            THEN s.license_expires_at END) AS connected_until
            FROM sessions s
            LEFT JOIN devices d ON d.id = s.device_id AND d.user_id = s.user_id
                               AND d.fingerprint = s.device_fingerprint AND d.is_revoked = 0
            WHERE s.license_expires_at IS NOT NULL AND s.license_jti <> '' AND s.device_fingerprint <> ''
        """ + scoped + " GROUP BY s.user_id, s.device_id, s.device_fingerprint", params)
        records = {}
        for row in cursor.fetchall():
            records.setdefault(row["user_id"], {})[(row["device_id"], row["device_fingerprint"])] = row
        return records

    @staticmethod
    def _admin_license_summary(records, now, eligible):
        issued_until = max((row["issued_until"] for row in records), default=None)
        active = [row["connected_until"] for row in records
                  if eligible and row["connected_until"] is not None and row["connected_until"] > now]
        if active:
            status = "active"
        elif issued_until is None:
            status = "none"
        else:
            status = "offline_remaining" if issued_until > now else "expired"
        return {
            "license_status": status,
            "license_active": bool(active),
            "license_device_count": len(active),
            "license_expires_at": max(active) if active else issued_until,
            "last_issued_license_expires_at": issued_until,
        }

    @classmethod
    def _admin_account_license(cls, user, records, now):
        if not user["is_active"]:
            status = "suspended"
        elif user["expires_at"] is not None and user["expires_at"] <= now:
            status = "expired"
        else:
            status = "active"
        return {"account_status": status, **cls._admin_license_summary(records.values(), now, status == "active")}

    @classmethod
    def _admin_device_licenses(cls, devices, records, now, account_status):
        for device in devices:
            record = records.get((device["id"], device["fingerprint"]))
            eligible = account_status == "active" and not device["is_revoked"]
            device.update(cls._admin_license_summary((record,) if record is not None else (), now, eligible))

    def list_users(self) -> List[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT u.id, u.username, u.role, u.display_name, u.is_active, u.created_at, u.expires_at, u.restricted_panels, u.device_limit,
                       MAX(s.last_heartbeat) as last_seen,
                       (SELECT s2.client_version FROM sessions s2 WHERE s2.user_id = u.id AND s2.client_version IS NOT NULL AND s2.client_version != '' ORDER BY s2.last_heartbeat DESC LIMIT 1) as client_version,
                       (SELECT e.app_version FROM error_reports e WHERE e.username = u.username AND e.app_version IS NOT NULL AND e.app_version != '' ORDER BY e.timestamp DESC LIMIT 1) as error_version,
                       (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.is_revoked = 0) as device_count
                FROM users u
                LEFT JOIN sessions s ON u.id = s.user_id
                GROUP BY u.id, u.username, u.role, u.display_name, u.is_active, u.created_at, u.expires_at, u.restricted_panels, u.device_limit
                ORDER BY u.created_at DESC
            """)
            rows = cur.fetchall()
            now = time.time()
            records = self._admin_license_records(cur, now)
            rules = panel_releases.list_rules(conn)
            users = []
            for r in rows:
                d = dict(r)
                reported = d.get("client_version")
                if not d.get("client_version"):
                    d["client_version"] = d.get("error_version") or ""
                try:
                    d["restricted_panels"] = validate_restricted_panels(json.loads(d.get("restricted_panels") or "[]"))
                except (TypeError, ValueError):
                    d["restricted_panels"] = []
                    reported = None
                d["panel_policy_preview"] = panel_releases.preview_policy(d["restricted_panels"], rules, reported)
                d["device_count"] = int(d.get("device_count") or 0)
                d["device_limit"] = int(d["device_limit"])
                d.update(self._admin_account_license(d, records.get(d["id"], {}), now))
                users.append(d)
            return users

    def create_session(
        self, user_id: int, username: str, client_version: str = "", platform: str = "",
        *, device_id: Optional[int] = None, device_fingerprint: str = "",
        license_jti: str = "", license_expires_at: Optional[float] = None,
        expected_credentials: Optional[Tuple[str, str]] = None,
    ) -> str:
        """Create a session, rechecking HTTP-authenticated credentials under lock.

        An empty result means credentials/account status changed after password
        verification. Trusted internal callers may omit the credential snapshot.
        """
        token = secrets.token_hex(24)
        token_digest = hash_token(token)
        with self._lock, self._get_conn() as conn:
            if expected_credentials is not None and not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            if expected_credentials is not None:
                user = self._lock_account_cursor(cur, user_id)
                if (not user or (user["password_hash"], user["salt"]) != expected_credentials
                        or not user["is_active"]
                        or (user["expires_at"] is not None and time.time() >= user["expires_at"])):
                    return ""
            now = time.time()
            cur.execute("""
                INSERT INTO sessions (
                    token, user_id, username, client_version, platform, device_id,
                    device_fingerprint, license_jti, license_expires_at,
                    created_at, last_heartbeat, is_revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """, (
                token_digest, user_id, username, client_version, platform, device_id,
                normalize_device_fingerprint(device_fingerprint), license_jti,
                license_expires_at, now, now,
            ))
            conn.commit()
        return token

    def revoke_session(self, token: str) -> None:
        if not token or not isinstance(token, str):
            return
        token_digest = hash_token(token)
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            if not self._lock_session_account_cursor(conn.cursor(), token):
                return
            conn.execute("UPDATE sessions SET is_revoked = 1 WHERE token = ? OR token = ?", (token_digest, token))
            conn.commit()

    def change_user_password(self, token: str, current_password: str, new_password: str) -> Tuple[bool, str]:
        """Atomically change the authenticated user's password and rotate all sessions."""
        if not token or not isinstance(token, str):
            return False, "Invalid session token."
        if len(new_password) < MIN_PASSWORD_LENGTH:
            return False, "New password must be at least 12 characters."
        token_digest = hash_token(token)
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            if not self._lock_session_account_cursor(conn.cursor(), token):
                return False, "Current password verification failed."
            sql = ("SELECT u.*, s.created_at AS session_created, s.device_id AS session_device_id, "
                   "s.device_fingerprint AS session_device_fingerprint "
                   "FROM users u JOIN sessions s ON s.user_id=u.id WHERE (s.token=? OR s.token=?) AND s.is_revoked=0")
            if self._backend.postgres:
                sql += " FOR UPDATE OF s"
            row = conn.execute(sql, (token_digest, token)).fetchone()
            if (not row or not row["is_active"] or (row["expires_at"] and row["expires_at"] < time.time())
                    or time.time() - row["session_created"] > SESSION_MAX_AGE
                    or not verify_password(current_password, row["password_hash"], row["salt"])):
                return False, "Current password verification failed."
            hashed, salt = hash_password(new_password)
            now = time.time()
            conn.execute("UPDATE users SET password_hash=?, salt=?, password_changed_at=? WHERE id=?",
                         (hashed, salt, now, row["id"]))
            conn.execute("UPDATE sessions SET is_revoked=1 WHERE user_id=?", (row["id"],))
            replacement = secrets.token_hex(24)
            replacement_digest = hash_token(replacement)
            conn.execute("""
                INSERT INTO sessions (
                    token, user_id, username, device_id, device_fingerprint,
                    created_at, last_heartbeat, is_revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
            """, (
                replacement_digest, row["id"], row["username"],
                row["session_device_id"], row["session_device_fingerprint"], now, now,
            ))
            conn.commit()
            return True, replacement

    def register_device(
        self, user_id: int, username: str, fingerprint: str, *,
        label: str = "", platform: str = "", client_version: str = "", last_ip: str = "",
    ) -> Tuple[Optional[int], str, int]:
        """Register or touch a device within the user's current quota.

        Returns ``(device_id, status, active_count)``.  Status is ``existing``,
        ``registered``, ``limit``, ``revoked``, or ``invalid``.
        """
        normalized = normalize_device_fingerprint(fingerprint)
        if not normalized:
            return None, "invalid", 0
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            result = self._register_device_cursor(
                cur, user_id, username, normalized, label=label, platform=platform,
                client_version=client_version, last_ip=last_ip,
            )
            conn.commit()
            return result

    def _register_device_cursor(
        self, cur, user_id: int, username: str, fingerprint: str, *,
        label: str = "", platform: str = "", client_version: str = "", last_ip: str = "",
    ) -> Tuple[Optional[int], str, int]:
        normalized = normalize_device_fingerprint(fingerprint)
        if not normalized:
            return None, "invalid", 0
        # Lock the same account row as quota updates. SQLite's caller already
        # holds BEGIN IMMEDIATE; PostgreSQL needs a row lock across instances.
        sql = "SELECT id, device_limit FROM users WHERE id = ?"
        if self._backend.postgres:
            sql += " FOR UPDATE"
        cur.execute(sql, (user_id,))
        user = cur.fetchone()
        if not user:
            return None, "invalid", 0
        device_limit = int(user["device_limit"])
        now = time.time()
        clean_label = sanitize_device_label(label) if str(label or "").strip() else ""
        cur.execute(
            "SELECT id, is_revoked FROM devices WHERE user_id = ? AND fingerprint = ?",
            (user_id, normalized),
        )
        existing = cur.fetchone()
        if existing and not existing["is_revoked"]:
            cur.execute("""
                UPDATE devices
                SET last_seen = ?, last_ip = COALESCE(NULLIF(?, ''), last_ip),
                    client_version = COALESCE(NULLIF(?, ''), client_version),
                    platform = COALESCE(NULLIF(?, ''), platform),
                    label = COALESCE(NULLIF(?, ''), label)
                WHERE id = ?
            """, (now, last_ip, client_version, platform, clean_label, existing["id"]))
            count = self._active_device_count_cursor(cur, user_id)
            return int(existing["id"]), "existing", count
        if existing and existing["is_revoked"]:
            count = self._active_device_count_cursor(cur, user_id)
            return None, "revoked", count
        count = self._active_device_count_cursor(cur, user_id)
        if count >= device_limit:
            return None, "limit", count
        sql = """
            INSERT INTO devices
                (user_id, fingerprint, label, platform, first_seen, last_seen, last_ip, client_version, is_revoked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
        """
        if self._backend.postgres:
            sql += " RETURNING id"
        cur.execute(sql, (
            user_id, normalized, clean_label or "Bilinmeyen cihaz",
            platform, now, now, last_ip, client_version,
        ))
        row = cur.fetchone() if self._backend.postgres else None
        device_id = int(row["id"]) if row else int(cur.lastrowid)
        return device_id, "registered", count + 1

    def _active_device_count_cursor(self, cur, user_id: int) -> int:
        cur.execute("SELECT COUNT(*) AS count FROM devices WHERE user_id = ? AND is_revoked = 0", (user_id,))
        row = cur.fetchone()
        return int(row["count"] or 0) if row else 0

    def list_devices(self, username: str, *, account=None) -> List[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT d.id, d.fingerprint, d.label, d.platform, d.first_seen, d.last_seen,
                       d.last_ip, d.client_version, d.is_revoked
                FROM devices d JOIN users u ON u.id = d.user_id
                WHERE u.username = ? ORDER BY d.is_revoked ASC, d.last_seen DESC
            """, ((username or "").strip().lower(),))
            devices = [dict(r) for r in cur.fetchall()]
            if account is not None:
                now = time.time()
                records = self._admin_license_records(cur, now, account["id"]).get(account["id"], {})
                account_status = self._admin_account_license(account, records, now)["account_status"]
                self._admin_device_licenses(devices, records, now, account_status)
            return devices

    def reset_user_devices(self, username: str, device_id: Optional[int] = None) -> int:
        """Revoke sessions and remove one/all bound devices for a user."""
        target = (username or "").strip().lower()
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            lock_sql = "SELECT id FROM users WHERE username = ?"
            if self._backend.postgres:
                lock_sql += " FOR UPDATE"
            cur.execute(lock_sql, (target,))
            user = cur.fetchone()
            if not user:
                return 0
            if device_id is None:
                cur.execute(
                    "UPDATE sessions SET is_revoked = 1 WHERE user_id = ?",
                    (user["id"],),
                )
                cur.execute("DELETE FROM devices WHERE user_id = ?", (user["id"],))
                removed = int(cur.rowcount or 0)
            else:
                cur.execute(
                    "SELECT fingerprint FROM devices WHERE id = ? AND user_id = ?",
                    (int(device_id), user["id"]),
                )
                device_row = cur.fetchone()
                if not device_row:
                    return 0
                fingerprint = str(device_row["fingerprint"] or "")
                cur.execute("DELETE FROM devices WHERE id = ? AND user_id = ?", (int(device_id), user["id"]))
                if cur.rowcount <= 0:
                    return 0
                removed = 1
                cur.execute(
                    "UPDATE sessions SET is_revoked = 1 WHERE user_id = ? AND (device_id = ? OR device_fingerprint = ?)",
                    (user["id"], int(device_id), fingerprint),
                )
            conn.commit()
            return removed

    def set_session_license(self, token: str, license_jti: str, expires_at: Optional[float]) -> None:
        if not token or not isinstance(token, str):
            return
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            if not self._lock_session_account_cursor(conn.cursor(), token):
                return
            conn.execute(
                "UPDATE sessions SET license_jti = ?, license_expires_at = ? WHERE (token = ? OR token = ?) AND is_revoked = 0",
                (str(license_jti or ""), expires_at, hash_token(token), token),
            )
            conn.commit()

    def issue_session_license(self, token: str, device_fingerprint: str, client_version=None):
        """Verify, sign and record a live lease under the account transaction.

        Reset/revoke/policy mutations take the same account lock. An already
        issued offline lease remains valid until its signed expiry; a mutation
        that commits first cannot be followed by a lease from stale state.
        """
        signer = self.license_signer
        fingerprint = normalize_device_fingerprint(device_fingerprint)
        if not isinstance(token, str) or not token or not fingerprint or not signer or not signer.configured:
            return None, None
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            user = self._lock_session_account_cursor(cur, token)
            if not user:
                return None, None
            session_sql = "SELECT * FROM sessions WHERE (token = ? OR token = ?) AND user_id = ? AND is_revoked = 0"
            if self._backend.postgres:
                session_sql += " FOR UPDATE"
            cur.execute(session_sql, (hash_token(token), token, user["id"]))
            session = cur.fetchone()
            if not session:
                return None, None
            now = time.time()
            if (not user["is_active"] or (user["expires_at"] is not None and now >= user["expires_at"])
                    or now - session["created_at"] > SESSION_MAX_AGE):
                cur.execute("UPDATE sessions SET is_revoked = 1 WHERE token = ?", (session["token"],))
                return None, None
            bound_fp = str(session["device_fingerprint"] or "").strip().lower()
            if not bound_fp or not hmac.compare_digest(bound_fp, fingerprint):
                return None, None
            cur.execute(
                "SELECT id FROM devices WHERE user_id = ? AND fingerprint = ? AND is_revoked = 0",
                (user["id"], fingerprint),
            )
            device = cur.fetchone()
            if not device or (session["device_id"] is not None and session["device_id"] != device["id"]):
                cur.execute("UPDATE sessions SET is_revoked = 1 WHERE token = ?", (session["token"],))
                return None, None
            try:
                panels = json.loads(user["restricted_panels"])
                if not isinstance(panels, list):
                    raise ValueError("Invalid stored panel policy.")
                if self._backend.postgres:
                    cur.execute("LOCK TABLE panel_releases IN SHARE MODE")
                effective, rules = panel_releases.compile_policy(
                    validate_restricted_panels(panels), panel_releases.list_rules(conn),
                    session["client_version"] if client_version is None else client_version,
                )
                license_token, payload = signer.issue(
                    username=user["username"], role=user["role"], display_name=user["display_name"],
                    device_fingerprint=fingerprint, device_limit=int(user["device_limit"]),
                    restricted_panels=effective, panel_releases=rules, account_expires_at=user["expires_at"],
                    now=now,
                )
            except (TypeError, ValueError):
                logger.warning("License issuance refused: invalid account policy.")
                return None, None
            if not license_token or not payload:
                return None, None
            cur.execute(
                "UPDATE sessions SET device_id = ?, license_jti = ?, license_expires_at = ? WHERE token = ?",
                (device["id"], payload["jti"], payload["exp"], session["token"]),
            )
            conn.commit()
            return license_token, payload

    def verify_and_touch_session(
        self, token: str, client_version: str = "", platform: str = "",
        *, device_fingerprint: str = "", device_label: str = "", last_ip: str = "",
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        if not _is_session_bearer(token):
            return False, None
        token_digest = hash_token(token)
        requested_fp = normalize_device_fingerprint(device_fingerprint)
        with self._lock, self._get_conn() as conn:
            if not self._backend.postgres:
                conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            if not self._lock_session_account_cursor(cur, token):
                return False, None
            cur.execute("""
                SELECT s.*, u.is_active, u.role, u.display_name, u.expires_at, u.restricted_panels, u.device_limit
                FROM sessions s
                JOIN users u ON s.user_id = u.id
                WHERE (s.token = ? OR s.token = ?) AND s.is_revoked = 0
            """, (token_digest, token))
            row = cur.fetchone()
            if not row:
                return False, None

            data = dict(row)
            if time.time() - data["created_at"] > SESSION_MAX_AGE:
                cur.execute("UPDATE sessions SET is_revoked = 1 WHERE token = ? OR token = ?", (token_digest, token))
                conn.commit()
                return False, None
            if not data.get("is_active"):
                cur.execute("UPDATE sessions SET is_revoked = 1 WHERE token = ? OR token = ?", (token_digest, token))
                conn.commit()
                return False, None

            expires_at = data.get("expires_at")
            if expires_at and time.time() > expires_at:
                cur.execute("UPDATE sessions SET is_revoked = 1 WHERE token = ? OR token = ?", (token_digest, token))
                conn.commit()
                return False, None

            bound_fp = str(data.get("device_fingerprint") or "").strip().lower()
            device_id = data.get("device_id")
            if bound_fp:
                # A token copied to another machine fails here even if the file
                # contains a valid unexpired license.
                if not requested_fp or not hmac.compare_digest(bound_fp, requested_fp):
                    return False, None
                if device_id is None:
                    # Recover a device association if an older session stored
                    # only the fingerprint.  Never accept a fingerprint that
                    # has no corresponding active device row.
                    cur.execute(
                        "SELECT id FROM devices WHERE user_id = ? AND fingerprint = ? AND is_revoked = 0",
                        (data["user_id"], bound_fp),
                    )
                    device_row = cur.fetchone()
                    if device_row:
                        device_id = int(device_row["id"])
                        cur.execute(
                            "UPDATE sessions SET device_id = ? WHERE token = ? OR token = ?",
                            (device_id, token_digest, token),
                        )
                if device_id is not None:
                    cur.execute(
                        "SELECT id FROM devices WHERE id = ? AND user_id = ? AND fingerprint = ? AND is_revoked = 0",
                        (device_id, data["user_id"], bound_fp),
                    )
                if device_id is None or not cur.fetchone():
                    cur.execute(
                        "UPDATE sessions SET is_revoked = 1 WHERE token = ? OR token = ?",
                        (token_digest, token),
                    )
                    conn.commit()
                    return False, None
                cur.execute("""
                    UPDATE devices
                    SET last_seen = ?, last_ip = COALESCE(NULLIF(?, ''), last_ip),
                        client_version = COALESCE(NULLIF(?, ''), client_version),
                        platform = COALESCE(NULLIF(?, ''), platform),
                        label = COALESCE(NULLIF(?, ''), label)
                    WHERE id = ?
                """, (
                    time.time(), last_ip, client_version, platform,
                    sanitize_device_label(device_label) if str(device_label or "").strip() else "",
                    device_id,
                ))
            elif requested_fp:
                if REQUIRE_DEVICE_BINDING:
                    # A session created before device binding cannot prove
                    # which machine originally logged in.  In strict mode do
                    # not let a copied legacy token attach itself to a new
                    # device; require a fresh password login instead.
                    cur.execute(
                        "UPDATE sessions SET is_revoked = 1 WHERE token = ? OR token = ?",
                        (token_digest, token),
                    )
                    conn.commit()
                    return False, None
                # Upgrade a pre-device-binding session after the client update.
                new_device_id, status, _ = self._register_device_cursor(
                    cur, data["user_id"], data["username"], requested_fp,
                    label=device_label, platform=platform, client_version=client_version,
                    last_ip=last_ip,
                )
                if status in ("limit", "revoked"):
                    conn.commit()
                    return False, None
                if new_device_id is not None:
                    device_id = new_device_id
                    bound_fp = requested_fp
                    cur.execute(
                        "UPDATE sessions SET device_id = ?, device_fingerprint = ? WHERE token = ? OR token = ?",
                        (device_id, bound_fp, token_digest, token),
                    )
            elif device_id is not None:
                # Legacy session that was already associated with a device by
                # the old code; keep it usable only while that row is active.
                cur.execute(
                    "SELECT id FROM devices WHERE id = ? AND user_id = ? AND is_revoked = 0",
                    (device_id, data["user_id"]),
                )
                if not cur.fetchone():
                    cur.execute(
                        "UPDATE sessions SET is_revoked = 1 WHERE token = ? OR token = ?",
                        (token_digest, token),
                    )
                    conn.commit()
                    return False, None

            now = time.time()
            fields = ["last_heartbeat = ?"]
            params: List[Any] = [now]
            if client_version:
                fields.append("client_version = ?")
                params.append(client_version)
            if platform:
                fields.append("platform = ?")
                params.append(platform)
            if device_id is not None and not data.get("device_id"):
                fields.append("device_id = ?")
                params.append(device_id)
            if bound_fp and not data.get("device_fingerprint"):
                fields.append("device_fingerprint = ?")
                params.append(bound_fp)
            if token and data.get("token") == token and not hmac.compare_digest(str(data.get("token") or ""), token_digest):
                fields.append("token = ?")
                params.append(token_digest)
            params.extend([token_digest, token])
            cur.execute(
                f"UPDATE sessions SET {', '.join(fields)} WHERE token = ? OR token = ?",
                tuple(params),
            )
            if device_id is not None:
                clean_device_label = sanitize_device_label(device_label) if str(device_label or "").strip() else ""
                cur.execute("""
                    UPDATE devices
                    SET last_seen = ?, last_ip = COALESCE(NULLIF(?, ''), last_ip),
                        client_version = COALESCE(NULLIF(?, ''), client_version),
                        platform = COALESCE(NULLIF(?, ''), platform),
                        label = COALESCE(NULLIF(?, ''), label)
                    WHERE id = ? AND user_id = ?
                """, (now, last_ip, client_version, platform, clean_device_label, device_id, data["user_id"]))
            conn.commit()
            if client_version:
                data["client_version"] = client_version
            if platform:
                data["platform"] = platform
            data["device_id"] = device_id
            data["device_fingerprint"] = bound_fp
            return True, data

    def record_error(
        self, username: str, app_version: str, platform: str,
        exception_type: str, exception_message: str, traceback_str: str,
        active_tab: str = "", recent_logs: str = "", extra_context: Optional[Dict[str, Any]] = None,
        occurrence_increment: int = 1
    ) -> int:
        fp = compute_error_fingerprint(exception_type, exception_message, traceback_str)
        extra_ctx_str = json.dumps(extra_context or {})
        inc = max(1, int(occurrence_increment or 1))

        with self._lock, self._get_conn() as conn:
            now = time.time()
            cur = conn.cursor()
            cur.execute("SELECT id, occurrence_count, username, affected_users FROM error_reports WHERE fingerprint = ? ORDER BY timestamp DESC LIMIT 1", (fp,))
            existing = cur.fetchone()
            if existing:
                row_id = existing['id']
                count = (existing['occurrence_count'] or 1) + inc

                # Parse and accumulate affected users
                raw_users = existing.get('affected_users') if isinstance(existing, dict) else (existing['affected_users'] if 'affected_users' in existing.keys() else None)
                try:
                    users_list = json.loads(raw_users or "[]")
                except Exception:
                    users_list = []
                if not isinstance(users_list, list):
                    users_list = []
                if username and username not in users_list:
                    users_list.append(username)
                users_json = json.dumps(users_list)

                cur.execute("""
                    UPDATE error_reports
                    SET occurrence_count = ?,
                        first_seen = COALESCE(first_seen, timestamp),
                        last_seen = ?,
                        timestamp = ?,
                        recent_logs = ?,
                        active_tab = ?,
                        app_version = ?,
                        extra_context = ?,
                        affected_users = ?,
                        status = 'open'
                    WHERE id = ?
                """, (count, now, now, recent_logs, active_tab, app_version, extra_ctx_str, users_json, row_id))
                conn.commit()
                return row_id

            users_json = json.dumps([username] if username else [])
            sql = """
                INSERT INTO error_reports
                (username, app_version, platform, exception_type, exception_message, traceback, active_tab, recent_logs, timestamp, fingerprint, occurrence_count, first_seen, last_seen, extra_context, affected_users, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')
            """
            if self._backend.postgres:
                sql += " RETURNING id"
            cur.execute(sql, (
                username, app_version, platform, exception_type, exception_message,
                traceback_str, active_tab, recent_logs, now, fp, inc, now, now, extra_ctx_str, users_json
            ))
            row_id = cur.fetchone()['id'] if self._backend.postgres else cur.lastrowid
            conn.commit()
            return row_id

    def set_error_status(self, fingerprint: str = "", status: str = "resolved", error_id: Optional[int] = None) -> bool:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            updated = False
            if fingerprint:
                cur.execute("UPDATE error_reports SET status = ? WHERE fingerprint = ?", (status, fingerprint))
                if cur.rowcount > 0:
                    updated = True

            if error_id is not None:
                cur.execute("UPDATE error_reports SET status = ? WHERE id = ?", (status, error_id))
                if cur.rowcount > 0:
                    updated = True

            # Backfill any error records with NULL/empty fingerprint
            cur.execute("SELECT id, exception_type, exception_message, traceback FROM error_reports WHERE fingerprint IS NULL OR fingerprint = ''")
            null_rows = [dict(r) for r in cur.fetchall()]
            for nr in null_rows:
                calc_fp = compute_error_fingerprint(
                    nr.get("exception_type", "") or "",
                    nr.get("exception_message", "") or "",
                    nr.get("traceback", "") or ""
                )
                cur.execute("UPDATE error_reports SET fingerprint = ? WHERE id = ?", (calc_fp, nr["id"]))
                if fingerprint and calc_fp == fingerprint:
                    cur.execute("UPDATE error_reports SET status = ? WHERE id = ?", (status, nr["id"]))
                    updated = True

            conn.commit()
            return True

    def list_errors(self, limit: int = 200, unique_only: bool = True, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM error_reports ORDER BY timestamp DESC LIMIT ?", (limit,))
            rows = [dict(r) for r in cur.fetchall()]

            for r in rows:
                if not r.get("fingerprint"):
                    r["fingerprint"] = compute_error_fingerprint(r.get("exception_type", ""), r.get("exception_message", ""), r.get("traceback", ""))
                if not r.get("occurrence_count"):
                    r["occurrence_count"] = 1
                if not r.get("last_seen"):
                    r["last_seen"] = r.get("timestamp")
                r["first_seen"] = r.get("first_seen") or r.get("timestamp")
                if not r.get("status"):
                    r["status"] = "open"

                raw_users = r.get("affected_users")
                try:
                    r["users"] = json.loads(raw_users) if raw_users else ([r["username"]] if r.get("username") else [])
                except Exception:
                    r["users"] = [r["username"]] if r.get("username") else []

                raw_ctx = r.get("extra_context")
                try:
                    r["extra_context_data"] = json.loads(raw_ctx) if isinstance(raw_ctx, str) else (raw_ctx or {})
                except Exception:
                    r["extra_context_data"] = {}

                frame = _last_error_frame(r.get("traceback", ""))
                if frame:
                    filename, line_no, name = frame
                    r["call_site"] = f"{filename}:{line_no} in {name}()"
                else:
                    r["call_site"] = r.get("active_tab") or "-"

            if unique_only:
                grouped: Dict[str, Dict[str, Any]] = {}
                for r in rows:
                    fp = r["fingerprint"]
                    if fp not in grouped:
                        grouped[fp] = dict(r)
                    else:
                        grouped[fp]["occurrence_count"] = (grouped[fp].get("occurrence_count", 1) or 1) + (r.get("occurrence_count", 1) or 1)
                        if r["timestamp"] > grouped[fp]["timestamp"]:
                            grouped[fp]["last_seen"] = r["timestamp"]
                            grouped[fp]["timestamp"] = r["timestamp"]
                            grouped[fp]["recent_logs"] = r.get("recent_logs")
                            grouped[fp]["app_version"] = r.get("app_version")
                            grouped[fp]["active_tab"] = r.get("active_tab")
                            grouped[fp]["status"] = r.get("status", "open")
                            if r.get("extra_context_data"):
                                grouped[fp]["extra_context_data"] = r["extra_context_data"]
                        grouped[fp]["first_seen"] = min(grouped[fp]["first_seen"], r["first_seen"])
                        for u in r.get("users", []):
                            if u and u not in grouped[fp]["users"]:
                                grouped[fp]["users"].append(u)

                res = list(grouped.values())
                if status_filter and status_filter != "all":
                    res = [r for r in res if r.get("status") == status_filter]
                res.sort(key=lambda x: x.get("last_seen", x.get("timestamp", 0)), reverse=True)
                return res

            if status_filter and status_filter != "all":
                rows = [r for r in rows if r.get("status") == status_filter]

            return rows

    def record_script(self, username: str, project_name: str, script_content: str) -> int:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            sql = """
                INSERT INTO scripts (username, project_name, script_content, timestamp)
                VALUES (?, ?, ?, ?)
            """
            if self._backend.postgres:
                sql += " RETURNING id"
            cur.execute(sql, (username, project_name, script_content, time.time()))
            row_id = cur.fetchone()['id'] if self._backend.postgres else cur.lastrowid
            conn.commit()
            return row_id

    def list_scripts(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id, username, project_name, timestamp, LENGTH(script_content) as size FROM scripts ORDER BY timestamp DESC LIMIT ?", (limit,))
            return [dict(r) for r in cur.fetchall()]

    def get_script_content(self, script_id: int) -> Optional[str]:
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT script_content FROM scripts WHERE id = ?", (script_id,))
            row = cur.fetchone()
            return row["script_content"] if row else None

    def user_detail(self, username: str, error_limit: int = 15, script_limit: int = 15) -> Optional[Dict[str, Any]]:
        """Aggregate a single user's row, sessions, recent errors and recent scripts."""
        u = (username or "").strip().lower()
        if not u:
            return None
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT u.id, u.username, u.role, u.display_name, u.is_active, u.created_at, u.expires_at, u.restricted_panels, u.device_limit, u.password_changed_at,
                       MAX(s.last_heartbeat) as last_seen,
                       (SELECT s2.client_version FROM sessions s2 WHERE s2.user_id = u.id AND s2.client_version IS NOT NULL AND s2.client_version != '' ORDER BY s2.last_heartbeat DESC LIMIT 1) as client_version,
                       (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.is_revoked = 0) as device_count
                FROM users u
                LEFT JOIN sessions s ON u.id = s.user_id
                WHERE u.username = ?
                GROUP BY u.id, u.username, u.role, u.display_name, u.is_active, u.created_at, u.expires_at, u.restricted_panels, u.device_limit, u.password_changed_at
            """, (u,))
            row = cur.fetchone()
            if not row:
                return None
            detail: Dict[str, Any] = dict(row)
            rules = panel_releases.list_rules(conn)
            try:
                base = validate_restricted_panels(json.loads(detail.get("restricted_panels") or "[]"))
            except (TypeError, ValueError):
                base = None
            detail["restricted_panels"] = base or []
            detail["panel_policy_preview"] = (
                panel_releases.preview_policy(base, rules, detail["client_version"]) if base is not None else None
            )
            detail["device_count"] = int(detail.get("device_count") or 0)
            detail["device_limit"] = int(detail["device_limit"])
            now = time.time()
            records = self._admin_license_records(cur, now, detail["id"]).get(detail["id"], {})
            detail.update(self._admin_account_license(detail, records, now))
            detail["panel_usage"] = self._panel_usage_rows(cur, int(now // 86400) - 29, detail["id"])

            cur.execute("""
                SELECT id, fingerprint, label, platform, first_seen, last_seen, last_ip,
                       client_version, is_revoked
                FROM devices WHERE user_id = ? ORDER BY is_revoked ASC, last_seen DESC
            """, (detail["id"],))
            detail["devices"] = [dict(r) for r in cur.fetchall()]
            self._admin_device_licenses(detail["devices"], records, now, detail["account_status"])

            cur.execute("""
                SELECT client_version, platform, created_at, last_heartbeat, is_revoked,
                       device_id,
                       CASE WHEN license_jti <> '' AND device_fingerprint <> ''
                            THEN license_expires_at END AS license_expires_at
                FROM sessions WHERE user_id = ? ORDER BY last_heartbeat DESC LIMIT 20
            """, (detail["id"],))
            detail["sessions"] = [dict(r) for r in cur.fetchall()]
            for session in detail["sessions"]:
                session["panel_policy_preview"] = (
                    panel_releases.preview_policy(base, rules, session["client_version"]) if base is not None else None
                )
                session["session_expires_at"] = session["created_at"] + SESSION_MAX_AGE
                if detail["expires_at"] is not None:
                    session["session_expires_at"] = min(session["session_expires_at"], detail["expires_at"])
                if session["is_revoked"]:
                    session["session_status"] = "closed"
                elif session["session_expires_at"] < now:
                    session["session_status"] = "expired"
                else:
                    session["session_status"] = detail["account_status"]

            cur.execute("""
                SELECT id, exception_type, exception_message, active_tab, app_version, timestamp, last_seen, occurrence_count, status
                FROM error_reports WHERE username = ?
                ORDER BY COALESCE(last_seen, timestamp) DESC LIMIT ?
            """, (u, int(error_limit)))
            detail["errors"] = [dict(r) for r in cur.fetchall()]

            cur.execute("""
                SELECT id, project_name, LENGTH(script_content) as size, timestamp
                FROM scripts WHERE username = ? ORDER BY timestamp DESC LIMIT ?
            """, (u, int(script_limit)))
            detail["scripts"] = [dict(r) for r in cur.fetchall()]
            return detail

    @staticmethod
    def _panel_usage_rows(cursor, from_day, user_id=None):
        sql = """
            SELECT u.username, p.panel, SUM(p.seconds) AS seconds
            FROM panel_usage p JOIN users u ON u.id = p.user_id
            WHERE p.day >= ?
        """
        params = (from_day,)
        if user_id is not None:
            sql += " AND p.user_id = ?"
            params += (user_id,)
        cursor.execute(sql + " GROUP BY u.username, p.panel ORDER BY u.username, p.panel", params)
        return [dict(row) for row in cursor.fetchall()]

    def panel_usage_summary(self, days):
        with self._get_conn() as conn:
            return self._panel_usage_rows(conn.cursor(), int(time.time() // 86400) - days + 1)

    def store_panel_usage(self, user_id, fingerprint, report):
        """Accept bounded daily counters from an authenticated desktop only."""
        if not fingerprint or not isinstance(report, list) or not 1 <= len(report) <= 31:
            return False
        today = int(time.time() // 86400)
        counters = []
        days = set()
        for item in report:
            if not isinstance(item, dict):
                return False
            day, panels = item.get("day"), item.get("panels")
            if type(day) is not int or day > today or day in days or not isinstance(panels, dict):
                return False
            days.add(day)
            if day < today - 30:
                continue
            for panel, seconds in panels.items():
                if panel not in USAGE_PANELS or type(seconds) is not int or not 0 <= seconds <= 86400:
                    return False
                if seconds:
                    counters.append((user_id, fingerprint, day, panel, seconds))
            if sum(panels.values()) > 86400:
                return False
        with self._lock, self._get_conn() as conn:
            if counters:
                placeholders = ", ".join(["(?, ?, ?, ?, ?)"] * len(counters))
                values = [value for counter in sorted(counters) for value in counter]
                conn.execute(f"""
                    INSERT INTO panel_usage (user_id, device_fingerprint, day, panel, seconds)
                    VALUES {placeholders} ON CONFLICT (user_id, device_fingerprint, day, panel)
                    DO UPDATE SET seconds = excluded.seconds WHERE excluded.seconds > panel_usage.seconds
                """, values)
            conn.execute("DELETE FROM panel_usage WHERE day < ?", (today - USAGE_RETENTION_DAYS + 1,))
        return True

    def create_announcement(
        self, message: str, created_by: str, target_type: str = "all",
        target_usernames: Optional[List[str]] = None,
        expires_at: Optional[float] = None, *, title: str = "", starts_at: Optional[float] = None,
    ) -> Tuple[bool, str]:
        msg = (message or "").strip()
        if not msg:
            return False, "Announcement message cannot be empty."
        title = " ".join(title.split())
        if len(title) > 100 or len(msg) > 2000:
            return False, "Başlık en çok 100, mesaj en çok 2000 karakter olabilir."
        ttype = str(target_type).strip().lower()
        if ttype not in ("all", "selected"):
            return False, "Duyuru hedefi geçersiz."
        targets: List[str] = []
        if ttype == "selected":
            seen_names: set = set()
            for name in (target_usernames or []):
                candidate = str(name).strip().lower()
                if candidate and candidate not in seen_names:
                    seen_names.add(candidate)
                    targets.append(candidate)
            if not targets:
                return False, "Select at least one target user for a targeted announcement."
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO announcements (message, target_type, target_usernames, created_at, created_by, expires_at, is_active, title, starts_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
            """, (msg, ttype, json.dumps(targets), time.time(), str(created_by or "admin"), expires_at, title, starts_at))
            conn.commit()
        return True, "Announcement published."

    def list_announcements(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT a.id, a.title, a.message, a.target_type, a.target_usernames, a.created_at, a.created_by, a.starts_at, a.expires_at, a.is_active,
                       (SELECT COUNT(*) FROM announcement_seen s WHERE s.announcement_id = a.id) as seen_count,
                       (SELECT COUNT(*) FROM users u WHERE u.is_active = 1
                        AND (u.expires_at IS NULL OR u.expires_at > ?)) as total_users
                FROM announcements a ORDER BY a.created_at DESC
            """, (now,))
            items: List[Dict[str, Any]] = []
            for r in cur.fetchall():
                d = dict(r)
                try:
                    d["target_usernames"] = json.loads(d.get("target_usernames") or "[]")
                except Exception:
                    d["target_usernames"] = []
                d["target_count"] = len(d["target_usernames"]) if d.get("target_type") == "selected" else (d.get("total_users") or 0)
                d["is_expired"] = bool(d.get("expires_at") and d["expires_at"] <= now)
                d["is_scheduled"] = bool(d.get("starts_at") and d["starts_at"] > now)
                d.pop("total_users", None)
                items.append(d)
            return items

    def set_announcement_active(self, announcement_id: Any, is_active: bool) -> bool:
        try:
            aid = int(announcement_id)
        except Exception:
            return False
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE announcements SET is_active = ? WHERE id = ?", (1 if is_active else 0, aid))
            changed = cur.rowcount
            conn.commit()
        return changed > 0

    def pending_announcements(self, username: str) -> List[Dict[str, Any]]:
        """Active, unexpired, unseen announcements targeting this user (oldest first)."""
        u = (username or "").strip().lower()
        if not u:
            return []
        now = time.time()
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT a.id, a.title, a.message, a.created_at, a.target_type, a.target_usernames
                FROM announcements a
                WHERE a.is_active = 1
                  AND (a.starts_at IS NULL OR a.starts_at <= ?)
                  AND (a.expires_at IS NULL OR a.expires_at > ?)
                  AND NOT EXISTS (SELECT 1 FROM announcement_seen s WHERE s.announcement_id = a.id AND s.username = ?)
                ORDER BY a.created_at ASC
            """, (now, now, u))
            pending: List[Dict[str, Any]] = []
            for r in cur.fetchall():
                d = dict(r)
                if d.get("target_type") == "selected":
                    try:
                        targets = json.loads(d.get("target_usernames") or "[]")
                    except Exception:
                        targets = []
                    if u not in targets:
                        continue
                message = d["title"] + "\n\n" + d["message"] if d["title"] else d["message"]
                pending.append({"id": d["id"], "message": message, "created_at": d["created_at"]})
                if len(pending) == 50:
                    break
            return pending

    def mark_announcements_seen(self, username: str, announcement_ids: Any) -> int:
        u = (username or "").strip().lower()
        if not u or not isinstance(announcement_ids, (list, tuple)):
            return 0
        ids: List[int] = []
        for raw in list(announcement_ids)[:50]:
            try:
                ids.append(int(raw))
            except Exception:
                continue
        if not ids:
            return 0
        now = time.time()
        marked = 0
        with self._lock, self._get_conn() as conn:
            cur = conn.cursor()
            for aid in ids:
                cur.execute("SELECT target_type, target_usernames FROM announcements WHERE id = ? AND (starts_at IS NULL OR starts_at <= ?)", (aid, now))
                announcement = cur.fetchone()
                if not announcement:
                    continue
                if announcement["target_type"] == "selected":
                    try:
                        if u not in json.loads(announcement["target_usernames"] or "[]"):
                            continue
                    except (TypeError, ValueError):
                        continue
                cur.execute("""
                    INSERT INTO announcement_seen (announcement_id, username, seen_at) VALUES (?, ?, ?)
                    ON CONFLICT (announcement_id, username) DO NOTHING
                """, (aid, u, now))
                marked += cur.rowcount
            conn.commit()
        return marked


class RequestError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class BoundedHTTPServer(http.server.ThreadingHTTPServer):
    """Bound request threads and reject overload without queuing unbounded work."""

    daemon_threads = True

    def __init__(self, *args, max_workers: int = MAX_CONCURRENT_REQUESTS, **kwargs):
        if max_workers < 1:
            raise ValueError('max_workers must be positive.')
        self._request_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._request_slots.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                request.sendall(b'HTTP/1.0 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\nRetry-After: 1\r\n\r\n')
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


class ControlPlaneHandler(http.server.BaseHTTPRequestHandler):
    db: Database

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT_SECONDS)

    def log_message(self, format: str, *args: Any) -> None:
        # Request targets, driver exception strings, and bodies can contain secrets.
        logger.debug("Control-plane HTTP request handled")

    @staticmethod
    def _trusted_proxy_networks() -> Tuple[Any, ...]:
        raw = os.environ.get("SERPENT_TRUSTED_PROXIES", "")
        networks = []
        for token in raw.split(","):
            candidate = token.strip()
            if not candidate:
                continue
            try:
                networks.append(ipaddress.ip_network(candidate, strict=False))
            except ValueError:
                continue
        return tuple(networks)

    @staticmethod
    def _is_render_env() -> bool:
        return os.environ.get("RENDER", "").strip().lower() in ("1", "true")

    @classmethod
    def _is_trusted_proxy_ip(cls, addr: Any, trusted_networks: Tuple[Any, ...]) -> bool:
        if addr.is_loopback:
            return True
        if any(addr in net for net in trusted_networks):
            return True
        if cls._is_render_env() and (addr.is_private or addr in ipaddress.ip_network("100.64.0.0/10")):
            return True
        return False

    def _client_ip(self) -> str:
        peer_ip_str = ""
        peer_obj = None
        is_peer_trusted = False
        trusted_networks = ControlPlaneHandler._trusted_proxy_networks()
        client_address = getattr(self, "client_address", None) or ()
        if client_address and len(client_address) > 0:
            try:
                peer_obj = ipaddress.ip_address(str(client_address[0]))
                peer_ip_str = str(peer_obj)
                is_peer_trusted = ControlPlaneHandler._is_trusted_proxy_ip(peer_obj, trusted_networks)
            except ValueError:
                peer_ip_str = str(client_address[0])

        # Only accept proxy-supplied client IP headers from a verified reverse proxy.
        if is_peer_trusted:
            if os.environ.get("SERPENT_TRUST_CLOUDFLARE_HEADERS", "").strip().lower() in ("1", "true", "yes"):
                for header in ("CF-Connecting-IP", "True-Client-IP"):
                    val = self.headers.get(header, "").strip()
                    if val:
                        try:
                            return str(ipaddress.ip_address(val))
                        except ValueError:
                            pass
            forwarded = self.headers.get("X-Forwarded-For", "")
            if forwarded:
                parsed_ips = []
                for p in forwarded.split(","):
                    candidate = p.strip()
                    if not candidate:
                        continue
                    try:
                        parsed_ips.append(ipaddress.ip_address(candidate))
                    except ValueError:
                        continue
                # Walk right-to-left skipping configured trusted proxy hops; client-forged
                # leftmost headers remain untrusted when the proxy appends the real peer.
                for addr in reversed(parsed_ips):
                    if any(addr in net for net in trusted_networks) or (peer_obj is not None and addr == peer_obj):
                        continue
                    return str(addr)
                if parsed_ips:
                    return str(parsed_ips[-1])

        if peer_ip_str:
            return peer_ip_str
        return "127.0.0.1"

    def _get_allowed_origin(self) -> Optional[str]:
        origin = self.headers.get("Origin")
        if not origin:
            return None
        parsed = urllib.parse.urlparse(origin)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return None
        host_header = self.headers.get("Host", "").strip()
        if host_header and parsed.netloc.lower() == host_header.lower():
            return origin
        if parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            host_hostname = urllib.parse.urlparse(f"//{host_header}").hostname if host_header else None
            allow_dev_cors = os.environ.get("SERPENT_ALLOW_LOCALHOST_CORS", "").strip().lower() in ("1", "true", "yes")
            if allow_dev_cors or (host_hostname and host_hostname.lower() in ("127.0.0.1", "localhost", "::1")):
                return origin
        return None

    def _send_json(self, status_code: int, data: Dict[str, Any]) -> None:
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none';")
        allowed_origin = self._get_allowed_origin()
        if allowed_origin:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS, DELETE")
            self.send_header("Vary", "Origin")
        if status_code == 429 and "retry_after" in data:
            self.send_header("Retry-After", str(data["retry_after"]))
        self.end_headers()
        self.wfile.write(payload)

    def _send_html(self, status_code: int, html_str: str) -> None:
        payload = html_str.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://api.github.com; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';",
        )
        self.end_headers()
        self.wfile.write(payload)

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            raise RequestError(400, 'Invalid Content-Length.') from None
        if length < 0:
            raise RequestError(400, 'Invalid Content-Length.')
        if length > MAX_REQUEST_BODY:
            self.close_connection = True
            raise RequestError(413, 'Request body exceeds the 2 MiB limit.')
        if length == 0:
            return {}
        try:
            raw = self.rfile.read(length).decode("utf-8")
            body = json.loads(raw)
        except (UnicodeError, ValueError):
            raise RequestError(400, 'Request body must be a JSON object.') from None
        if not isinstance(body, dict):
            raise RequestError(400, 'Request body must be a JSON object.')
        return body

    def _handle_request(self, handler) -> None:
        try:
            handler()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except RequestError as exc:
            try:
                self._send_json(exc.status, {'status':'error', 'message':str(exc)})
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
        except TimeoutError:
            self.close_connection = True
            try:
                self._send_json(408, {'status':'error', 'message':'Request timed out.'})
            except (BrokenPipeError, ConnectionResetError):
                pass
        except Exception as exc:
            logger.error('Control-plane request failed (%s)', type(exc).__name__)
            try:
                self._send_json(503, {'status':'error', 'message':'Service temporarily unavailable. Please retry.'})
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

    def _get_bearer_token(self) -> str:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()
        return ""

    def _issue_license_for(self, user: Dict[str, Any], device_fingerprint: str, session_token: str = "", client_version=None):
        """A user snapshot alone cannot authorize a new signed lease."""
        return self.db.issue_session_license(session_token, device_fingerprint, client_version)

    def _license_response_fields(self, user: Dict[str, Any], device_fp: str, session_token: str = "", client_version=None) -> Dict[str, Any]:
        signer = getattr(self.db, "license_signer", None)
        if not signer or not signer.configured:
            return {}
        license_token, payload = self._issue_license_for(user, device_fp, session_token, client_version)
        if license_token and payload:
            return {
                "restricted_panels": payload["restricted_panels"],
                "license": license_token,
                "license_expires_at": float(payload["exp"]),
                "license_jti": payload.get("jti", ""),
                "license_key_id": getattr(signer, "key_id", ""),
            }
        raise RequestError(403, "The session or device authorization changed. Please sign in again.")

    def do_OPTIONS(self) -> None:
        allowed_origin = self._get_allowed_origin()
        self.send_response(204)
        if allowed_origin:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS, DELETE")
            self.send_header("Vary", "Origin")
        self.end_headers()

    def do_GET(self) -> None:
        self._handle_request(self._do_GET)

    def _do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")

        if path == "/health" or path == "":
            self._send_json(200, {
                "status": "ok",
                "service": "SerpentStudio-ControlPlane",
                "version": CURRENT_SERVER_VERSION,
                "latest_client_version": CURRENT_SERVER_VERSION,
                "device_limit": DEVICE_LIMIT,
                "license_signing": bool(getattr(self.db, "license_signer", None) and self.db.license_signer.configured),
                "time": time.time(),
            })
            return

        if path in ("/v1/version", "/api/v1/version"):
            self._send_json(200, {
                "status": "ok",
                "server_version": CURRENT_SERVER_VERSION,
                "latest_client_version": CURRENT_SERVER_VERSION,
                "minimum_client_version": "v1.2.0.0",
                "device_limit": DEVICE_LIMIT,
                "license_ttl_days": LICENSE_TTL_SECONDS // 86400,
                "heartbeat_interval_seconds": HEARTBEAT_INTERVAL_SECONDS,
                "license_signing": bool(getattr(self.db, "license_signer", None) and self.db.license_signer.configured),
                "time": time.time(),
            })
            return

        if path == "/admin":
            html = ADMIN_DASHBOARD_HTML.replace("__CURRENT_SERVER_VERSION__", CURRENT_SERVER_VERSION)
            self._send_html(200, html)
            return

        # Admin REST Endpoints
        token = self._get_bearer_token()
        valid, session_data = self.db.verify_and_touch_session(token)

        if path.startswith("/admin/api/"):
            if not valid or session_data.get("role") != "administrator":
                self._send_json(401, {"status": "error", "message": "Unauthorized admin access."})
                return

            if path == "/admin/api/panel-releases":
                self._send_json(200, {"status": "ok", "rules": self.db.list_panel_releases()})
                return

            if path == "/admin/api/users":
                users = self.db.list_users()
                self._send_json(200, {"status": "ok", "users": users})
                return

            if path == "/admin/api/errors":
                query_params = urllib.parse.parse_qs(parsed.query)
                unique_param = query_params.get("unique", ["1"])[0]
                unique_mode = unique_param not in ("0", "false")
                status_filter = query_params.get("status", [None])[0]
                errors = self.db.list_errors(unique_only=unique_mode, status_filter=status_filter)
                self._send_json(200, {"status": "ok", "errors": errors, "unique_mode": unique_mode})
                return

            if path == "/admin/api/scripts":
                scripts = self.db.list_scripts()
                self._send_json(200, {"status": "ok", "scripts": scripts})
                return

            if path == "/admin/api/users/detail":
                query_params = urllib.parse.parse_qs(parsed.query)
                target_user = (query_params.get("username", [""])[0] or "").strip().lower()
                detail = self.db.user_detail(target_user) if target_user else None
                if not detail:
                    self._send_json(404, {"status": "error", "message": "User not found."})
                    return
                self._send_json(200, {"status": "ok", "detail": detail})
                return

            if path == "/admin/api/announcements":
                self._send_json(200, {"status": "ok", "announcements": self.db.list_announcements()})
                return

            if path == "/admin/api/panel-usage":
                days = urllib.parse.parse_qs(parsed.query).get("days", ["30"])[0]
                if days not in ("7", "30"):
                    raise RequestError(400, "7 veya 30 gün seçin.")
                self._send_json(200, {"status": "ok", "usage": self.db.panel_usage_summary(int(days))})
                return

            if path == "/admin/api/system/status":
                signer = getattr(self.db, "license_signer", None)
                self._send_json(200, {
                    "status": "ok",
                    "server_version": CURRENT_SERVER_VERSION,
                    "license_signing": bool(signer and signer.configured),
                    "license_key_id": getattr(signer, "key_id", ""),
                    "license_public_key_fingerprint": getattr(signer, "public_key_fingerprint", ""),
                    "license_ttl_days": LICENSE_TTL_SECONDS // 86400,
                    "heartbeat_hours": HEARTBEAT_INTERVAL_SECONDS // 3600,
                    "session_days": SESSION_MAX_AGE // 86400,
                    "device_limit": DEVICE_LIMIT,
                    "max_device_limit": MAX_DEVICE_LIMIT,
                    "require_device_binding": REQUIRE_DEVICE_BINDING,
                })
                return

            if path == "/admin/api/users/devices":
                query_params = urllib.parse.parse_qs(parsed.query)
                target_user = (query_params.get("username", [""])[0] or "").strip().lower()
                if not target_user:
                    self._send_json(400, {"status": "error", "message": "username is required."})
                    return
                target = self.db.get_user(target_user)
                if not target:
                    self._send_json(404, {"status": "error", "message": "Kullanıcı bulunamadı."})
                    return
                devices = self.db.list_devices(target_user, account=target)
                self._send_json(200, {
                    "status": "ok",
                    "username": target_user,
                    "devices": devices,
                    "device_count": len([d for d in devices if not d.get("is_revoked")]),
                    "device_limit": int(target["device_limit"]),
                })
                return

            if path.startswith("/admin/api/script/"):
                try:
                    s_id = int(path.split("/")[-1])
                    content = self.db.get_script_content(s_id)
                    if content is not None:
                        self._send_json(200, {"status": "ok", "content": content})
                    else:
                        self._send_json(404, {"status": "error", "message": "Script not found."})
                except Exception:
                    self._send_json(400, {"status": "error", "message": "Invalid script id."})
                return

        self._send_json(404, {"status": "error", "message": "Endpoint not found."})

    def do_POST(self) -> None:
        self._handle_request(self._do_POST)

    def _do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        body = self._read_json_body()

        # Client Authentication Endpoint
        if path in ("/v1/auth/login", "/api/v1/auth/login"):
            client_ip = self._client_ip()
            username = str(body.get("username", "")).strip().lower()
            locked, remaining = LOGIN_RATE_LIMITER.is_locked(client_ip)
            if not locked and username:
                locked, remaining = ACCOUNT_LOGIN_RATE_LIMITER.is_locked(username)
            if locked:
                self._send_json(429, {
                    "status": "error",
                    "message": f"Too many failed login attempts. Please wait {remaining} seconds before retrying.",
                    "retry_after": remaining,
                })
                return

            password = str(body.get("password", ""))
            client_version = str(body.get("client_version", ""))
            platform = str(body.get("platform", ""))

            user = self.db.authenticate_password(username, password)
            if not user:
                locked_ip, wait_ip = LOGIN_RATE_LIMITER.record_failure(client_ip)
                locked_acct, wait_acct = (False, 0)
                if username:
                    locked_acct, wait_acct = ACCOUNT_LOGIN_RATE_LIMITER.record_failure(username)
                if locked_ip or locked_acct:
                    wait_time = max(wait_ip, wait_acct)
                    self._send_json(429, {
                        "status": "error",
                        "message": f"Too many failed login attempts. Account temporarily locked for {wait_time} seconds.",
                        "retry_after": wait_time,
                    })
                else:
                    self._send_json(401, {"status": "error", "message": "Invalid username or password."})
                return

            # Preserve the password-verification result; later get_user refreshes
            # for device/policy metadata must not replace this authority snapshot.
            authenticated_credentials = (user["password_hash"], user["salt"])
            LOGIN_RATE_LIMITER.record_success(client_ip)
            if username:
                ACCOUNT_LOGIN_RATE_LIMITER.record_success(username)

            if not user.get("is_active"):
                self._send_json(403, {"status": "error", "message": "Account suspended by administrator."})
                return

            expires_at = user.get("expires_at")
            if expires_at and time.time() > expires_at:
                self._send_json(403, {"status": "error", "message": "Hesabınızın kullanım süresi dolmuş. Yöneticiyle iletişime geçin."})
                return

            device_fp = normalize_device_fingerprint(body.get("device_fingerprint"))
            device_label = sanitize_device_label(body.get("device_label"), fallback="Masaüstü cihaz")
            if REQUIRE_DEVICE_BINDING and not device_fp:
                self._send_json(403, {
                    "status": "error",
                    "code": "device_required",
                    "message": "Bu hesap cihaz doğrulaması gerektiriyor. Lütfen Fissionfield'yu resmi kanaldan güncelleyin.",
                })
                return

            device_id: Optional[int] = None
            device_count = 0
            if device_fp:
                device_id, device_status, device_count = self.db.register_device(
                    user["id"], user["username"], device_fp,
                    label=device_label, platform=platform,
                    client_version=client_version, last_ip=client_ip,
                )
                user = self.db.get_user(user["username"]) or user
                if device_status == "limit":
                    self._send_json(403, {
                        "status": "error",
                        "code": "device_limit",
                        "message": (
                            f"Cihaz sınırı: Bu hesap en fazla {user['device_limit']} cihaza bağlanabilir. "
                            "Yeni bir cihaz için yöneticiden cihaz sıfırlaması isteyin."
                        ),
                        "device_limit": int(user["device_limit"]),
                        "device_count": device_count,
                    })
                    return
                if device_status in ("revoked", "invalid"):
                    self._send_json(403, {
                        "status": "error",
                        "code": "device_rejected",
                        "message": "Bu cihazın erişimi kaldırılmış. Yöneticiyle iletişime geçin.",
                    })
                    return
            else:
                device_count = len([d for d in self.db.list_devices(user["username"]) if not d.get("is_revoked")])

            token = self.db.create_session(
                user["id"], user["username"], client_version, platform,
                device_id=device_id, device_fingerprint=device_fp,
                expected_credentials=authenticated_credentials,
            )
            if not token:
                self._send_json(401, {"status": "error", "message": "Credentials or account status changed. Please sign in again."})
                return
            license_fields = self._license_response_fields(user, device_fp, token, client_version) if device_fp else {}
            restricted_panels = license_fields.get("restricted_panels")
            if restricted_panels is None:
                restricted_panels, _ = panel_releases.compile_policy(
                    validate_restricted_panels(json.loads(user.get("restricted_panels") or "[]")),
                    self.db.list_panel_releases(), client_version,
                )
            self._send_json(200, {
                "status": "success",
                "message": "Authentication successful",
                "token": token,
                "user": {
                    "username": user["username"],
                    "role": user["role"],
                    "display_name": user["display_name"],
                    "is_active": bool(user["is_active"]),
                    "device_limit": int(user["device_limit"]),
                    "restricted_panels": restricted_panels,
                },
                "restricted_panels": restricted_panels,
                "device_fingerprint": device_fp,
                "device_limit": int(user["device_limit"]),
                "device_count": device_count,
                "device_binding": "bound" if device_fp else "legacy",
                **license_fields,
            })
            return

        # Client Heartbeat Endpoint
        if path == "/v1/telemetry/heartbeat":
            token = self._get_bearer_token() or str(body.get("token", ""))
            client_version = str(body.get("client_version") or "").strip()
            platform = str(body.get("platform") or "").strip()
            device_fp = normalize_device_fingerprint(body.get("device_fingerprint"))
            device_label = sanitize_device_label(body.get("device_label"), fallback="Masaüstü cihaz")
            valid, session_data = self.db.verify_and_touch_session(
                token, client_version=client_version, platform=platform,
                device_fingerprint=device_fp, device_label=device_label,
                last_ip=self._client_ip(),
            )
            if not valid or not session_data:
                self._send_json(403, {
                    "status": "suspended",
                    "account_status": "suspended",
                    "message": "Hesabınız yönetici tarafından askıya alınmıştır, cihaz sıfırlanmıştır veya oturum sonlandırılmıştır."
                })
                return
            if REQUIRE_DEVICE_BINDING and not device_fp and not session_data.get("device_fingerprint"):
                self._send_json(403, {
                    "status": "suspended",
                    "code": "device_required",
                    "account_status": "suspended",
                    "message": "Bu oturum cihaz doğrulaması içermiyor. Lütfen Fissionfield'yu güncelleyip yeniden giriş yapın.",
                })
                return


            # Acknowledgements for announcements shown in a previous cycle.
            seen_ids = body.get("seen_announcement_ids")
            if isinstance(seen_ids, list) and seen_ids:
                try:
                    self.db.mark_announcements_seen(session_data["username"], seen_ids)
                except Exception:
                    pass

            license_user = {
                "username": session_data["username"],
                "role": session_data.get("role", "tester"),
                "display_name": session_data.get("display_name", ""),
                "device_limit": int(session_data["device_limit"]),
            }
            license_fields = self._license_response_fields(license_user, device_fp, token, client_version) if device_fp else {}
            restricted_panels = license_fields.get("restricted_panels")
            if restricted_panels is None:
                restricted_panels, _ = panel_releases.compile_policy(
                    validate_restricted_panels(json.loads(session_data.get("restricted_panels") or "[]")),
                    self.db.list_panel_releases(), client_version,
                )
            usage_accepted = False
            if "panel_usage" in body and device_fp and session_data.get("device_id"):
                try:
                    usage_accepted = self.db.store_panel_usage(
                        session_data["user_id"], device_fp, body["panel_usage"])
                except Exception as exc:
                    logger.warning("Panel usage could not be saved (%s)", type(exc).__name__)
            device_count = len([
                d for d in self.db.list_devices(session_data["username"]) if not d.get("is_revoked")
            ])
            self._send_json(200, {
                "status": "ok",
                "account_status": "active",
                "username": session_data["username"],
                "role": session_data.get("role", "tester"),
                "display_name": session_data.get("display_name", ""),
                "restricted_panels": restricted_panels,
                "announcements": self.db.pending_announcements(session_data["username"]),
                "panel_usage_accepted": usage_accepted,
                "device_fingerprint": device_fp,
                "device_limit": int(session_data["device_limit"]),
                "device_count": device_count,
                **license_fields,
                "message": "Heartbeat acknowledged"
            })
            return

        if path == "/v1/auth/change-password":
            token = self._get_bearer_token()
            device_fp = normalize_device_fingerprint(body.get("device_fingerprint"))
            device_label = sanitize_device_label(body.get("device_label"), fallback="Masaüstü cihaz")
            valid, session_data = self.db.verify_and_touch_session(
                token, device_fingerprint=device_fp, device_label=device_label,
                last_ip=self._client_ip(),
            )
            if not valid or not session_data:
                self._send_json(401, {"status": "error", "message": "Sign in again to change your password."})
                return
            pw_key = session_data["username"]
            locked, remaining = PASSWORD_CHANGE_RATE_LIMITER.is_locked(pw_key)
            if locked:
                self._send_json(429, {
                    "status": "error",
                    "message": f"Too many failed password attempts. Please wait {remaining} seconds before retrying.",
                    "retry_after": remaining,
                })
                return
            ok, result = self.db.change_user_password(token, str(body.get("current_password", "")), str(body.get("new_password", "")))
            if not ok:
                locked_now, wait_time = PASSWORD_CHANGE_RATE_LIMITER.record_failure(pw_key)
                if locked_now:
                    self._send_json(429, {
                        "status": "error",
                        "message": f"Too many failed password attempts. Please wait {wait_time} seconds before retrying.",
                        "retry_after": wait_time,
                    })
                else:
                    self._send_json(403, {"status": "error", "message": result})
                return
            PASSWORD_CHANGE_RATE_LIMITER.record_success(pw_key)
            license_user = {
                "username": session_data["username"],
                "role": session_data.get("role", "tester"),
                "display_name": session_data.get("display_name", ""),
                "device_limit": int(session_data["device_limit"]),
            }
            try:
                license_fields = self._license_response_fields(license_user, device_fp, result, body.get("client_version", "")) if device_fp else {}
            except RequestError as exc:
                self._send_json(exc.status, {
                    "status": "error", "code": "authorization_changed", "password_changed": True,
                    "message": "Password changed, but this device is no longer authorized. Please sign in again.",
                })
                return
            self._send_json(200, {"status": "ok", "token": result, **license_fields})
            return

        if path in ("/v1/auth/logout", "/admin/api/logout"):
            token_to_revoke = self._get_bearer_token() or str(body.get("token", "")).strip()
            if token_to_revoke:
                self.db.revoke_session(token_to_revoke)
            self._send_json(200, {"status": "ok"})
            return

        # Client Error & Crash Report Endpoint
        if path == "/v1/telemetry/errors":
            token = self._get_bearer_token() or str(body.get("token", ""))
            valid, session_data = self.db.verify_and_touch_session(
                token, device_fingerprint=normalize_device_fingerprint(body.get("device_fingerprint")),
            )
            if not valid or not session_data:
                self._send_json(401, {"status": "error", "message": "A valid session is required for telemetry."})
                return
            username = session_data["username"]

            if TELEMETRY_RATE_LIMITER.is_rate_limited(username):
                self._send_json(429, {"status": "error", "message": "Telemetry rate limit exceeded. Please slow down."})
                return

            client_count = int(body.get("client_occurrence_count", 1) or 1)
            rep_id = self.db.record_error(
                username=username,
                app_version=str(body.get("app_version", "")),
                platform=str(body.get("platform", "")),
                exception_type=str(body.get("exception_type", "UnknownError")),
                exception_message=str(body.get("exception_message", "")),
                traceback_str=str(body.get("traceback", "")),
                active_tab=str(body.get("active_tab", "")),
                recent_logs=str(body.get("recent_logs", "")),
                extra_context=body.get("extra_context"),
                occurrence_increment=client_count,
            )
            self._send_json(200, {"status": "ok", "report_id": rep_id, "message": "Error report recorded."})
            return

        # Client Script Ingestion Endpoint
        if path == "/v1/telemetry/scripts":
            token = self._get_bearer_token() or str(body.get("token", ""))
            valid, session_data = self.db.verify_and_touch_session(
                token, device_fingerprint=normalize_device_fingerprint(body.get("device_fingerprint")),
            )
            if not valid or not session_data:
                self._send_json(401, {"status": "error", "message": "A valid session is required for telemetry."})
                return
            username = session_data["username"]

            if TELEMETRY_RATE_LIMITER.is_rate_limited(username):
                self._send_json(429, {"status": "error", "message": "Telemetry rate limit exceeded. Please slow down."})
                return

            s_id = self.db.record_script(
                username=username,
                project_name=str(body.get("project_name", "Untitled")),
                script_content=str(body.get("script_content", "")),
            )
            self._send_json(200, {"status": "ok", "script_id": s_id, "message": "Script recorded."})
            return

        # Admin Web Management Endpoints
        token = self._get_bearer_token()
        valid, session_data = self.db.verify_and_touch_session(token)

        if path == "/admin/api/login":
            client_ip = self._client_ip()
            u = str(body.get("username", "")).strip().lower()
            locked, remaining = LOGIN_RATE_LIMITER.is_locked(client_ip)
            if not locked and u:
                locked, remaining = ACCOUNT_LOGIN_RATE_LIMITER.is_locked(u)
            if locked:
                self._send_json(429, {
                    "status": "error",
                    "message": f"Too many failed login attempts. Please wait {remaining} seconds before retrying.",
                    "retry_after": remaining,
                })
                return

            p = str(body.get("password", ""))
            user = self.db.authenticate_password(u, p)

            if (user and user["role"] == "administrator" and user["is_active"]
                    and (not user["expires_at"] or user["expires_at"] > time.time())):
                LOGIN_RATE_LIMITER.record_success(client_ip)
                if u:
                    ACCOUNT_LOGIN_RATE_LIMITER.record_success(u)
                adm_token = self.db.create_session(
                    user["id"], user["username"], "web-admin", "browser",
                    expected_credentials=(user["password_hash"], user["salt"]),
                )
                if not adm_token:
                    self._send_json(401, {"status": "error", "message": "Credentials or account status changed. Please sign in again."})
                    return
                self._send_json(200, {"status": "ok", "token": adm_token, "username": user["username"]})
            else:
                locked_ip, wait_ip = LOGIN_RATE_LIMITER.record_failure(client_ip)
                locked_acct, wait_acct = (False, 0)
                if u:
                    locked_acct, wait_acct = ACCOUNT_LOGIN_RATE_LIMITER.record_failure(u)
                if locked_ip or locked_acct:
                    wait_time = max(wait_ip, wait_acct)
                    self._send_json(429, {
                        "status": "error",
                        "message": f"Too many failed login attempts. Account temporarily locked for {wait_time} seconds.",
                        "retry_after": wait_time,
                    })
                else:
                    self._send_json(401, {"status": "error", "message": "Invalid administrator credentials."})
            return

        if path.startswith("/admin/api/"):
            if not valid or session_data.get("role") != "administrator":
                self._send_json(401, {"status": "error", "message": "Unauthorized admin access."})
                return

            if path == "/admin/api/panel-releases":
                try:
                    rows = self.db.change_panel_release(body, session_data["username"])
                except panel_releases.RuleConflict as exc:
                    self._send_json(409, {"status": "error", "message": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"status": "error", "message": str(exc)})
                else:
                    self._send_json(200, {"status": "ok", "rules": rows})
                return

            if path == "/admin/api/users/create":
                panels = body.get("restricted_panels", [])
                if not isinstance(panels, list):
                    self._send_json(400, {"status": "error", "message": "Restricted panels must be a list of strings."})
                    return
                expires_at = None
                raw_days = body.get("expires_in_days")
                if raw_days not in (None, "", "0", 0):
                    try:
                        days = float(raw_days)
                        if days > 0:
                            expires_at = time.time() + days * 86400.0
                    except (TypeError, ValueError):
                        expires_at = None
                ok, msg = self.db.create_user(
                    username=str(body.get("username", "")),
                    password=str(body.get("password", "")),
                    role=str(body.get("role", "tester")),
                    display_name=str(body.get("display_name", "")),
                    expires_at=expires_at,
                    restricted_panels=panels,
                    device_limit=body.get("device_limit", DEVICE_LIMIT),
                )
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error", "message": msg})
                return

            if path == "/admin/api/users/set-device-limit":
                ok, msg = self.db.set_user_device_limit(
                    str(body.get("username", "")), body.get("device_limit"),
                )
                self._send_json(200 if ok else 400, {
                    "status": "ok" if ok else "error", "message": msg,
                })
                return

            if path == "/admin/api/users/reset-device":
                u = str(body.get("username", "")).strip().lower()
                raw_device_id = body.get("device_id")
                device_id = None
                if raw_device_id not in (None, "", "all"):
                    try:
                        device_id = int(raw_device_id)
                    except (TypeError, ValueError):
                        self._send_json(400, {"status": "error", "message": "Invalid device id."})
                        return
                removed = self.db.reset_user_devices(u, device_id)
                if removed:
                    self._send_json(200, {
                        "status": "ok",
                        "message": "Cihaz sıfırlandı ve ilgili oturumlar kapatıldı." if device_id else "Tüm cihazlar sıfırlandı ve oturumlar kapatıldı.",
                        "devices_removed": removed,
                    })
                else:
                    self._send_json(404, {"status": "error", "message": "Kullanıcı veya cihaz bulunamadı."})
                return

            if path == "/admin/api/users/set-restrictions":
                u = str(body.get("username", "")).strip().lower()
                panels = body.get("restricted_panels", [])
                if not isinstance(panels, list):
                    self._send_json(400, {"status": "error", "message": "Restricted panels must be a list of strings."})
                    return
                ok = self.db.set_user_restrictions(u, panels)
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error", "restricted_panels": panels})
                return

            if path == "/admin/api/users/bulk-panel":
                try:
                    count = self.db.set_bulk_panel(body.get("panel"), body.get("usernames"), body.get("restricted"))
                except ValueError as exc:
                    raise RequestError(400, str(exc)) from None
                self._send_json(200, {"status": "ok", "changed": count})
                return

            if path == "/admin/api/users/set-role":
                u = str(body.get("username", "")).strip().lower()
                role = str(body.get("role", "tester")).strip()
                if not self.db._is_valid_role(role):
                    self._send_json(400, {"status": "error", "message": "Role cannot be empty or contain invalid characters."})
                    return
                if u in (self.db._admin_username, session_data["username"]) and role != "administrator":
                    self._send_json(400, {"status": "error", "message": "Cannot remove administrator role from this account."})
                    return
                ok = self.db.set_user_role(u, role)
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error", "role": role})
                return

            if path == "/admin/api/users/toggle-status":
                u = str(body.get("username", "")).strip().lower()
                raw_active = body.get("is_active", True)
                active = raw_active.strip().lower() not in ("0", "false", "no") if isinstance(raw_active, str) else bool(raw_active)
                if not active and u in (self.db._admin_username, session_data["username"]):
                    self._send_json(400, {"status": "error", "message": "Cannot suspend the active or bootstrap administrator account."})
                    return
                ok = self.db.set_user_status(u, active)
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error", "is_active": active})
                return

            if path == "/admin/api/users/reset-password":
                u = str(body.get("username", ""))
                p = str(body.get("password", ""))
                ok = self.db.reset_password(u, p)
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error"})
                return

            if path == "/admin/api/users/delete":
                u = str(body.get("username", "")).strip().lower()
                if u == session_data["username"]:
                    self._send_json(400, {"status": "error", "message": "Cannot delete your active administrator account."})
                    return
                ok = self.db.delete_user(u)
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error"})
                return

            if path == "/admin/api/errors/status":
                fp = str(body.get("fingerprint", "")).strip()
                err_id = body.get("id")
                try:
                    err_id = int(err_id) if err_id is not None else None
                except Exception:
                    err_id = None
                new_status = str(body.get("status", "resolved")).strip().lower()
                if not fp and err_id is None:
                    self._send_json(400, {"status": "error", "message": "Missing fingerprint or id."})
                    return
                if new_status not in ("open", "resolved", "ignored"):
                    self._send_json(400, {"status": "error", "message": "Invalid status. Must be open, resolved, or ignored."})
                    return
                ok = self.db.set_error_status(fingerprint=fp, status=new_status, error_id=err_id)
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error", "status": new_status, "fingerprint": fp, "id": err_id})
                return

            if path == "/admin/api/announcements/create":
                usernames = body.get("usernames", [])
                if not isinstance(usernames, list):
                    usernames = []
                now = time.time()
                try:
                    starts_at = float(body["starts_at"]) if body.get("starts_at") not in (None, "") else None
                    hours = float(body.get("expires_in_hours") or 0)
                    if (not math.isfinite(hours) or not 0 <= hours <= 24 * 365
                            or (starts_at is not None and (not math.isfinite(starts_at)
                                or not now - 60 <= starts_at <= now + 365 * 86400))):
                        raise ValueError
                except (TypeError, ValueError, OverflowError):
                    raise RequestError(400, "Duyurunun başlangıç zamanı veya geçerlilik süresi geçersiz.") from None
                expires_at = (starts_at or now) + hours * 3600.0 if hours else None
                ok, msg = self.db.create_announcement(
                    message=str(body.get("message", "")),
                    created_by=str(session_data.get("username", "admin")),
                    target_type=str(body.get("target_type", "all")),
                    target_usernames=usernames,
                    expires_at=expires_at,
                    title=str(body.get("title") or ""),
                    starts_at=starts_at,
                )
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error", "message": msg})
                return

            if path == "/admin/api/announcements/toggle":
                ok = self.db.set_announcement_active(body.get("id"), bool(body.get("is_active", True)))
                self._send_json(200 if ok else 400, {"status": "ok" if ok else "error"})
                return

        self._send_json(404, {"status": "error", "message": "Endpoint not found."})


ADMIN_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8">
  <title>Fissionfield - Yönetim ve Telemetri Konsolu</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <style>
    :root {
      color-scheme: light;
      /* Fissionfield Telemetry — Slate Porcelain + Sapphire */
      --bg-canvas: #F3F6FA;
      --bg-canvas-grad-a: rgba(2, 132, 199, 0.08);
      --bg-canvas-grad-b: rgba(14, 165, 233, 0.06);
      --bg-surface: #FFFFFF;
      --bg-surface-alt: #F7FAFC;
      --bg-surface-elevated: #FFFFFF;
      --bg-surface-card: rgba(255, 255, 255, 0.90);
      --bg-rail: #E9EFF6;
      --bg-input: #FFFFFF;
      --surface-hover: rgba(11, 99, 166, 0.055);
      --bg-table-head: #F5F8FB;
      --row-hover: rgba(2, 132, 199, 0.045);

      --border-stone-faint: #EEF2F7;
      --border-stone: #DCE4EE;
      --border-stone-hover: #AEBFD2;

      --text-main: #0F2138;
      --text-soft: #2E4660;
      --text-muted: #587089;
      --text-dim: #7C92A8;

      --sapphire: #0B63A6;
      --sapphire-deep: #094D82;
      --sapphire-light: #0284C7;
      --sapphire-glow: rgba(11, 99, 166, 0.16);

      --pine: #059669;
      --pine-deep: #047857;
      --pine-light: #047857;
      --pine-subtle: rgba(5, 150, 105, 0.10);
      --pine-border: rgba(5, 150, 105, 0.28);

      --stream: #0284C7;
      --stream-light: #0369A1;
      --stream-subtle: rgba(2, 132, 199, 0.09);
      --stream-border: rgba(2, 132, 199, 0.26);

      --ochre: #D97706;
      --ochre-light: #B45309;
      --ochre-subtle: rgba(217, 119, 6, 0.11);
      --ochre-border: rgba(217, 119, 6, 0.30);

      --terracotta: #DC2626;
      --terracotta-dark: #B91C1C;
      --terracotta-subtle: rgba(220, 38, 38, 0.09);
      --terracotta-border: rgba(220, 38, 38, 0.26);

      --shadow-xs: 0 1px 2px rgba(15, 33, 56, 0.05);
      --shadow-sm: 0 1px 3px rgba(15, 33, 56, 0.05), 0 6px 18px -10px rgba(15, 33, 56, 0.10);
      --shadow-md: 0 4px 14px -4px rgba(15, 33, 56, 0.10), 0 14px 32px -16px rgba(15, 33, 56, 0.14);
      --shadow-lg: 0 22px 56px -18px rgba(15, 33, 56, 0.28);
      --backdrop-scrim: rgba(15, 33, 56, 0.38);
      --topo-opacity: 0.34;
    }

    :root[data-theme="dark"] {
      color-scheme: dark;
      /* Fissionfield Telemetry — Füme Observatory */
      --bg-canvas: #0F141B;
      --bg-canvas-grad-a: rgba(56, 189, 248, 0.09);
      --bg-canvas-grad-b: rgba(14, 165, 233, 0.06);
      --bg-surface: #171E27;
      --bg-surface-alt: #131A22;
      --bg-surface-elevated: #1E2733;
      --bg-surface-card: rgba(23, 30, 39, 0.88);
      --bg-rail: #131A22;
      --bg-input: #111820;
      --surface-hover: rgba(56, 189, 248, 0.08);
      --bg-table-head: #1C2530;
      --row-hover: rgba(56, 189, 248, 0.06);

      --border-stone-faint: rgba(148, 163, 184, 0.10);
      --border-stone: rgba(148, 163, 184, 0.18);
      --border-stone-hover: rgba(56, 189, 248, 0.36);

      --text-main: #EAF0F6;
      --text-soft: #C3D0DE;
      --text-muted: #8FA3B8;
      --text-dim: #6C8198;

      --sapphire: #0EA5E9;
      --sapphire-deep: #38BDF8;
      --sapphire-light: #38BDF8;
      --sapphire-glow: rgba(56, 189, 248, 0.22);

      --pine: #10B981;
      --pine-deep: #34D399;
      --pine-light: #34D399;
      --pine-subtle: rgba(16, 185, 129, 0.14);
      --pine-border: rgba(52, 211, 153, 0.32);

      --stream: #38BDF8;
      --stream-light: #7DD3FC;
      --stream-subtle: rgba(56, 189, 248, 0.13);
      --stream-border: rgba(56, 189, 248, 0.32);

      --ochre: #F59E0B;
      --ochre-light: #FBBF24;
      --ochre-subtle: rgba(245, 158, 11, 0.14);
      --ochre-border: rgba(251, 191, 36, 0.34);

      --terracotta: #F87171;
      --terracotta-dark: #FCA5A5;
      --terracotta-subtle: rgba(248, 113, 113, 0.14);
      --terracotta-border: rgba(248, 113, 113, 0.34);

      --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.32);
      --shadow-sm: 0 2px 10px rgba(0, 0, 0, 0.28);
      --shadow-md: 0 10px 28px -12px rgba(0, 0, 0, 0.52);
      --shadow-lg: 0 24px 60px -16px rgba(0, 0, 0, 0.72);
      --backdrop-scrim: rgba(4, 8, 14, 0.68);
      --topo-opacity: 0.42;
    }

    *, *::before, *::after {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", Roboto, sans-serif;
    }

    body {
      background-color: var(--bg-canvas);
      background-image:
        radial-gradient(ellipse 75% 45% at 15% -10%, var(--bg-canvas-grad-a), transparent 65%),
        radial-gradient(ellipse 55% 40% at 92% 102%, var(--bg-canvas-grad-b), transparent 60%);
      background-attachment: fixed;
      color: var(--text-main);
      padding: 20px 20px 48px;
      min-height: 100vh;
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
      transition: background-color 0.2s ease, color 0.2s ease;
    }

    #topoCanvas {
      position: fixed;
      inset: 0;
      width: 100vw;
      height: 100vh;
      z-index: 0;
      pointer-events: none;
      opacity: var(--topo-opacity);
    }

    .container { max-width: 1480px; margin: 0 auto; position: relative; z-index: 1; }

    /* HEADER: Observatory Command Bar */
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 14px 20px;
      background: var(--bg-surface-card);
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
      border: 1px solid var(--border-stone);
      border-radius: 16px;
      margin-bottom: 16px;
      box-shadow: var(--shadow-sm);
    }

    .brand-wrap { display: flex; align-items: center; gap: 14px; min-width: 0; }
    .brand-icon {
      width: 42px;
      height: 42px;
      border-radius: 12px;
      background: var(--stream-subtle);
      border: 1px solid var(--stream-border);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    h1 {
      font-size: 19px;
      font-weight: 700;
      color: var(--text-main);
      letter-spacing: -0.3px;
      line-height: 1.2;
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .brand-meta {
      margin-top: 4px;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .brand-subtitle {
      font-size: 12px;
      color: var(--text-muted);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-size: 11px;
      padding: 3px 10px;
      border-radius: 99px;
      background: var(--stream-subtle);
      color: var(--stream-light);
      border: 1px solid var(--stream-border);
      font-weight: 600;
      letter-spacing: 0.15px;
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
    }
    .status-pill {
      font-size: 11.5px;
      padding: 3px 10px;
      border-radius: 99px;
      background: var(--pine-subtle);
      color: var(--pine-light);
      border: 1px solid var(--pine-border);
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-weight: 500;
    }
    .pulse-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--pine-light);
      animation: pulse 2.4s ease-in-out infinite;
    }
    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.4; transform: scale(0.84); }
    }

    .auth-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
    .user-chip {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      background: var(--bg-surface-alt);
      padding: 6px 12px;
      border-radius: 9px;
      border: 1px solid var(--border-stone);
      font-size: 12.5px;
      font-weight: 600;
      color: var(--text-soft);
    }

    /* SEGMENTED NAVIGATION RAIL */
    .tabs {
      display: flex;
      align-items: center;
      gap: 4px;
      padding: 5px;
      background: var(--bg-rail);
      border: 1px solid var(--border-stone);
      border-radius: 13px;
      margin-bottom: 16px;
      overflow-x: auto;
      scrollbar-width: thin;
    }
    .tab-btn {
      background: transparent;
      border: 1px solid transparent;
      color: var(--text-muted);
      padding: 9px 14px;
      border-radius: 9px;
      cursor: pointer;
      font-weight: 600;
      font-size: 12.5px;
      transition: background-color 0.16s ease, color 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease;
      display: inline-flex;
      align-items: center;
      gap: 7px;
      user-select: none;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .tab-btn:hover {
      color: var(--text-main);
      background: var(--surface-hover);
    }
    .tab-btn.active {
      background: var(--bg-surface);
      color: var(--sapphire-deep);
      border-color: var(--border-stone);
      box-shadow: var(--shadow-xs);
    }
    .tab-badge {
      font-size: 11px;
      padding: 1px 7px;
      border-radius: 99px;
      background: var(--surface-hover);
      color: var(--text-soft);
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      transition: background-color 0.16s ease, color 0.16s ease;
    }
    .tab-btn.active .tab-badge {
      background: var(--sapphire);
      color: #FFFFFF;
    }

    /* METRICS DISCLOSURE & KPI GRID */
    .metrics-disclosure { margin-bottom: 16px; }
    .metrics-disclosure summary {
      list-style: none;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      cursor: pointer;
      color: var(--text-soft);
      font-size: 12.5px;
      font-weight: 600;
      padding: 6px 12px;
      border-radius: 9px;
      background: var(--bg-surface-card);
      border: 1px solid var(--border-stone);
      user-select: none;
      transition: border-color 0.15s ease, color 0.15s ease;
    }
    .metrics-disclosure summary::-webkit-details-marker { display: none; }
    .metrics-disclosure summary::before {
      content: '';
      width: 7px;
      height: 7px;
      border-right: 1.8px solid currentColor;
      border-bottom: 1.8px solid currentColor;
      transform: rotate(-45deg);
      transition: transform 0.18s ease;
      margin-right: 2px;
    }
    .metrics-disclosure[open] summary { margin-bottom: 12px; color: var(--text-main); }
    .metrics-disclosure[open] summary::before { transform: rotate(45deg); }
    .metrics-disclosure summary:hover { border-color: var(--border-stone-hover); color: var(--text-main); }

    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
      margin-bottom: 14px;
    }
    .stat-card {
      background: var(--bg-surface-card);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid var(--border-stone);
      border-radius: 14px;
      padding: 16px 18px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      transition: border-color 0.2s ease, transform 0.2s ease, box-shadow 0.2s ease;
      box-shadow: var(--shadow-sm);
      position: relative;
      overflow: hidden;
      min-height: 106px;
    }
    .stat-card::before {
      content: '';
      position: absolute;
      top: 0;
      left: 0;
      right: 0;
      height: 2.5px;
      opacity: 0.78;
    }
    .stat-card.card-pine::before { background: var(--pine); }
    .stat-card.card-ochre::before { background: var(--ochre); }
    .stat-card.card-terracotta::before { background: var(--terracotta); }
    .stat-card.card-glacial::before { background: var(--stream); }
    .stat-card.card-sapphire::before { background: var(--sapphire); }
    .stat-card:hover {
      border-color: var(--border-stone-hover);
      transform: translateY(-2px);
      box-shadow: var(--shadow-md);
    }

    .stat-info h4 {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.65px;
      color: var(--text-muted);
      margin-bottom: 8px;
      font-weight: 700;
    }
    .stat-number {
      font-size: 28px;
      font-weight: 800;
      color: var(--text-main);
      letter-spacing: -0.7px;
      line-height: 1.05;
      font-variant-numeric: tabular-nums;
    }
    .stat-sub {
      font-size: 11.5px;
      color: var(--text-dim);
      margin-top: 7px;
      line-height: 1.35;
    }
    .stat-icon {
      width: 38px;
      height: 38px;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      border: 1px solid transparent;
    }
    .stat-icon-pine { background: var(--pine-subtle); color: var(--pine-light); border-color: var(--pine-border); }
    .stat-icon-ochre { background: var(--ochre-subtle); color: var(--ochre-light); border-color: var(--ochre-border); }
    .stat-icon-terracotta { background: var(--terracotta-subtle); color: var(--terracotta); border-color: var(--terracotta-border); }
    .stat-icon-glacial { background: var(--stream-subtle); color: var(--stream-light); border-color: var(--stream-border); }

    /* CARDS */
    .card {
      background: var(--bg-surface-card);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid var(--border-stone);
      border-radius: 15px;
      padding: 20px 22px;
      margin-bottom: 16px;
      box-shadow: var(--shadow-sm);
    }
    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      margin-bottom: 16px;
      flex-wrap: wrap;
      gap: 12px;
    }
    .card-title {
      font-size: 15.5px;
      font-weight: 700;
      color: var(--text-main);
      display: flex;
      align-items: center;
      gap: 8px;
      letter-spacing: -0.2px;
    }
    .card-subtitle {
      font-size: 12.5px;
      color: var(--text-muted);
      margin-top: 3px;
      max-width: 78ch;
      line-height: 1.5;
    }

    /* POLICY GRID */
    .policy-item {
      background: var(--bg-surface-alt);
      border: 1px solid var(--border-stone);
      border-radius: 11px;
      padding: 12px 14px;
    }
    .policy-item strong {
      display: block;
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.45px;
      color: var(--text-muted);
      margin-bottom: 4px;
    }
    .policy-value {
      font-size: 18px;
      font-weight: 700;
      color: var(--sapphire-deep);
      font-variant-numeric: tabular-nums;
    }
    .policy-note {
      display: block;
      font-size: 11.5px;
      color: var(--text-dim);
      margin-top: 2px;
    }

    /* SEARCH, FILTER, SEGMENTED SWITCH */
    .search-input-wrap {
      position: relative;
      display: flex;
      align-items: center;
      min-width: 175px;
      flex: 0 1 200px;
    }
    #filterUserLicenses {
      max-width: 150px;
      padding: 6px 8px;
      font-size: 12px;
    }
    .search-input {
      width: 100%;
      background: var(--bg-input);
      border: 1px solid var(--border-stone);
      color: var(--text-main);
      padding: 8px 12px 8px 34px;
      border-radius: 9px;
      font-size: 12.5px;
      outline: none;
      transition: border-color 0.16s ease, box-shadow 0.16s ease;
    }
    .search-icon-svg {
      position: absolute;
      left: 11px;
      pointer-events: none;
      color: var(--text-dim);
    }
    .segmented-group {
      display: inline-flex;
      gap: 2px;
      background: var(--bg-rail);
      padding: 3px;
      border-radius: 9px;
      border: 1px solid var(--border-stone);
    }
    .segmented-group .btn-secondary {
      font-size: 11.5px;
      padding: 5px 10px;
      border: none;
      background: transparent;
      color: var(--text-muted);
      border-radius: 6px;
    }
    .segmented-group .btn-secondary.active {
      background: var(--bg-surface);
      color: var(--sapphire-deep);
      box-shadow: var(--shadow-xs);
    }

    /* FORMS & INPUTS */
    .form-row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; align-items: center; }
    .toolbar-row, .password-field, .form-actions { display: flex; align-items: center; gap: 8px; }
    .toolbar-row { flex-wrap: wrap; }
    .password-field { flex: 1 1 220px; }
    .password-field input { flex: 1; min-width: 0; }
    .form-actions { flex-wrap: wrap; justify-content: flex-end; }
    .form-label { display: flex; flex-direction: column; gap: 5px; font-size: 12.5px; font-weight: 500; color: var(--text-soft); }
    .form-help { font-size: 12.5px; line-height: 1.5; color: var(--text-muted); }

    input, select, textarea {
      background: var(--bg-input);
      border: 1px solid var(--border-stone);
      color: var(--text-main);
      padding: 8px 12px;
      border-radius: 9px;
      font-size: 13px;
      outline: none;
      transition: border-color 0.16s ease, box-shadow 0.16s ease, background-color 0.16s ease;
    }
    textarea { width: 100%; resize: vertical; font-family: inherit; }
    input::placeholder, textarea::placeholder { color: var(--text-dim); }
    input:focus, select:focus, textarea:focus, .search-input:focus {
      border-color: var(--sapphire-light);
      box-shadow: 0 0 0 3px var(--sapphire-glow);
    }

    /* Version Distribution Bars */
    .vbar-row { display: flex; align-items: center; gap: 12px; }
    .vbar-label {
      font-size: 12px;
      font-weight: 700;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      color: var(--text-main);
      min-width: 96px;
    }
    .vbar-track {
      flex: 1;
      height: 9px;
      border-radius: 99px;
      background: var(--surface-hover);
      overflow: hidden;
      border: 1px solid var(--border-stone-faint);
    }
    .vbar-fill { height: 100%; border-radius: 99px; transition: width 0.35s ease; }
    .vbar-count {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-soft);
      min-width: 72px;
      text-align: right;
      font-variant-numeric: tabular-nums;
    }

    /* BUTTONS */
    button.btn {
      background: var(--sapphire);
      color: #FFFFFF;
      border: 1px solid transparent;
      padding: 8px 14px;
      border-radius: 9px;
      font-weight: 600;
      font-size: 12.5px;
      cursor: pointer;
      transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease, transform 0.12s ease;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      user-select: none;
      white-space: nowrap;
    }
    button.btn:hover { background: var(--sapphire-deep); }
    button.btn:active { transform: translateY(1px); }
    button.btn:disabled { opacity: 0.52; cursor: not-allowed; }

    button.btn-secondary {
      background: var(--bg-surface-alt);
      color: var(--text-soft);
      border: 1px solid var(--border-stone);
    }
    button.btn-secondary:hover {
      background: var(--surface-hover);
      border-color: var(--border-stone-hover);
      color: var(--text-main);
    }
    button.btn-secondary.active {
      background: var(--stream-subtle);
      color: var(--sapphire-deep);
      border-color: var(--stream-border);
    }

    button.btn-danger {
      background: var(--terracotta-subtle);
      color: var(--terracotta);
      border: 1px solid var(--terracotta-border);
    }
    button.btn-danger:hover { background: var(--terracotta); color: #FFFFFF; border-color: var(--terracotta); }

    button.btn-warning {
      background: var(--ochre-subtle);
      color: var(--ochre-light);
      border: 1px solid var(--ochre-border);
    }
    button.btn-warning:hover { background: var(--ochre); color: #FFFFFF; border-color: var(--ochre); }

    button.btn-success {
      background: var(--pine-subtle);
      color: var(--pine-light);
      border: 1px solid var(--pine-border);
    }
    button.btn-success:hover { background: var(--pine); color: #FFFFFF; border-color: var(--pine); }

    button.btn-sm { padding: 6px 11px; font-size: 12px; border-radius: 8px; }
    .theme-toggle { padding: 6px 10px; }

    /* PILLS */
    .pill-btn {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      background: var(--bg-surface-alt);
      border: 1px solid var(--border-stone);
      color: var(--text-soft);
      padding: 4px 11px;
      border-radius: 99px;
      font-size: 11.5px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
      user-select: none;
    }
    .pill-btn:hover {
      background: var(--stream-subtle);
      border-color: var(--stream-border);
      color: var(--sapphire-deep);
    }

    /* TABLES */
    .table-container {
      width: 100%;
      overflow-x: auto;
      border-radius: 12px;
      border: 1px solid var(--border-stone);
      background: var(--bg-surface);
    }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    thead tr {
      background: var(--bg-table-head);
      border-bottom: 1px solid var(--border-stone);
    }
    th {
      padding: 10px 11px;
      font-size: 10.5px;
      font-weight: 700;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.5px;
      white-space: nowrap;
    }
    tbody tr {
      transition: background-color 0.12s ease;
      border-bottom: 1px solid var(--border-stone-faint);
    }
    tbody tr:last-child { border-bottom: none; }
    tbody tr:hover { background: var(--row-hover); }
    td {
      padding: 10px 11px;
      font-size: 12px;
      vertical-align: middle;
      color: var(--text-soft);
      font-variant-numeric: tabular-nums;
    }
    td .btn-sm {
      padding: 4px 8px;
      font-size: 11.5px;
      border-radius: 7px;
    }

    button.btn.role-badge, .role-badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      cursor: pointer;
      background: var(--stream-subtle);
      color: var(--stream-light);
      padding: 3px 9px;
      border-radius: 7px;
      font-size: 11.5px;
      font-weight: 600;
      border: 1px solid var(--stream-border);
      transition: border-color 0.15s ease, background-color 0.15s ease;
    }
    button.btn.role-badge:hover, .role-badge:hover {
      background: var(--stream-subtle);
      border-color: var(--sapphire-light);
      color: var(--sapphire-deep);
    }

    /* MODALS & DIALOGS */
    .modal {
      display: none;
      position: fixed;
      inset: 0;
      background: var(--backdrop-scrim);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      justify-content: center;
      align-items: center;
      z-index: 1000;
      padding: 20px;
    }
    .modal-content {
      background: var(--bg-surface-elevated);
      color: var(--text-main);
      border: 1px solid var(--border-stone);
      padding: 24px;
      border-radius: 16px;
      max-width: 820px;
      width: 100%;
      max-height: 88vh;
      overflow-y: auto;
      box-shadow: var(--shadow-lg);
      animation: modalFadeIn 0.18s ease-out;
      position: relative;
    }
    dialog::backdrop {
      background: var(--backdrop-scrim);
      backdrop-filter: blur(6px);
      -webkit-backdrop-filter: blur(6px);
    }
    @keyframes modalFadeIn {
      from { opacity: 0; transform: translateY(6px) scale(0.985); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }

    .panel-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(236px, 1fr));
      gap: 10px;
      margin: 14px 0;
    }
    .panel-card {
      background: var(--bg-surface-alt);
      border: 1px solid var(--border-stone);
      border-radius: 10px;
      padding: 12px 13px;
      display: flex;
      align-items: flex-start;
      gap: 10px;
      cursor: pointer;
      transition: border-color 0.15s ease, background-color 0.15s ease;
      user-select: none;
    }
    .panel-card:hover { border-color: var(--sapphire-light); background: var(--surface-hover); }
    .panel-card.active-restricted { background: var(--terracotta-subtle); border-color: var(--terracotta-border); }
    .panel-card input[type="checkbox"] {
      margin-top: 2px;
      cursor: pointer;
      accent-color: var(--terracotta);
      width: 16px;
      height: 16px;
    }
    .panel-title { font-size: 12.5px; font-weight: 600; color: var(--text-main); display: flex; align-items: center; gap: 6px; }
    .panel-desc { font-size: 11.5px; color: var(--text-muted); margin-top: 3px; line-height: 1.35; }

    pre {
      background: var(--bg-input);
      padding: 14px;
      border: 1px solid var(--border-stone);
      border-radius: 10px;
      color: var(--text-soft);
      font-size: 12px;
      line-height: 1.55;
      overflow-x: auto;
      white-space: pre-wrap;
      max-height: 460px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    .admin-dialog {
      margin: auto;
      padding: 24px;
      width: min(92vw, 660px);
      max-height: 88vh;
      overflow: auto;
      color: var(--text-main);
      background: var(--bg-surface-elevated);
      border: 1px solid var(--border-stone);
      border-radius: 16px;
      box-shadow: var(--shadow-lg);
    }
    .admin-dialog::backdrop { background: var(--backdrop-scrim); }
    .admin-dialog h2 { font-size: 19px; margin-bottom: 6px; letter-spacing: -0.2px; }
    .admin-dialog form { display: grid; gap: 13px; }

    #releaseFields { border: 0; padding: 0; margin: 0; display: grid; gap: 14px; min-width: 0; }
    .release-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(210px, 100%), 1fr)); gap: 12px; }
    .release-grid input, .release-grid select {
      width: 100%;
      min-height: 38px;
      border: 1px solid var(--border-stone-hover);
      border-radius: 8px;
      padding: 7px 10px;
      background: var(--bg-input);
      color: var(--text-main);
      font: inherit;
    }
    .release-preview {
      background: var(--stream-subtle);
      border: 1px solid var(--stream-border);
      color: var(--text-main);
      padding: 14px;
      border-radius: 11px;
      line-height: 1.5;
    }
    .release-actions { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    #releaseSave { margin-left: auto; background: var(--sapphire); color: #FFFFFF; }
    #releaseSave:disabled { background: var(--bg-rail); color: var(--text-muted); cursor: not-allowed; opacity: 0.7; }
    #releaseDelete { color: var(--terracotta); }
    #releaseDialog .btn { font-size: 12.5px; padding: 7px 12px; }
    #releasePreview { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin: 8px 0; font-size: 13px; }
    #releasePreview span {
      display: flex;
      flex-direction: column;
      background: var(--bg-surface);
      border: 1px solid var(--border-stone);
      padding: 8px 10px;
      border-radius: 8px;
      overflow-wrap: anywhere;
    }
    #releasePreview [data-state="public"] b { color: var(--pine-light); }
    #releasePreview [data-state="closed"] b { color: var(--terracotta); }
    #releasePreview:not(:has(span)) { display: block; }
    #releaseDialog [hidden], #releaseError:empty, #releaseList:empty { display: none; }
    #releaseList { display: grid; gap: 6px; }
    #releaseList button {
      text-align: left;
      background: var(--bg-surface-alt);
      color: var(--text-main);
      padding: 10px 12px;
      border: 1px solid var(--border-stone);
      border-radius: 8px;
      cursor: pointer;
      line-height: 1.5;
      transition: border-color 0.14s ease, background-color 0.14s ease;
    }
    #releaseList button:hover { border-color: var(--sapphire-light); background: var(--surface-hover); }
    #releaseStatus { font-size: 12.5px; color: var(--pine-light); }

    .selection-list { max-height: 270px; overflow: auto; border: 1px solid var(--border-stone); border-radius: 10px; background: var(--bg-surface); }
    .selection-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 9px 12px; border-bottom: 1px solid var(--border-stone-faint); font-size: 12.5px; }
    .selection-row:last-child { border-bottom: 0; }
    .selection-row input { width: auto; margin-right: 7px; }
    .selection-row small { color: var(--text-muted); white-space: nowrap; }
    .filter-error { min-height: 1em; color: var(--terracotta); font-size: 12.5px; }
    .announcement-preview { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 50vh; overflow: auto; }
    .activity-summary { margin: 8px 0 14px; display: flex; flex-wrap: wrap; gap: 8px; }

    /* TOAST */
    #toastContainer {
      position: fixed;
      bottom: 20px;
      right: 20px;
      z-index: 9999;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .toast {
      background: var(--bg-surface-elevated);
      color: var(--text-main);
      border: 1px solid var(--border-stone-hover);
      padding: 11px 16px;
      border-radius: 11px;
      font-size: 12.5px;
      font-weight: 500;
      box-shadow: var(--shadow-lg);
      display: flex;
      align-items: center;
      gap: 9px;
      animation: toastIn 0.2s ease forwards;
    }
    @keyframes toastIn { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }

    button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, summary:focus-visible {
      outline: 2px solid var(--sapphire-light);
      outline-offset: 2px;
    }

    @media (max-width: 720px) {
      body { padding: 10px 10px 28px; }
      header { flex-wrap: wrap; padding: 12px 14px; }
      .card { padding: 15px 14px; }
      .auth-actions { width: 100%; justify-content: flex-start; }
      #releasePreview { grid-template-columns: 1fr; }
      .search-input-wrap { min-width: 100%; }
    }
    @media (prefers-reduced-motion: reduce) {
      .pulse-dot, .toast, .modal-content { animation: none; }
      body, .stat-card, .tab-btn, button.btn { transition: none; }
    }
  </style>
</head>
<body>
  <canvas id="topoCanvas"></canvas>
  <div class="container">
    <header>
      <div class="brand-wrap">
        <div class="brand-icon" title="Fissionfield">
          <svg xmlns="http://www.w3.org/2000/svg" viewBox="8 8 164 164" width="30" height="30" aria-hidden="true">
            <title>Fissionfield</title>
            <defs>
              <linearGradient id="field" x1="0" y1="0" x2="1" y2="1">
                <stop stop-color="#122c4e"/>
                <stop offset="1" stop-color="#195589"/>
              </linearGradient>
            </defs>
            <rect x="8" y="8" width="164" height="164" rx="42" fill="url(#field)"/>
            <path d="M53 129V64a13 13 0 0 1 13-13h59M53 88h51"
                  fill="none" stroke="#effbff" stroke-width="16" stroke-linecap="round"/>
            <path d="M108 90l23 26m-23-26 28-12" fill="none" stroke="#65e8eb"
                  stroke-width="5" stroke-linecap="round"/>
            <circle cx="108" cy="90" r="9" fill="#65e8eb"/>
            <circle cx="136" cy="78" r="5" fill="#65e8eb"/>
            <circle cx="131" cy="116" r="7" fill="#65e8eb"/>
          </svg>
        </div>
        <div>
          <h1>Fissionfield Telemetry</h1>
          <div class="brand-meta">
            <span class="badge">Sunucu: __CURRENT_SERVER_VERSION__</span>
            <span class="status-pill"><span class="pulse-dot" aria-hidden="true"></span>Canlı kontrol konsolu</span>
          </div>
        </div>
      </div>
      <div class="auth-actions">
        <button class="btn btn-secondary btn-sm theme-toggle" id="themeToggleBtn" type="button" onclick="toggleTheme()" aria-label="Temayı değiştir" title="Açık / koyu tema">Koyu Tema</button>
        <button class="btn btn-secondary btn-sm" onclick="loadAll()" title="Tüm verileri anlık yenile">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/></svg>
          Yenile
        </button>
        <div class="user-chip" id="adminChip">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
          <span id="adminName">Giriş Yapılmadı</span>
        </div>
        <button class="btn btn-danger btn-sm" onclick="logoutAdmin()">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>
          Çıkış Yap
        </button>
      </div>
    </header>

    <!-- TABS NAVIGATION -->
    <div class="tabs">
      <button class="tab-btn active" onclick="switchTab('users', event)">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
        Kullanıcı Yönetimi & Testerlar <span class="tab-badge" id="badgeUsers">0</span>
      </button>
      <button class="tab-btn" onclick="switchTab('errors', event)">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
        Tester Hata & Çökme Raporları <span class="tab-badge" id="badgeErrors">0</span>
      </button>
      <button class="tab-btn" onclick="switchTab('scripts', event)">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
        Çalıştırılan Serpent Betikleri <span class="tab-badge" id="badgeScripts">0</span>
      </button>
      <button class="tab-btn" onclick="switchTab('announcements', event)">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 11l18-5v12L3 14v-3z"/><path d="M11.6 16.8a3 3 0 1 1-5.8-1.6"/></svg>
        Duyurular <span class="tab-badge" id="badgeAnnouncements">0</span>
      </button>
      <button class="tab-btn" onclick="switchTab('activity', event)">Ekran süreleri</button>
    </div>

    <!-- METRICS OVERVIEW -->
    <details id="overviewMetrics" class="metrics-disclosure" open>
      <summary>Sunucu özeti ve istemci sürümleri</summary>
    <div class="stats-grid">
      <div class="stat-card card-pine">
        <div class="stat-info">
          <h4>Kullanıcılar & Testerlar</h4>
          <div class="stat-number" id="statUsersCount">0</div>
          <div class="stat-sub" id="statUsersSub">0 Aktif · 0 Askıda</div>
        </div>
        <div class="stat-icon stat-icon-pine" title="Kullanıcı Havuzu">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
        </div>
      </div>
      <div class="stat-card card-ochre">
        <div class="stat-info">
          <h4>Hesapta kayıtlı kısıtlar</h4>
          <div class="stat-number" id="statRestrictedCount" style="color: var(--ochre-light);">0</div>
          <div class="stat-sub">Sürüm kuralları öncesindeki hesap sayısı</div>
        </div>
        <div class="stat-icon stat-icon-ochre" title="Kısıtlı Hesaplar">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        </div>
      </div>
      <div class="stat-card card-terracotta">
        <div class="stat-info">
          <h4>Hata & Çökme Raporları</h4>
          <div class="stat-number" id="statErrorsCount" style="color: var(--terracotta);">0</div>
          <div class="stat-sub">Tester exception bildirimleri</div>
        </div>
        <div class="stat-icon stat-icon-terracotta" title="Telemetri İstisnaları">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
        </div>
      </div>
      <div class="stat-card card-glacial">
        <div class="stat-info">
          <h4>Serpent Betikleri</h4>
          <div class="stat-number" id="statScriptsCount" style="color: var(--stream-light);">0</div>
          <div class="stat-sub">Paylaşılan simülasyon modelleri</div>
        </div>
        <div class="stat-icon stat-icon-glacial" title="Kayıtlı Serpent Girdileri">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
        </div>
      </div>
      <div class="stat-card card-sapphire">
        <div class="stat-info">
          <h4>Kayıtlı Cihazlar</h4>
          <div class="stat-number" id="statDevicesCount" style="color: var(--sapphire-deep);">0</div>
          <div class="stat-sub" id="statDevicesSub">Cihaz kotaları yükleniyor…</div>
        </div>
        <div class="stat-icon stat-icon-glacial" title="Cihaz Bağlama ve Lisans Durumu">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="14" height="10" rx="2"/><path d="M7 20h4"/><path d="M9 14v6"/><rect x="18" y="8" width="4" height="12" rx="1"/></svg>
        </div>
      </div>
    </div>

    <!-- VERSION DISTRIBUTION CARD -->
    <div class="card" style="margin-bottom: 18px;">
      <div class="card-header" style="margin-bottom: 0;">
        <div>
          <div class="card-title">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg>
            İstemci Sürüm Dağılımı
          </div>
          <div class="card-subtitle">Testerların son bildirdiği uygulama sürümleri; güncelleme adaptasyonunu tek bakışta gösterir.</div>
        </div>
        <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
          <span class="badge" id="licenseStatusBadge" title="Sunucu lisans imzalama ve cihaz politikası durumu">Lisans: kontrol ediliyor…</span>
          <span class="badge" id="versionSummaryBadge">-</span>
        </div>
      </div>
      <div id="versionBars" style="display: flex; flex-direction: column; gap: 8px; margin-top: 14px;"></div>
    </div>
    </details>

    <!-- USERS TAB -->
    <div id="tab-users">
      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
              Kullanıcılar ve lisanslar
            </div>
            <div class="card-subtitle">Hesap durumunu, kayıtlı cihazları ve imzalı lisans sürelerini inceleyin.</div>
          </div>
          <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
            <div class="search-input-wrap">
              <svg class="search-icon-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
              <input type="text" class="search-input" id="searchUsers" placeholder="Kullanıcı veya rol ara..." oninput="filterUsers()">
            </div>
            <label for="filterUserLicenses" style="font-size: 12px; color: var(--text-muted);">Lisans durumu</label>
            <select id="filterUserLicenses" onchange="filterUsers()">
              <option value="">Tümü</option>
              <option value="active">Geçerli</option>
              <option value="offline_remaining">Çevrimdışı süresi kalmış olabilir</option>
              <option value="expired">Süresi doldu</option>
              <option value="none">Henüz verilmedi</option>
            </select>
            <button class="btn btn-secondary btn-sm" onclick="openReleases()">Sürüme göre panel erişimi</button>
            <button class="btn btn-secondary btn-sm" onclick="openBulkPanels()">Toplu panel kısıtları</button>
            <button class="btn btn-sm" onclick="document.getElementById('newUsername').focus()">Yeni kullanıcı</button>
            <button class="btn btn-secondary btn-sm" onclick="exportUsers('csv')" title="Listelenen kullanıcıları CSV olarak indir">CSV</button>
            <button class="btn btn-secondary btn-sm" onclick="exportUsers('json')" title="Listelenen kullanıcıları JSON olarak indir">JSON</button>
          </div>
        </div>
        <div class="table-container">
          <table>
            <thead>
              <tr>
                <th>Kullanıcı Adı</th>
                <th>İsim</th>
                <th>Rol / Keyword</th>
                <th>Durum</th>
                <th>Son Sürüm</th>
                <th>Cihaz / Lisans</th>
                <th title="Güncel kuralların son bildirilen oturum sürümünde öngördüğü panel kısıtları. İstemci çevrimiçi doğrulamada yeniler.">Sürüme göre panel kısıtı</th>
                <th>Son Görülme</th>
                <th>İşlemler</th>
              </tr>
            </thead>
            <tbody id="usersTableBody">
              <tr><td colspan="9" style="text-align: center; color: var(--text-muted); padding: 20px;">Yükleniyor...</td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <div class="card-header">
          <div>
          <div class="card-title" id="newUserHeading" tabindex="-1">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            Yeni kullanıcı
            </div>
            <div class="card-subtitle">Hesabı ve ilk şifreyi oluşturun. Sunucu ilk masaüstü girişinde cihazı kaydeder ve imzalı lisansı otomatik verir.</div>
          </div>
        </div>
        
        <div class="form-row">
          <input type="text" id="newUsername" placeholder="Kullanıcı Adı (örn: tester_ali)" style="flex:1; min-width: 160px;">
          <div class="password-field">
            <input type="password" id="newPassword" autocomplete="new-password" placeholder="İlk şifre" aria-label="İlk şifre">
            <button class="btn btn-secondary btn-sm" id="newPasswordVisibility" type="button" aria-controls="newPassword" aria-pressed="false" onclick="togglePasswordVisibility(this, document.getElementById('newPassword'))">Göster</button>
          </div>
          <input type="text" id="newDisplayName" placeholder="İsim (örn: Ali Mühendis)" style="flex:1; min-width: 160px;">
          <input type="text" id="newRole" placeholder="Rol / Keyword (örn: tester)" value="tester" style="flex:1; min-width: 140px;">
          <input type="number" id="newExpiryDays" min="0" step="1" placeholder="Süre (gün, boş=limitsiz)" title="Hesap kullanım süresi; boş veya 0 limitsiz" style="flex:1; min-width: 160px;">
          <label style="display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--text-soft);">Kayıtlı cihaz sınırı
            <input type="number" id="newDeviceLimit" min="1" max="100" step="1" value="2" style="width: 76px;" aria-label="Yeni kullanıcının kayıtlı cihaz sınırı">
          </label>
          <button class="btn" onclick="createUser()">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg>
            Kullanıcıyı Kaydet
          </button>
        </div>

        <div style="display: flex; align-items: center; gap: 8px; margin-top: 14px; flex-wrap: wrap;">
          <span style="font-size: 12px; color: var(--text-muted); font-weight: 500;">Hızlı Rol Şablonları:</span>
          <span class="pill-btn" onclick="setRole('tester')">+ Tester</span>
          <span class="pill-btn" onclick="setRole('araştırmacı')">+ Araştırmacı</span>
          <span class="pill-btn" onclick="setRole('öğrenci')">+ Öğrenci</span>
          <span class="pill-btn" onclick="setRole('stajyer')">+ Stajyer</span>
          <span class="pill-btn" onclick="setRole('nükleer-mühendis')">+ Nükleer Mühendis</span>
          <span class="pill-btn" onclick="setRole('proje-ekibi')">+ Proje Ekibi</span>
          <span class="pill-btn" onclick="setRole('misafir')">+ Misafir</span>
          <span class="pill-btn" onclick="setRole('administrator')">+ Yönetici</span>
        </div>
      </div>

      <div class="card" style="border-left: 3px solid var(--sapphire);">
        <div class="card-header">
          <div>
            <div class="card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
              Cihaz, Lisans ve Nabız Politikası
            </div>
            <div class="card-subtitle">Bu değerler sunucu tarafından uygulanır; masaüstü istemcisinde değiştirilemez.</div>
          </div>
          <span class="badge" id="licenseSigningBadge">Lisans imzalama: kontrol ediliyor…</span>
        </div>
        <div id="policyGrid" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px;">
          <div class="policy-item"><strong>Varsayılan cihaz sınırı</strong><span class="policy-value" id="policyDeviceLimit">2</span><span class="policy-note">kayıtlı cihaz / yeni hesap</span></div>
          <div class="policy-item"><strong>Lisans geçerliliği</strong><span class="policy-value" id="policyLicenseDays">30</span><span class="policy-note">gün, otomatik yenilenir</span></div>
          <div class="policy-item"><strong>Nabız aralığı</strong><span class="policy-value" id="policyHeartbeatHours">6</span><span class="policy-note">saat</span></div>
          <div class="policy-item"><strong>Çevrimdışı kullanım</strong><span class="policy-value" style="font-size: 15px;">Lisans bitişine kadar</span><span class="policy-note">çevrimiçi nabızda otomatik yenilenir</span></div>
          <div class="policy-item"><strong>Oturum üst sınırı</strong><span class="policy-value" id="policySessionDays">90</span><span class="policy-note">gün</span></div>
          <div class="policy-item"><strong>Katı cihaz doğrulama</strong><span class="policy-value" id="policyRequireBinding">-</span><span class="policy-note">parmak izsiz giriş reddi</span></div>
        </div>
      </div>
    </div>

    <!-- ERRORS TAB -->
    <div id="tab-errors" style="display: none;">
      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
              Tester Hata ve İstisna Bildirimleri
            </div>
            <div class="card-subtitle">Test esnasında alınan unhandled exception ve çökmeler anlık olarak buraya düşer.</div>
          </div>
          <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
            <div class="search-input-wrap">
              <svg class="search-icon-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
              <input type="text" class="search-input" id="searchErrors" placeholder="Hata türü, dosya veya kullanıcı ara..." oninput="filterErrors()">
            </div>
            <div class="segmented-group">
              <button id="btnStatusOpen" class="btn btn-secondary active" onclick="toggleStatusFilter('open')">Açık Hatalar</button>
              <button id="btnStatusResolved" class="btn btn-secondary" onclick="toggleStatusFilter('resolved')">Çözülenler</button>
              <button id="btnStatusAll" class="btn btn-secondary" onclick="toggleStatusFilter('all')">Tümü</button>
            </div>
            <div class="segmented-group">
              <button id="btnErrorsUnique" class="btn btn-secondary active" onclick="toggleErrorsView(true)">Benzersiz Hatalar</button>
              <button id="btnErrorsAll" class="btn btn-secondary" onclick="toggleErrorsView(false)">Tüm Kayıtlar</button>
            </div>
            <button class="btn btn-secondary btn-sm" onclick="exportErrors('csv')" title="Görünen hata listesini CSV olarak indir">CSV</button>
            <button class="btn btn-secondary btn-sm" onclick="exportErrors('json')" title="Görünen hata listesini JSON olarak indir">JSON</button>
          </div>
        </div>
        <div class="table-container">
          <table>
            <thead>
              <tr>
                <th>Son Görülme</th>
                <th>Durum</th>
                <th>Tekrar</th>
                <th>Hata & Çağrı Konumu</th>
                <th>Hata Mesajı</th>
                <th>Tester(lar)</th>
                <th>Sekme</th>
                <th>Sürüm</th>
                <th>İşlem</th>
              </tr>
            </thead>
            <tbody id="errorsTableBody">
              <tr><td colspan="9" style="text-align: center; color: var(--text-muted); padding: 20px;">Hata kaydı bulunmuyor.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- SCRIPTS TAB -->
    <div id="tab-scripts" style="display: none;">
      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
              Kullanıcıların Çalıştırdığı Serpent Betikleri
            </div>
            <div class="card-subtitle">Kullanıcıların izin verdiği paylaşılan modeller ve girdi betikleri.</div>
          </div>
          <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
            <div class="search-input-wrap">
              <svg class="search-icon-svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
              <input type="text" class="search-input" id="searchScripts" placeholder="Proje veya kullanıcı ara..." oninput="filterScripts()">
            </div>
            <button class="btn btn-secondary btn-sm" onclick="exportScripts('csv')" title="Listelenen betikleri CSV olarak indir">CSV</button>
            <button class="btn btn-secondary btn-sm" onclick="exportScripts('json')" title="Listelenen betikleri JSON olarak indir">JSON</button>
          </div>
        </div>
        <div class="table-container">
          <table>
            <thead>
              <tr>
                <th>Zaman</th>
                <th>Kullanıcı</th>
                <th>Proje Adı</th>
                <th>Boyut</th>
                <th>İşlem</th>
              </tr>
            </thead>
            <tbody id="scriptsTableBody">
              <tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 20px;">Kayıt yok.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- ANNOUNCEMENTS TAB -->
    <div id="tab-announcements" style="display: none;">
      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 11l18-5v12L3 14v-3z"/><path d="M11.6 16.8a3 3 0 1 1-5.8-1.6"/></svg>
              Yeni Duyuru Gönder
            </div>
            <div class="card-subtitle">Mesaj, masaüstü uygulamasının bir sonraki nabzında (yaklaşık 6 saat) veya uygulama yeniden açıldığında kullanıcılara gösterilir.</div>
          </div>
        </div>
        <label class="form-label">Başlık <input id="announcementTitle" maxlength="100" placeholder="Örn. Planlı bakım"></label>
        <label class="form-label" style="margin-top:10px;">Mesaj <textarea id="announcementMessage" rows="4" maxlength="2000" oninput="updateAnnouncementCounter()" placeholder="Duyuru metni"></textarea></label>
        <div id="announcementCounter" class="form-help">0 / 2000</div>
        <div class="form-row" style="margin-top: 12px;">
          <select id="announcementTarget" onchange="onAnnouncementTargetChange()" style="flex: 1; min-width: 190px;">
            <option value="all">Tüm aktif kullanıcılar</option>
            <option value="selected">Seçili kullanıcılar</option>
          </select>
          <select id="announcementExpiry" style="flex: 1; min-width: 170px;">
            <option value="24">24 saat geçerli</option>
            <option value="72">3 gün geçerli</option>
            <option value="168">7 gün geçerli</option>
            <option value="0">Süresiz</option>
          </select>
          <label class="form-label">Yayın zamanı <input id="announcementStarts" type="datetime-local" title="Boş bırakırsanız hemen yayına alınır"></label>
          <button type="button" class="btn btn-secondary" onclick="previewAnnouncement()">Önizleme</button>
          <button class="btn" onclick="createAnnouncement(this)">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
            Duyuruyu Gönder
          </button>
        </div>
        <div id="announcementTargets" style="display: none; margin-top: 14px;">
          <label class="form-label" style="margin-bottom:8px;">Hedef kullanıcıları ara <input type="search" id="announcementSearch" oninput="buildAnnouncementUserPicker()"></label>
          <div class="panel-grid" id="announcementUserPicker"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
              Gönderilmiş Duyurular
            </div>
            <div class="card-subtitle">Görülme sayısı, duyuruyu masaüstünde gören kullanıcı sayısıdır; yayından kaldırılan duyurular yeni oturumlarda gösterilmez.</div>
          </div>
          <div class="toolbar-row">
          <select id="announcementStatusFilter" aria-label="Duyuru durumu" onchange="filterAnnouncements()">
            <option value="">Tüm durumlar</option><option value="live">Yayında</option>
            <option value="scheduled">Planlandı</option><option value="expired">Süresi doldu</option>
            <option value="inactive">Yayından kaldırıldı</option>
          </select>
          <button class="btn btn-secondary btn-sm" onclick="loadAnnouncements()" title="Duyuru listesini yenile">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/></svg>
            Yenile
          </button>
          </div>
        </div>
        <div class="table-container">
          <table>
            <thead>
              <tr>
                <th>Yayın zamanı</th>
                <th>Mesaj</th>
                <th>Hedef</th>
                <th>Görülme</th>
                <th>Bitiş</th>
                <th>Durum</th>
                <th>İşlem</th>
              </tr>
            </thead>
            <tbody id="announcementsTableBody">
              <tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 20px;">Yükleniyor...</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div id="tab-activity" style="display:none;">
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Ekran süreleri</h2>
            <p class="card-subtitle">Gizlilik Tercihleri’nden paylaşımı açan kullanıcıların dört ana ekrandaki yaklaşık kullanım süresi. Eski istemciler veri göndermez.</p>
          </div>
          <label class="form-label">Dönem <select id="activityDays" onchange="loadPanelUsage()">
            <option value="7">Son 7 gün</option><option value="30" selected>Son 30 gün</option>
          </select></label>
        </div>
        <div id="activitySummary" class="activity-summary" aria-live="polite"></div>
        <div class="table-container"><table>
          <thead><tr><th>Kullanıcı</th><th>Model</th><th>Analiz</th><th>Tasarım Geçmişi</th><th>Termal Hidrolik</th><th>Toplam</th></tr></thead>
          <tbody id="activityRows"></tbody>
        </table></div>
      </section>
    </div>
  </div>

  <!-- TOAST CONTAINER -->
  <div id="toastContainer"></div>

  <!-- MODAL: DETAIL (TRACEBACK / SCRIPT) -->
  <div class="modal" id="detailModal">
    <div class="modal-content" style="max-width: 900px; width: 95%;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; flex-wrap: wrap; gap: 10px;">
        <h3 id="modalTitle" style="color: var(--text-main); font-size: 16px; font-weight: 600;">Detay</h3>
        <div style="display: flex; gap: 8px; align-items: center;">
          <button id="btnModalStatus" class="btn btn-sm btn-success" style="display:none;" onclick="toggleCurrentModalErrorStatus()"></button>
          <button class="btn btn-sm btn-secondary" onclick="copyDetailModalContent()">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            Panoya Kopyala
          </button>
          <button class="btn btn-sm btn-danger" onclick="closeModal()">Kapat</button>
        </div>
      </div>
      <pre id="modalBody" style="max-height: 520px; overflow-y: auto; background: var(--bg-input); padding: 14px; border-radius: 8px; border: 1px solid var(--border-stone); font-size: 12px; color: var(--text-soft); font-family: monospace; white-space: pre-wrap; word-break: break-all;"></pre>
    </div>
  </div>

  <!-- MODAL: PANEL RESTRICTIONS -->
  <div class="modal" id="restrictionsModal">
    <div class="modal-content">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
        <div>
          <h3 style="color: var(--text-main); font-size: 16px; font-weight: 600; display: flex; align-items: center; gap: 8px;">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--ochre-light)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            Panel ve Modül Kısıtlamaları
          </h3>
          <p style="color: var(--text-muted); font-size: 13px; margin-top: 3px;">
            Kullanıcı: <strong id="modalRestrictUsername" style="color: var(--pine-light);"></strong>
          </p>
        </div>
        <button class="btn btn-sm btn-danger" onclick="closeRestrictionsModal()">Kapat</button>
      </div>

      <div style="background: var(--ochre-subtle); border: 1px solid var(--ochre-border); border-radius: 10px; padding: 12px 16px; margin: 14px 0; font-size: 13px; color: var(--ochre-light); line-height: 1.45;">
        Hesap kısıtları sonraki çevrimiçi doğrulamada uygulanır. Sürüm kuralı paneli herkese açıyorsa veya kapatıyorsa o kural önceliklidir.
      </div>

      <!-- Quick Preset Buttons -->
      <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 14px;">
        <button class="btn btn-sm btn-secondary" onclick="setPresetRestrictions([])">Tümünü Aç</button>
        <button class="btn btn-sm btn-secondary" onclick="setPresetRestrictions(ALL_PANEL_IDS)">Tümünü Kısıtla</button>
        <button class="btn btn-sm btn-secondary" onclick="setPresetRestrictions(['materials','assembly','geometry','control_rods','detectors','coefficients','simulation','settings','console'])">Salt Okunur (Sadece Sonuç İnceleme)</button>
        <button class="btn btn-sm btn-secondary" onclick="setPresetRestrictions(['settings','console'])">Standart Tester (Ayarlar & Konsol Kilitli)</button>
      </div>

      <div class="panel-grid" id="panelGridContainer">
        <!-- Rendered dynamically -->
      </div>

      <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 18px; border-top: 1px solid var(--border-stone); padding-top: 14px;">
        <button class="btn btn-secondary" onclick="closeRestrictionsModal()">İptal</button>
        <button class="btn" onclick="saveRestrictions()">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg>
          Kısıtlamaları Kaydet
        </button>
      </div>
    </div>
  </div>

  <dialog id="releaseDialog" class="admin-dialog" aria-labelledby="releaseTitle">
    <form onsubmit="event.preventDefault(); saveRelease('save')">
      <div>
        <h2 id="releaseTitle">Sürüme göre panel erişimi</h2>
        <p class="form-help">Bir panel seçin ve masaüstü sürümüne göre kimlerin erişebileceğini belirleyin. Kural tüm hesaplar için geçerlidir.</p>
      </div>
      <fieldset id="releaseFields" disabled>
        <div class="release-grid">
          <label class="form-label">Panel<select id="releasePanel" onchange="editRelease()"></select></label>
          <label class="form-label">Başlangıç sürümü<input id="releaseThreshold" placeholder="Örn. v2.4.85.100" autocomplete="off" maxlength="42" required oninput="previewRelease()"></label>
          <label class="form-label">Önceki sürümler<select id="releaseBefore" onchange="previewRelease()">
            <option value="account">Hesap izinlerini uygula</option><option value="closed">Herkese kapat</option>
          </select></label>
          <label class="form-label">Başlangıç sürümü ve sonrası<select id="releaseAfter" onchange="previewRelease()">
            <option value="public">Herkese aç</option><option value="closed">Herkese kapat</option><option value="account">Hesap izinlerini uygula</option>
          </select></label>
        </div>
        <section class="release-preview" aria-label="Önizleme">
          <strong id="releaseDraft"></strong>
          <p id="releasePreview" aria-live="polite"></p>
          <small id="releaseOverride">Herkese açıldığında bu paneldeki kişisel kısıtlar da kalkar. Kural kaldırılırsa kayıtlı hesap izinleri yeniden uygulanır.</small>
        </section>
        <div class="release-actions">
          <button class="btn btn-danger btn-sm" type="button" id="releaseDelete" onclick="saveRelease('remove')">Kuralı kaldır</button>
          <button class="btn btn-primary btn-sm" id="releaseSave" type="submit">Kuralı kaydet</button>
        </div>
        <strong id="releaseCount"></strong>
        <div id="releaseList"></div>
      </fieldset>
      <details class="form-help"><summary>Kural ne zaman uygulanır?</summary>
        <p>Yeni ayar ilk çevrimiçi girişte veya sonraki lisans doğrulamasında alınır. Güncel istemci son aldığı kuralı çevrimdışıyken de kurulu sürüme göre uygular. Sürüm okunamazsa kurallı panel kapalı kalır. Erişim, geçerli lisans ve panelin gerektirdiği diğer izinlere bağlıdır.</p>
      </details>
      <div id="releaseError" class="filter-error" role="alert"></div>
      <div class="release-actions"><span id="releaseStatus" role="status"></span><button class="btn btn-secondary btn-sm" type="button" id="releaseClose" onclick="document.getElementById('releaseDialog').close()">Kapat</button></div>
    </form>
  </dialog>
  <dialog id="bulkPanelsDialog" class="admin-dialog" aria-labelledby="bulkPanelsTitle">
    <form onsubmit="saveBulkPanel(event)">
      <div><h2 id="bulkPanelsTitle">Toplu panel kısıtları</h2><p class="form-help">Seçili panelin hesap izinlerini değiştirin. Sürüm kuralı paneli herkese açıyorsa veya kapatıyorsa o kural önceliklidir.</p></div>
      <label class="form-label">Panel <select id="bulkPanelChoice" onchange="renderBulkUsers()"></select></label>
      <div class="toolbar-row">
        <input type="search" id="bulkUserSearch" aria-label="Kullanıcıları ara" placeholder="Kullanıcıları ara" oninput="renderBulkUsers()">
        <button class="btn btn-secondary btn-sm" type="button" onclick="selectBulkUsers(true)">Görünenleri seç</button>
        <button class="btn btn-secondary btn-sm" type="button" onclick="selectBulkUsers(false)">Seçimi temizle</button>
      </div>
      <div class="selection-list" id="bulkPanelUsers"></div>
      <div class="form-help" id="bulkSelectionCount" aria-live="polite"></div>
      <div class="filter-error" id="bulkPanelError" role="alert"></div>
      <div class="form-actions">
        <button class="btn btn-secondary" type="button" onclick="document.getElementById('bulkPanelsDialog').close()">Kapat</button>
        <button class="btn btn-secondary" type="submit" value="allow">Kısıtı kaldır</button>
        <button class="btn" type="submit" value="restrict">Kısıtla</button>
      </div>
    </form>
  </dialog>
  <dialog id="announcementPreview" class="admin-dialog" aria-labelledby="announcementPreviewTitle">
    <h2 id="announcementPreviewTitle">Duyuru önizlemesi</h2>
    <p id="announcementPreviewText" class="announcement-preview"></p>
    <div class="form-actions" style="margin-top:14px;"><button type="button" class="btn btn-secondary" onclick="document.getElementById('announcementPreview').close()">Kapat</button></div>
  </dialog>

  <!-- MODAL: USER DEVICES -->
  <div class="modal" id="devicesModal">
    <div class="modal-content" style="max-width: 860px; width: 95%;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; gap: 10px; flex-wrap: wrap;">
        <div>
          <h3 style="color: var(--text-main); font-size: 16px; font-weight: 600; display: flex; align-items: center; gap: 8px;">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--sapphire)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="14" height="10" rx="2"/><path d="M7 20h4"/><path d="M9 14v6"/><rect x="18" y="8" width="4" height="12" rx="1"/></svg>
            Cihaz Bağlama ve Lisans
          </h3>
          <p style="color: var(--text-muted); font-size: 13px; margin-top: 3px;">
            Kullanıcı: <strong id="devicesModalUsername" style="color: var(--pine-light);"></strong>
            <span id="devicesModalCapacity" style="margin-left: 8px;"></span>
          </p>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap;">
          <button class="btn btn-sm btn-danger" id="resetAllDevicesModal" onclick="resetUserDevices(currentDevicesUser)" disabled>Tümünü Sıfırla</button>
          <button class="btn btn-sm btn-secondary" onclick="closeDevicesModal()">Kapat</button>
        </div>
      </div>
      <div style="background: var(--stream-subtle); border: 1px solid var(--stream-border); border-radius: 9px; padding: 10px 12px; margin: 12px 0; font-size: 12px; color: var(--text-soft); line-height: 1.5;">
        Cihaz kotası bu hesaba kaç bilgisayar kaydedilebileceğini gösterir. Cihazı sıfırlamak sunucu oturumlarını kapatır ve kotada yer açar. Cihaz çevrimdışıysa daha önce aldığı imzalı lisans kendi bitişine kadar geçerli kalabilir.
      </div>
      <div class="form-row" style="margin-bottom: 14px;">
        <label for="deviceLimitInput" style="font-size: 13px; color: var(--text-soft);">Bu kullanıcının kayıtlı cihaz sınırı</label>
        <input type="number" id="deviceLimitInput" min="1" max="100" step="1" value="2" disabled style="width: 88px;">
        <button class="btn btn-sm" id="saveDeviceLimitButton" onclick="saveDeviceLimit()" disabled>Sınırı Kaydet</button>
      </div>
      <div class="table-container" style="margin: 0;">
        <table>
          <thead>
            <tr><th>Cihaz</th><th>Parmak İzi</th><th>Platform</th><th>İlk Görülme</th><th>Son Görülme</th><th>Kayıt</th><th>Lisans</th><th>İşlem</th></tr>
          </thead>
          <tbody id="devicesTableBody">
            <tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 20px;">Cihazlar yükleniyor…</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- MODAL: USER DETAIL -->
  <div class="modal" id="userDetailModal">
    <div class="modal-content" style="max-width: 980px; width: 95%;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; flex-wrap: wrap; gap: 10px;">
        <h3 id="userDetailTitle" style="color: var(--text-main); font-size: 16px; font-weight: 600;">Kullanıcı Detayı</h3>
        <div class="toolbar-row">
          <button class="btn btn-sm btn-warning" onclick="resetPass(userDetailUsername)">Şifreyi sıfırla</button>
          <button class="btn btn-sm btn-secondary" onclick="openDevicesModal(userDetailUsername); closeUserDetail()">Cihaz kotasını düzenle</button>
          <button class="btn btn-sm btn-secondary" onclick="closeUserDetail()">Kapat</button>
        </div>
      </div>
      <div id="userDetailSummary" style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px;"></div>
      <p id="userDetailLicenseHelp" style="color: var(--text-soft); font-size: 13px; margin-bottom: 16px;" hidden></p>
      <section id="userDetailUsage" class="activity-summary" aria-label="Son 30 günün ekran süreleri"></section>

      <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin: 12px 0 8px;">
        <div style="font-size: 13px; font-weight: 700; color: var(--text-main);">Bağlı Cihazlar <span id="userDetailDeviceCount" style="color: var(--text-muted); font-weight: 500;"></span></div>
        <button class="btn btn-sm btn-danger" id="resetAllDetailDevices" onclick="resetUserDevices(userDetailUsername)">Tüm Cihazları Sıfırla</button>
      </div>
      <div class="table-container" style="margin: 0 0 16px;">
        <table>
          <thead>
            <tr><th>Cihaz</th><th>Parmak İzi</th><th>Platform</th><th>İlk Görülme</th><th>Son Görülme</th><th>Kayıt</th><th>Lisans</th><th>İşlem</th></tr>
          </thead>
          <tbody id="userDetailDevices"></tbody>
        </table>
      </div>

      <div style="font-size: 13px; font-weight: 700; color: var(--text-main); margin: 12px 0 8px;">Son Oturumlar</div>
      <div class="table-container" style="margin: 0 0 16px;">
        <table>
          <thead>
            <tr><th>Oluşturulma</th><th>Son Nabız</th><th>Sürüm</th><th>Güncel kurala göre kısıt</th><th>Platform</th><th>Oturum Bitişi</th><th>Lisans Bitişi</th><th>Durum</th></tr>
          </thead>
          <tbody id="userDetailSessions"></tbody>
        </table>
      </div>

      <div style="font-size: 13px; font-weight: 700; color: var(--text-main); margin: 12px 0 8px;">Son Hata Raporları</div>
      <div class="table-container" style="margin: 0 0 16px;">
        <table>
          <thead>
            <tr><th>Zaman</th><th>Tür</th><th>Mesaj</th><th>Tekrar</th><th>Durum</th></tr>
          </thead>
          <tbody id="userDetailErrors"></tbody>
        </table>
      </div>

      <div style="font-size: 13px; font-weight: 700; color: var(--text-main); margin: 12px 0 8px;">Son Paylaşılan Betikler</div>
      <div class="table-container" style="margin: 0;">
        <table>
          <thead>
            <tr><th>Zaman</th><th>Proje</th><th>Boyut</th></tr>
          </thead>
          <tbody id="userDetailScripts"></tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    let latestDesktopVersion = '';
    let desktopVersionLookup = null;
    const desktopVersionPattern = /^v[0-9]+(?:\\.[0-9]+){3}$/;

    function loadLatestDesktopVersion() {
      if (desktopVersionLookup) return;
      desktopVersionLookup = fetch('https://api.github.com/repos/bkbariskucuk/fissionfield/releases/latest', {
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        signal: AbortSignal.timeout(8000),
      }).then(response => {
        if (!response.ok) throw new Error('Release lookup failed');
        return response.json();
      }).then(release => {
        const tag = String(release.tag_name || '').trim();
        if (!desktopVersionPattern.test(tag) || release.draft || release.prerelease) {
          throw new Error('Invalid desktop release');
        }
        latestDesktopVersion = tag;
      }).catch(() => {
        latestDesktopVersion = '';
      }).finally(() => {
        desktopVersionLookup = null;
        filterUsers();
        renderVersionDistribution();
      });
    }
    const appStorage = (typeof sessionStorage !== 'undefined') ? sessionStorage : {
      getItem: function() { return null; },
      setItem: function() {},
      removeItem: function() {}
    };
    let adminToken = appStorage.getItem('serpent_admin_token') || '';
    let currentRestrictUser = '';
    let usersCache = [];
    let errorsCache = [];
    let scriptsCache = [];
    let announcementsCache = [];
    let lastUsersRendered = [];
    let lastErrorsRendered = [];
    let lastScriptsRendered = [];
    let systemStatusCache = {};
    let currentDevicesUser = '';
    let devicesRequest = 0;
    let userDetailUsername = '';
    let detailRequest = 0;

    const AVAILABLE_PANELS = [
      { id: 'materials', name: 'Malzeme Editörü', icon: '🧪', desc: 'Malzeme tanımlama kartları, izotop kütüphaneleri ve kompozisyon' },
      { id: 'assembly', name: 'Yakıt Demeti (Assembly)', icon: '📐', desc: 'Pin matrisleri, yakıt çubukları ve demet geometrisi' },
      { id: 'geometry', name: 'Kor (Core) Geometrisi', icon: '🌐', desc: 'Reaktör kor haritası, sınır yüzeyleri ve yerleşim' },
      { id: 'control_rods', name: 'Kontrol Çubukları', icon: '🕹️', desc: 'Kontrol çubuğu grupları, kademeleri ve malzemeleri' },
      { id: 'detectors', name: 'Detektör Ayarları', icon: '📡', desc: 'Hücre/örgü detektör kartları, enerji grupları ve tepkiler' },
      { id: 'coefficients', name: 'Katsayılar (Coefficient)', icon: '📊', desc: 'Sıcaklık ve reaktivite katsayıları hesaplama seçenekleri' },
      { id: 'analysis_outputs', name: 'Analiz & Çıktılar', icon: '📈', desc: 'Etkileşimli sonuç grafikleri, PPF ve tükenme analizleri' },
      { id: 'simulation', name: 'Simülasyon Çalıştırıcı', icon: '🚀', desc: 'Serpent sss2 çalıştırıcı ve simülasyon başlatma butonu' },
      { id: 'settings', name: 'Genel Ayarlar', icon: '⚙️', desc: 'Kütüphane dizinleri, çekirdek/OMP sayıları ve dosya yolları' },
      { id: 'plot', name: 'Görselleştirme / Plot', icon: '🗺️', desc: 'Serpent geometri kesit plot alma paneli' },
      { id: 'console', name: 'Komut Konsolu', icon: '💻', desc: 'Alt komut satırı ve doğrudan terminal paneli' },
      { id: 'thermal_hydraulics', name: 'Termal Hidrolik', icon: '♨', desc: 'Termal hidrolik çalışma alanı' },
      { id: 'surrogate_optimizer', name: 'Optimizasyon Asistanı (AI)', icon: '🧠', desc: 'Dahili surrogate model & pin optimizasyon asistanı' },
    ];
    const ALL_PANEL_IDS = AVAILABLE_PANELS.map(p => p.id);

    function showToast(message, type = 'info') {
      const container = document.getElementById('toastContainer');
      if (!container) return;
      const toast = document.createElement('div');
      toast.className = 'toast';
      if (type === 'error') toast.style.borderColor = 'var(--terracotta)';
      if (type === 'success') toast.style.borderColor = 'var(--pine)';
      toast.textContent = message;
      container.appendChild(toast);
      setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(10px)';
        toast.style.transition = 'all 0.3s ease';
        setTimeout(() => toast.remove(), 300);
      }, 3500);
    }

    function checkAuth() {
      if (adminToken) {
        const savedUser = appStorage.getItem('serpent_admin_username');
        if (savedUser && document.getElementById('adminName')) {
          document.getElementById('adminName').textContent = savedUser;
        }
        loadAll();
        return;
      }
      if (document.getElementById('adminLoginDialog')) return;
      const dialog = document.createElement('dialog');
      dialog.id = 'adminLoginDialog';
      dialog.style.cssText = 'margin:auto;padding:28px;background:var(--bg-surface-elevated);color:var(--text-main);border:1px solid var(--border-stone-hover);border-radius:16px;box-shadow:0 20px 60px rgba(10,58,102,0.35);max-width:380px;width:90%';
      dialog.addEventListener('cancel', event => event.preventDefault());
      const form = document.createElement('form');
      const title = document.createElement('h2');
      title.textContent = 'Fissionfield Yönetici Girişi';
      title.style.cssText = 'font-size:18px;margin-bottom:16px;color:var(--text-main);text-align:center;font-weight:700;letter-spacing:-0.2px;';
      const username = document.createElement('input');
      username.placeholder = 'Kullanıcı adı'; username.autocomplete = 'username'; username.required = true;
      username.style.cssText = 'width:100%;margin-bottom:12px;display:block;';
      const password = document.createElement('input');
      password.type = 'password'; password.placeholder = 'Şifre'; password.autocomplete = 'current-password'; password.required = true;
      password.style.cssText = 'width:100%;margin-bottom:14px;display:block;';
      const error = document.createElement('p'); error.setAttribute('role', 'alert');
      error.style.cssText = 'color:var(--terracotta);font-size:12px;margin-bottom:12px;min-height:16px;text-align:center;';
      const submit = document.createElement('button'); submit.type = 'submit'; submit.className = 'btn'; submit.textContent = 'Giriş Yap';
      submit.style.cssText = 'width:100%;justify-content:center;padding:11px;';
      form.append(title, username, password, error, submit);
      form.addEventListener('submit', event => {
        event.preventDefault(); submit.disabled = true; error.textContent = '';
        fetch('/admin/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({username:username.value, password:password.value})})
        .then(response => response.json().then(data => {
          if (!response.ok || data.status !== 'ok' || !data.token) throw new Error(data.message || 'Giriş başarısız.');
          adminToken = data.token; password.value = '';
          appStorage.setItem('serpent_admin_token', data.token);
          appStorage.setItem('serpent_admin_username', data.username || username.value);
          document.getElementById('adminName').textContent = data.username || username.value;
          dialog.close(); dialog.remove(); loadAll();
          showToast('Hoş geldiniz, ' + (data.username || username.value) + '!', 'success');
        }))
        .catch(err => { error.textContent = err.message || 'Sunucuya bağlanılamadı.'; })
        .finally(() => { submit.disabled = false; });
      });
      dialog.append(form); document.body.append(dialog); dialog.showModal(); username.focus();
    }

    function logoutAdmin() {
      const token = adminToken;
      adminToken = '';
      appStorage.removeItem('serpent_admin_token');
      appStorage.removeItem('serpent_admin_username');
      fetch('/admin/api/logout', {method:'POST', headers:{Authorization:'Bearer ' + token}}).finally(() => location.reload());
    }

    function switchTab(name, ev) {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      if (ev && ev.currentTarget) {
        ev.currentTarget.classList.add('active');
      }
      ['users', 'errors', 'scripts', 'announcements', 'activity'].forEach(t => {
        const el = document.getElementById('tab-' + t);
        if (el) el.style.display = (t === name) ? 'block' : 'none';
      });
      if (name === 'users') loadUsers();
      if (name === 'errors') loadErrors();
      if (name === 'scripts') loadScripts();
      if (name === 'announcements') loadAnnouncements();
      if (name === 'activity') loadPanelUsage();
    }

    function apiCall(endpoint, method='GET', body=null) {
      const opts = {
        method,
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ' + adminToken
        }
      };
      if (body) opts.body = JSON.stringify(body);
      return fetch(endpoint, opts).then(r => {
        if (r.status === 401) { logoutAdmin(); throw new Error("Unauthorized"); }
        return r.json();
      });
    }

    function setRole(roleName) {
      document.getElementById('newRole').value = roleName;
    }

    function textCell(row, value) {
      const cell = document.createElement('td');
      cell.textContent = value == null ? '-' : String(value);
      row.appendChild(cell);
      return cell;
    }

    function actionButton(parent, label, callback, extraClass='') {
      const button = document.createElement('button');
      button.type = 'button'; button.className = 'btn btn-sm ' + extraClass;
      button.textContent = label; button.addEventListener('click', callback);
      parent.appendChild(button);
      return button;
    }

    function updateStats() {
      const totalUsers = usersCache.length;
      const activeUsers = usersCache.filter(u => u.account_status === 'active').length;
      const suspendedUsers = usersCache.filter(u => u.account_status === 'suspended').length;
      const expiredUsers = totalUsers - activeUsers - suspendedUsers;
      const restrictedUsers = usersCache.filter(u => Array.isArray(u.restricted_panels) && u.restricted_panels.length > 0).length;
      
      const elUCount = document.getElementById('statUsersCount');
      if (elUCount) elUCount.textContent = totalUsers;
      const elUSub = document.getElementById('statUsersSub');
      if (elUSub) {
        const verMap = {};
        usersCache.forEach(u => {
          const v = u.client_version || 'Bilinmiyor';
          verMap[v] = (verMap[v] || 0) + 1;
        });
        const vParts = Object.entries(verMap).map(([ver, cnt]) => `${ver}: ${cnt}`);
        const vText = vParts.length ? ' · Sürümler: ' + vParts.join(', ') : '';
        elUSub.textContent = `${activeUsers} Aktif · ${suspendedUsers} Askıda · ${expiredUsers} Hesap süresi doldu${vText}`;
      }
      const elRCount = document.getElementById('statRestrictedCount');
      if (elRCount) elRCount.textContent = restrictedUsers;
      
      const elBUsers = document.getElementById('badgeUsers');
      if (elBUsers) elBUsers.textContent = totalUsers;
      const elBErrors = document.getElementById('badgeErrors');
      if (elBErrors) elBErrors.textContent = errorsCache.length;
      const elBScripts = document.getElementById('badgeScripts');
      if (elBScripts) elBScripts.textContent = scriptsCache.length;
      const elBAnnouncements = document.getElementById('badgeAnnouncements');
      if (elBAnnouncements) elBAnnouncements.textContent = announcementsCache.filter(a => !!a.is_active && !a.is_expired).length;
      
      const elECount = document.getElementById('statErrorsCount');
      if (elECount) elECount.textContent = errorsCache.length;
      const elSCount = document.getElementById('statScriptsCount');
      if (elSCount) elSCount.textContent = scriptsCache.length;

      const totalDevices = usersCache.reduce((sum, u) => sum + (parseInt(u.device_count, 10) || 0), 0);
      const licensedUsers = usersCache.filter(u => !!u.license_active).length;
      const capacity = usersCache.reduce((sum, u) => sum + (parseInt(u.device_limit, 10) || 2), 0);
      const elDCount = document.getElementById('statDevicesCount');
      if (elDCount) elDCount.textContent = totalDevices;
      const elDSub = document.getElementById('statDevicesSub');
      if (elDSub) elDSub.textContent = `${capacity} toplam cihaz kotası · ${licensedUsers} geçerli lisanslı hesap`;
    }

    function loadSystemStatus() {
      apiCall('/admin/api/system/status').then(data => {
        if (data.status !== 'ok') return;
        systemStatusCache = data;
        const signing = !!data.license_signing;
        const badge = document.getElementById('licenseStatusBadge');
        if (badge) {
          badge.textContent = signing
            ? ('Lisans imzalama: AKTİF · ' + (data.license_ttl_days || 30) + ' gün')
            : 'Lisans imzalama: KAPALI (sunucu anahtarı yok)';
          badge.style.background = signing ? 'var(--pine-subtle)' : 'var(--ochre-subtle)';
          badge.style.color = signing ? 'var(--pine-light)' : 'var(--ochre-light)';
          badge.style.borderColor = signing ? 'var(--pine-border)' : 'var(--ochre-border)';
          badge.title = signing
            ? ('Anahtar: ' + (data.license_key_id || '-') + ' · Parmak izi: ' + (data.license_public_key_fingerprint || '-'))
            : 'SERPENT_LICENSE_PRIVATE_KEY ortam değişkeni tanımlı değil. Cihaz bağlama çalışır; çevrimdışı lisans üretilmez.';
        }
        const signingBadge = document.getElementById('licenseSigningBadge');
        if (signingBadge) {
          signingBadge.textContent = signing
            ? ('İmzalama aktif · anahtar ' + (data.license_key_id || '-'))
            : 'İmzalama kapalı · sunucu özel anahtarı yok';
          signingBadge.style.background = signing ? 'var(--pine-subtle)' : 'var(--ochre-subtle)';
          signingBadge.style.color = signing ? 'var(--pine-light)' : 'var(--ochre-light)';
          signingBadge.style.borderColor = signing ? 'var(--pine-border)' : 'var(--ochre-border)';
        }
        const deviceLimit = document.getElementById('policyDeviceLimit');
        if (deviceLimit) deviceLimit.textContent = data.device_limit || 2;
        const licenseDays = document.getElementById('policyLicenseDays');
        if (licenseDays) licenseDays.textContent = data.license_ttl_days || 30;
        const heartbeat = document.getElementById('policyHeartbeatHours');
        if (heartbeat) heartbeat.textContent = data.heartbeat_hours || 6;
        const sessionDays = document.getElementById('policySessionDays');
        if (sessionDays) sessionDays.textContent = data.session_days || 90;
        const requireBinding = document.getElementById('policyRequireBinding');
        if (requireBinding) {
          requireBinding.textContent = data.require_device_binding ? 'Açık' : 'Kapalı';
          requireBinding.style.color = data.require_device_binding ? 'var(--pine-light)' : 'var(--ochre-light)';
        }
      }).catch(() => {
        const badge = document.getElementById('licenseStatusBadge');
        if (badge) badge.textContent = 'Lisans durumu alınamadı';
      });
    }

    function loadUsers() {
      apiCall('/admin/api/users').then(data => {
        usersCache = data.users || [];
        updateStats();
        filterUsers();
        renderVersionDistribution();
      });
    }

    function filterUsers() {
      const query = (document.getElementById('searchUsers').value || '').toLowerCase().trim();
      const license = document.getElementById('filterUserLicenses').value;
      const filtered = usersCache.filter(user =>
        (!license || user.license_status === license) &&
        (!query || [user.username, user.display_name, user.role].some(value => String(value || '').toLowerCase().includes(query))));
      renderUsersTable(filtered);
    }

    function accountState(user) {
      if (user.account_status === 'expired') return 'Hesap süresi doldu';
      return user.is_active ? 'Aktif' : 'Askıda';
    }

    function licensePresentation(record) {
      const states = {
        active: ['Geçerli', 'var(--pine-light)'],
        offline_remaining: ['Çevrimdışı süresi kalmış olabilir', 'var(--ochre-light)'],
        expired: ['Süresi doldu', 'var(--terracotta)'],
        none: ['Henüz verilmedi', 'var(--text-muted)']
      };
      const [label, color] = states[record.license_status] || states.none;
      const expiry = record.license_expires_at ? formatDeviceTime(record.license_expires_at) : '';
      return {label, color, expiry};
    }

    function showLicense(cell, record, showDate) {
      const {label, color, expiry} = licensePresentation(record);
      const status = document.createElement('span');
      status.textContent = label;
      status.style.color = color;
      status.style.fontWeight = '600';
      if (expiry) status.title = 'İmzalı lisans bitişi · ' + expiry;
      cell.appendChild(status);
      if (expiry && showDate) {
        const date = document.createElement('div');
        date.textContent = expiry;
        date.style.color = 'var(--text-muted)';
        cell.appendChild(date);
      }
    }

    function renderUsersTable(list) {
      lastUsersRendered = list;
      const tbody = document.getElementById('usersTableBody');
      tbody.innerHTML = '';
      if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="9" style="text-align:center; padding:24px; color:var(--text-muted);">Kayıtlı kullanıcı bulunamadı.</td></tr>';
        return;
      }
      list.forEach(u => {
        const isActive = !!u.is_active;
        const tr = document.createElement('tr');
        const lastSeenStr = u.last_seen ? new Date(u.last_seen * 1000).toLocaleString('tr-TR') : 'Hiç giriş yapmadı';
        
        textCell(tr, u.username);
        textCell(tr, u.display_name || '-');
        const roleCell = textCell(tr, '');
        actionButton(roleCell, u.role, () => editUserRole(u.username, u.role), 'role-badge');
        const state = textCell(tr, accountState(u));
        state.style.color = isActive && u.account_status !== 'expired' ? 'var(--pine-light)' : 'var(--terracotta)';
        state.style.fontWeight = '600';

        // Son Sürüm (col 5)
        const verCell = textCell(tr, '');
        const verBadge = document.createElement('span');
        verBadge.style.display = 'inline-block';
        verBadge.style.padding = '2px 8px';
        verBadge.style.borderRadius = '99px';
        verBadge.style.fontWeight = '600';
        verBadge.style.fontSize = '11px';
        verBadge.style.fontFamily = 'monospace';
        if (u.client_version) {
          verBadge.textContent = u.client_version;
          const isLatest = latestDesktopVersion === u.client_version;
          const isDesktop = desktopVersionPattern.test(u.client_version);
          if (isLatest) {
            verBadge.style.backgroundColor = 'var(--stream-subtle)';
            verBadge.style.color = 'var(--stream-light)';
            verBadge.style.border = '1px solid var(--stream-border)';
          } else if (latestDesktopVersion && isDesktop) {
            verBadge.style.backgroundColor = 'var(--ochre-subtle)';
            verBadge.style.color = 'var(--ochre-light)';
            verBadge.style.border = '1px solid var(--ochre-border)';
          }
        } else {
          verBadge.textContent = 'Bilinmiyor';
          verBadge.style.color = 'var(--text-muted)';
        }
        verCell.appendChild(verBadge);

        const deviceCell = textCell(tr, '');
        deviceCell.style.whiteSpace = 'nowrap';
        const deviceBadge = document.createElement('span');
        const deviceCount = parseInt(u.device_count, 10) || 0;
        const deviceLimit = parseInt(u.device_limit, 10) || 2;
        deviceBadge.textContent = `${deviceCount}/${deviceLimit} cihaz`;
        deviceBadge.style.cssText = 'display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600;margin-right:5px;';
        if (deviceCount >= deviceLimit) {
          deviceBadge.style.background = 'var(--ochre-subtle)';
          deviceBadge.style.color = 'var(--ochre-light)';
          deviceBadge.style.border = '1px solid var(--ochre-border)';
        } else {
          deviceBadge.style.background = 'var(--pine-subtle)';
          deviceBadge.style.color = 'var(--pine-light)';
          deviceBadge.style.border = '1px solid var(--pine-border)';
        }
        deviceCell.appendChild(deviceBadge);
        showLicense(deviceCell, u, false);
        deviceCell.appendChild(document.createElement('br'));
        actionButton(deviceCell, 'Cihaz ve Lisans', () => openDevicesModal(u.username), 'btn-secondary');

        policyCell(tr, u.panel_policy_preview, u.restricted_panels);
        textCell(tr, lastSeenStr);
        const actions = textCell(tr, ''); actions.style.whiteSpace = 'nowrap';
        actionButton(actions, 'Detay', () => openUserDetail(u.username), 'btn-secondary');
        actionButton(actions, 'Kısıtla', () => openRestrictionsModal(u.username), 'btn-secondary');
        actionButton(actions, isActive ? 'Askıya Al' : 'Aktifleştir', () => toggleUser(u.username, !isActive), isActive ? 'btn-danger' : 'btn-success');
        actionButton(actions, 'Şifre', () => resetPass(u.username), 'btn-warning');
        actionButton(actions, 'Sil', () => deleteUser(u.username), 'btn-danger');
        tbody.appendChild(tr);
      });
    }

    function createUser() {
      const username = document.getElementById('newUsername').value.trim();
      const password = document.getElementById('newPassword').value;
      const display_name = document.getElementById('newDisplayName').value.trim();
      const role = document.getElementById('newRole').value.trim() || 'tester';
      const expiryEl = document.getElementById('newExpiryDays');
      const expires_in_days = expiryEl ? expiryEl.value.trim() : '';
      const device_limit = Number(document.getElementById('newDeviceLimit').value);
      if (!username || !password) return showToast("Kullanıcı adı ve şifre zorunludur!", "error");
      if (password.length < 12) return showToast("İlk şifre en az 12 karakter olmalıdır.", "error");
      if (!Number.isInteger(device_limit) || device_limit < 1 || device_limit > 100) return showToast('Kayıtlı cihaz sınırı 1–100 arasında tam sayı olmalıdır.', 'error');

      apiCall('/admin/api/users/create', 'POST', { username, password, display_name, role, expires_in_days, device_limit }).then(res => {
        if (res.status === 'ok') {
          showToast("Kullanıcı oluşturuldu! Tester hemen giriş yapabilir.", "success");
          document.getElementById('newUsername').value = '';
          document.getElementById('newPassword').value = '';
          setPasswordVisibility(document.getElementById('newPasswordVisibility'), document.getElementById('newPassword'), false);
          document.getElementById('newDisplayName').value = '';
          document.getElementById('newRole').value = 'tester';
          document.getElementById('newDeviceLimit').value = 2;
          if (expiryEl) expiryEl.value = '';
          loadUsers();
        } else {
          showToast("Hata: " + res.message, "error");
        }
      });
    }

    function setPasswordVisibility(button, input, visible) {
      input.type = visible ? 'text' : 'password';
      button.textContent = visible ? 'Gizle' : 'Göster';
      button.setAttribute('aria-pressed', String(visible));
    }

    function togglePasswordVisibility(button, input) {
      setPasswordVisibility(button, input, input.type === 'password');
    }

    const bulkSelectedUsers = new Set();
    const releaseAPI = '/admin/api/panel-releases';
    const rl = suffix => document.getElementById('release' + suffix);
    const releaseLabels = {account:'Hesap izinleri', public:'Herkese açık', closed:'Herkese kapalı'};
    const panelTitle = key => AVAILABLE_PANELS.find(x => x.id === key)?.name || key;
    const panelNames = panels => panels.map(panelTitle).join(', ') || 'Yok';
    function policyCell(tr, preview, account) {
      const count = preview?.restricted.length;
      const cell = textCell(tr, !preview ? 'Belirlenemedi' : count ? count + ' panel kısıtlı' : 'Kısıt yok');
      cell.style.color = !preview ? 'var(--text-muted)' : count ? 'var(--ochre-light)' : 'var(--pine-light)';
      const hint = preview
        ? preview.version + ' için beklenen kısıtlar · ' + panelNames(preview.restricted)
        : 'Bu oturum için geçerli sürüm veya izin bilgisi yok.';
      cell.title = hint + ' · Hesapta kayıtlı kısıtlar · ' + panelNames(account);
      if (preview?.opened.length || (!preview && account.length)) {
        const sub = document.createElement('small');
        sub.style.display = 'block';
        sub.textContent = preview ? 'Sürümle açık · ' + panelNames(preview.opened)
                                  : 'Hesapta ' + account.length + ' kısıt';
        cell.appendChild(sub);
      }
    }
    let panelRules = [], releaseRequest = 0, releaseSaving = false;
    const currentRule = () => panelRules.find(r => r.panel === rl('Panel').value);
    rl('Dialog').addEventListener('cancel', event => { if (releaseSaving) event.preventDefault(); });

    function openReleases() {
      const request = ++releaseRequest;
      rl('Panel').replaceChildren(...AVAILABLE_PANELS.map(p => new Option(p.name, p.id)));
      rl('Panel').value = 'coefficients';
      fillRules([]);
      rl('Fields').disabled = true;
      rl('Status').textContent = 'Yükleniyor…';
      rl('Dialog').showModal();
      return apiCall(releaseAPI).then(result => {
        if (request !== releaseRequest || !rl('Dialog').open) return;
        if (result.status !== 'ok' || !Array.isArray(result.rules)) throw Error('Kurallar yüklenemedi.');
        fillRules(result.rules);
        rl('Fields').disabled = false;
        rl('Panel').focus();
      }).catch(err => {
        if (request === releaseRequest) {
          rl('Status').textContent = '';
          rl('Error').textContent = 'Kurallar yüklenemedi. Pencereyi yeniden açın.';
        }
      });
    }

    function fillRules(rows) {
      panelRules = rows;
      rl('Count').textContent = rows.length ? 'Kayıtlı kurallar (' + rows.length + ')' : 'Henüz kayıtlı kural yok';
      rl('List').replaceChildren(...rows.map(r => {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = panelTitle(r.panel) + ' · ' + r.threshold + ' · ' + releaseLabels[r.before_mode] + ' → ' + releaseLabels[r.after_mode];
        b.title = 'Düzenle · Son düzenleyen ' + r.updated_by;
        b.onclick = () => { rl('Panel').value = r.panel; editRelease(); rl('Threshold').focus(); };
        return b;
      }));
      editRelease();
    }

    function editRelease() {
      const rule = currentRule();
      rl('Threshold').value = rule?.threshold || '';
      rl('Before').value = rule?.before_mode || 'account';
      rl('After').value = rule?.after_mode || 'public';
      rl('Delete').hidden = !rule;
      previewRelease();
    }

    function previewRelease() {
      const version = rl('Threshold').value.trim();
      const valid = /^v?[0-9]{1,9}(?:[.][0-9]{1,9}){3}$/.test(version);
      const before = rl('Before').value, after = rl('After').value;
      rl('Draft').textContent = panelTitle(rl('Panel').value) + ' · Önizleme';
      if (!valid || before === after) {
        rl('Preview').textContent = !valid ? 'Başlangıç sürümünü dört sayı ile girin.' :
          'İki dönem için farklı erişim seçenekleri seçin.';
      } else {
        const cell = (period, mode) => {
          const box = document.createElement('span');
          const label = document.createElement('b');
          label.textContent = releaseLabels[mode];
          box.dataset.state = mode;
          box.append(version + period, label);
          return box;
        };
        rl('Preview').replaceChildren(cell(' öncesi', before), cell(' ve sonrası', after));
      }
      rl('Override').hidden = after !== 'public';
      rl('Save').disabled = !valid || before === after;
      rl('Error').textContent = rl('Status').textContent = '';
    }

    function saveRelease(action) {
      if (rl('Fields').disabled || (action === 'save' && rl('Save').disabled)) return;
      const rule = currentRule();
      if (action === 'remove' && (!rule || !confirm(panelTitle(rule.panel) + ' sürüm kuralı kaldırılsın mı? Tüm sürümlerde kayıtlı hesap izinleri uygulanacak.'))) return;
      const body = {action, panel:rl('Panel').value, threshold:rl('Threshold').value.trim(),
        before_mode:rl('Before').value, after_mode:rl('After').value, revision:rule?.revision || ''};
      rl('Error').textContent = rl('Status').textContent = '';
      rl('Fields').disabled = rl('Close').disabled = releaseSaving = true;
      return apiCall(releaseAPI, 'POST', body).then(result => {
        if (result.status !== 'ok' || !Array.isArray(result.rules)) throw Error(result.message || 'İşlem doğrulanamadı.');
        fillRules(result.rules);
        rl('Status').textContent = action === 'remove' ? 'Kural kaldırıldı.' : 'Kural kaydedildi.';
        loadUsers();
      }).catch(err => { rl('Error').textContent = err.message; })
      .finally(() => { rl('Fields').disabled = rl('Close').disabled = releaseSaving = false; rl('Threshold').focus(); });
    }

    function openBulkPanels() {
      const selector = document.getElementById('bulkPanelChoice');
      selector.replaceChildren(...AVAILABLE_PANELS.map(panel => new Option(panel.name, panel.id)));
      document.getElementById('bulkUserSearch').value = '';
      document.getElementById('bulkPanelError').textContent = '';
      bulkSelectedUsers.clear();
      renderBulkUsers();
      document.getElementById('bulkPanelsDialog').showModal();
    }

    function bulkVisibleUsers() {
      const search = document.getElementById('bulkUserSearch').value.trim().toLocaleLowerCase('tr');
      return usersCache.filter(user => [user.username, user.display_name, user.role].some(
        value => String(value || '').toLocaleLowerCase('tr').includes(search)));
    }

    function renderBulkUsers() {
      const list = document.getElementById('bulkPanelUsers');
      const panel = document.getElementById('bulkPanelChoice').value;
      list.replaceChildren();
      for (const user of bulkVisibleUsers()) {
        const row = document.createElement('label');
        row.className = 'selection-row';
        const label = document.createElement('span');
        const check = document.createElement('input');
        check.type = 'checkbox';
        check.checked = bulkSelectedUsers.has(user.username);
        check.onchange = () => {
          if (check.checked) bulkSelectedUsers.add(user.username);
          else bulkSelectedUsers.delete(user.username);
          updateBulkCount();
        };
        label.append(check, user.display_name && user.display_name !== user.username ? user.display_name + ' · ' + user.username : user.username);
        const status = document.createElement('small');
        status.textContent = (user.restricted_panels || []).includes(panel) ? 'Hesapta kısıtlı' : 'Hesapta izinli';
        row.append(label, status);
        list.append(row);
      }
      if (!list.children.length) list.append('Aramaya uyan kullanıcı yok.');
      updateBulkCount();
    }

    function updateBulkCount() {
      document.getElementById('bulkSelectionCount').textContent = bulkSelectedUsers.size + ' kullanıcı seçildi';
    }

    function selectBulkUsers(select) {
      if (select) bulkVisibleUsers().forEach(user => bulkSelectedUsers.add(user.username));
      else bulkSelectedUsers.clear();
      renderBulkUsers();
    }

    function saveBulkPanel(event) {
      event.preventDefault();
      const error = document.getElementById('bulkPanelError');
      const usernames = Array.from(bulkSelectedUsers);
      if (!usernames.length || usernames.length > 500) {
        error.textContent = 'İşlem başına 1–500 kullanıcı seçin.';
        return;
      }
      const panel = document.getElementById('bulkPanelChoice').value;
      const restricted = event.submitter?.value === 'restrict';
      if (!event.submitter) return;
      const buttons = event.currentTarget.querySelectorAll('button[type="submit"]');
      buttons.forEach(button => { button.disabled = true; });
      error.textContent = '';
      apiCall('/admin/api/users/bulk-panel', 'POST', {panel, usernames, restricted}).then(result => {
        if (result.status !== 'ok') throw Error(result.message || 'Panel ayarları kaydedilemedi.');
        showToast(result.changed + ' kullanıcının panel erişimi güncellendi.', 'success');
        document.getElementById('bulkPanelsDialog').close();
        loadUsers();
      }).catch(reason => {
        error.textContent = reason.message;
      }).finally(() => {
        buttons.forEach(button => { button.disabled = false; });
      });
    }

    function editUserRole(username, currentRole) {
      const newRole = prompt(`'${username}' kullanıcısı için yeni rol / keyword giriniz:`, currentRole);
      if (newRole && newRole.trim() && newRole.trim() !== currentRole) {
        apiCall('/admin/api/users/set-role', 'POST', { username, role: newRole.trim() }).then(res => {
          if (res.status === 'ok') {
            showToast("Rol güncellendi: " + newRole.trim(), "success");
            loadUsers();
          } else {
            showToast("Rol güncellenemedi: " + (res.message || 'Bilinmeyen hata'), "error");
          }
        });
      }
    }

    function openRestrictionsModal(username) {
      currentRestrictUser = username;
      document.getElementById('modalRestrictUsername').innerText = username;
      
      const user = usersCache.find(u => u.username === username);
      const activeRestricted = (user && Array.isArray(user.restricted_panels)) ? user.restricted_panels : [];

      const grid = document.getElementById('panelGridContainer');
      grid.textContent = '';

      AVAILABLE_PANELS.forEach(p => {
        const isChecked = activeRestricted.includes(p.id);
        const card = document.createElement('label');
        card.className = 'panel-card' + (isChecked ? ' active-restricted' : '');

        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.value = p.id;
        cb.checked = isChecked;
        cb.addEventListener('change', function () { onPanelCheckboxChange(cb); });

        const info = document.createElement('div');
        info.className = 'panel-info';

        const titleDiv = document.createElement('div');
        titleDiv.className = 'panel-title';
        const iconSpan = document.createElement('span');
        iconSpan.textContent = p.icon;
        const nameSpan = document.createElement('span');
        nameSpan.textContent = p.name;
        titleDiv.appendChild(iconSpan);
        titleDiv.appendChild(document.createTextNode(' '));
        titleDiv.appendChild(nameSpan);

        const descDiv = document.createElement('div');
        descDiv.className = 'panel-desc';
        descDiv.textContent = p.desc;

        info.appendChild(titleDiv);
        info.appendChild(descDiv);
        card.appendChild(cb);
        card.appendChild(info);
        grid.appendChild(card);
      });

      document.getElementById('restrictionsModal').style.display = 'flex';
    }

    function onPanelCheckboxChange(cb) {
      const card = cb.closest('.panel-card');
      if (cb.checked) {
        card.classList.add('active-restricted');
      } else {
        card.classList.remove('active-restricted');
      }
    }

    function setPresetRestrictions(panelIds) {
      const checkboxes = document.querySelectorAll('#panelGridContainer input[type="checkbox"]');
      checkboxes.forEach(cb => {
        cb.checked = panelIds.includes(cb.value);
        onPanelCheckboxChange(cb);
      });
    }

    function saveRestrictions() {
      if (!currentRestrictUser) return;
      const checkedBoxes = document.querySelectorAll('#panelGridContainer input[type="checkbox"]:checked');
      const selectedPanels = Array.from(checkedBoxes).map(cb => cb.value);

      apiCall('/admin/api/users/set-restrictions', 'POST', {
        username: currentRestrictUser,
        restricted_panels: selectedPanels
      }).then(res => {
        if (res.status === 'ok') {
          closeRestrictionsModal();
          loadUsers();
          showToast(`'${currentRestrictUser}' için ${selectedPanels.length} panel kısıtlandı.`, "success");
        } else {
          showToast("Kısıtlamalar kaydedilemedi: " + (res.message || 'Bilinmeyen hata'), "error");
        }
      });
    }

    function closeRestrictionsModal() {
      document.getElementById('restrictionsModal').style.display = 'none';
      currentRestrictUser = '';
    }

    function toggleUser(username, makeActive) {
      if (!confirm(`'${username}' kullanıcısını ${makeActive ? 'AKTİFLEŞTİRMEK' : 'ASKIYA ALMAK'} istediğinize emin misiniz?`)) return;
      apiCall('/admin/api/users/toggle-status', 'POST', { username, is_active: makeActive }).then(res => {
        showToast(`'${username}' durumu güncellendi.`, "success");
        loadUsers();
      });
    }

    function resetPass(username) {
      if (document.getElementById('adminResetPassDialog')) return;
      const dialog = document.createElement('dialog');
      dialog.id = 'adminResetPassDialog';
      dialog.className = 'admin-dialog';
      dialog.addEventListener('close', () => dialog.remove(), {once:true});
      const form = document.createElement('form');
      const title = document.createElement('h3');
      title.textContent = username + ' · Şifreyi sıfırla';
      title.style.cssText = 'font-size:16px;margin-bottom:12px;color:var(--text-main);text-align:center;font-weight:700;';
      const desc = document.createElement('p');
      desc.textContent = 'Yeni şifre en az 12 karakter olmalı. Sıfırlama mevcut çevrimiçi oturumları kapatır ve kullanıcı yeniden giriş yapar.';
      desc.style.cssText = 'font-size:12px;color:var(--text-muted);margin-bottom:12px;text-align:center;';
      const password = document.createElement('input');
      password.type = 'password'; password.placeholder = 'Yeni şifre (min 12 karakter)'; password.autocomplete = 'new-password'; password.required = true;
      password.setAttribute('aria-label', 'Yeni şifre');
      const field = document.createElement('div');
      field.className = 'password-field';
      const reveal = document.createElement('button');
      reveal.type = 'button';
      reveal.className = 'btn btn-secondary btn-sm';
      setPasswordVisibility(reveal, password, false);
      reveal.onclick = () => togglePasswordVisibility(reveal, password);
      const generate = document.createElement('button');
      generate.type = 'button';
      generate.className = 'btn btn-secondary btn-sm';
      generate.textContent = 'Güçlü şifre üret';
      generate.onclick = () => {
        const random = crypto.getRandomValues(new Uint8Array(18));
        password.value = btoa(String.fromCharCode(...random));
        setPasswordVisibility(reveal, password, true);
        password.focus();
        password.select();
      };
      field.append(password, reveal, generate);
      const error = document.createElement('p'); error.setAttribute('role', 'alert');
      error.style.cssText = 'color:var(--terracotta);font-size:12px;margin-bottom:12px;min-height:16px;text-align:center;';
      const btnGroup = document.createElement('div');
      btnGroup.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;';
      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button'; cancelBtn.className = 'btn'; cancelBtn.textContent = 'İptal';
      cancelBtn.style.cssText = 'background:transparent;border:1px solid var(--border-stone);';
      cancelBtn.onclick = () => { dialog.close(); dialog.remove(); };
      const submit = document.createElement('button');
      submit.type = 'submit'; submit.className = 'btn btn-danger'; submit.textContent = 'Şifreyi sıfırla';
      btnGroup.append(cancelBtn, submit);
      form.append(title, desc, field, error, btnGroup);
      form.addEventListener('submit', event => {
        event.preventDefault();
        const newP = password.value;
        if (!newP || newP.length < 12) {
          error.textContent = 'Şifre en az 12 karakter olmalıdır.';
          return;
        }
        submit.disabled = true; error.textContent = '';
        apiCall('/admin/api/users/reset-password', 'POST', { username, password: newP }).then(res => {
          if (res.status === 'ok') {
            dialog.close(); dialog.remove();
            showToast(`'${username}' şifresi başarıyla yenilendi.`, "success");
            loadUsers();
            if (userDetailUsername === username) openUserDetail(username);
          } else {
            error.textContent = res.message || 'Şifre güncellenemedi.';
          }
        }).catch(err => {
          error.textContent = err.message || 'Bağlantı hatası.';
        }).finally(() => { submit.disabled = false; });
      });
      dialog.append(form); document.body.append(dialog); dialog.showModal(); password.focus();
    }

    function deleteUser(username) {
      if (!confirm(`'${username}' kullanıcısını kalıcı olarak silmek istiyor musunuz?`)) return;
      apiCall('/admin/api/users/delete', 'POST', { username }).then(res => {
        showToast(`'${username}' hesabı silindi.`, "info");
        loadUsers();
      });
    }

    function filterErrors() {
      const query = (document.getElementById('searchErrors').value || '').toLowerCase().trim();
      if (!query) {
        renderErrorsTable(errorsCache);
        return;
      }
      const filtered = errorsCache.filter(e => 
        (e.username && e.username.toLowerCase().includes(query)) ||
        (e.users && e.users.some(u => u.toLowerCase().includes(query))) ||
        (e.exception_type && e.exception_type.toLowerCase().includes(query)) ||
        (e.exception_message && e.exception_message.toLowerCase().includes(query)) ||
        (e.call_site && e.call_site.toLowerCase().includes(query))
      );
      renderErrorsTable(filtered);
    }

    let errorsUniqueMode = true;
    let errorsStatusFilter = 'open';
    let currentModalError = null;

    function toggleStatusFilter(filter) {
      errorsStatusFilter = filter;
      ['open', 'resolved', 'all'].forEach(s => {
        const btn = document.getElementById('btnStatus' + s.charAt(0).toUpperCase() + s.slice(1));
        if (btn) {
          if (s === filter) btn.classList.add('active');
          else btn.classList.remove('active');
        }
      });
      loadErrors();
    }

    function toggleErrorsView(isUnique) {
      errorsUniqueMode = isUnique;
      const btnU = document.getElementById('btnErrorsUnique');
      const btnA = document.getElementById('btnErrorsAll');
      if (btnU && btnA) {
        if (isUnique) {
          btnU.classList.add('active');
          btnA.classList.remove('active');
        } else {
          btnU.classList.remove('active');
          btnA.classList.add('active');
        }
      }
      loadErrors();
    }

    function loadErrors() {
      let url = '/admin/api/errors?unique=' + (errorsUniqueMode ? '1' : '0');
      if (errorsStatusFilter && errorsStatusFilter !== 'all') {
        url += '&status=' + encodeURIComponent(errorsStatusFilter);
      }
      apiCall(url).then(data => {
        errorsCache = data.errors || [];
        updateStats();
        renderErrorsTable(errorsCache);
      });
    }

    function renderErrorsTable(list) {
      lastErrorsRendered = list;
      const tbody = document.getElementById('errorsTableBody');
      tbody.innerHTML = '';
      if (!list || list.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" style="text-align:center; padding:24px; color:var(--text-muted);">Henüz kaydedilmiş hata yok.</td></tr>';
        return;
      }
      list.forEach(e => {
        const tr = document.createElement('tr');
        const timeVal = e.last_seen || e.timestamp;
        const timeStr = timeVal ? new Date(timeVal * 1000).toLocaleString('tr-TR') : '-';
        textCell(tr, timeStr);

        // Status badge
        const statusCell = textCell(tr, '');
        const isResolved = (e.status === 'resolved');
        const statusBadge = document.createElement('span');
        statusBadge.style.display = 'inline-block';
        statusBadge.style.padding = '2px 8px';
        statusBadge.style.borderRadius = '99px';
        statusBadge.style.fontWeight = '600';
        statusBadge.style.fontSize = '11px';
        statusBadge.style.cursor = 'pointer';
        statusBadge.title = isResolved ? 'Tekrar açmak için tıklayın' : 'Çözüldü olarak işaretlemek için tıklayın';
        statusBadge.onclick = (ev) => {
          ev.stopPropagation();
          toggleErrorStatusDirect(e, isResolved ? 'open' : 'resolved');
        };
        if (isResolved) {
          statusBadge.style.backgroundColor = 'var(--pine-subtle)';
          statusBadge.style.color = 'var(--pine-light)';
          statusBadge.style.border = '1px solid var(--pine-border)';
          statusBadge.textContent = '✓ Çözüldü';
        } else {
          statusBadge.style.backgroundColor = 'var(--terracotta-subtle)';
          statusBadge.style.color = 'var(--terracotta)';
          statusBadge.style.border = '1px solid var(--terracotta-border)';
          statusBadge.textContent = '● Açık';
        }
        statusCell.appendChild(statusBadge);

        // Occurrence count badge
        const count = e.occurrence_count || 1;
        const countCell = textCell(tr, '');
        const countBadge = document.createElement('span');
        countBadge.style.display = 'inline-block';
        countBadge.style.padding = '2px 8px';
        countBadge.style.borderRadius = '10px';
        countBadge.style.fontWeight = '800';
        countBadge.style.fontSize = '11px';
        if (count > 5) {
          countBadge.style.backgroundColor = 'var(--terracotta)';
          countBadge.style.color = '#FFFFFF';
        } else if (count > 1) {
          countBadge.style.backgroundColor = '#B45309';
          countBadge.style.color = '#FFFFFF';
        } else {
          countBadge.style.backgroundColor = 'var(--surface-hover)';
          countBadge.style.color = 'var(--text-muted)';
        }
        countBadge.textContent = count + 'x';
        countCell.appendChild(countBadge);

        // Exception type & Call site
        const exCell = document.createElement('td');
        const exTitle = document.createElement('div');
        const isDiag = (e.exception_type === 'UserDiagnosticReport') || (e.extra_context_data && e.extra_context_data.manual_report);
        if (isDiag) {
          exTitle.style.color = 'var(--stream-light)';
          exTitle.style.fontWeight = '700';
          exTitle.textContent = 'Tanı Raporu (Diagnostic)';
        } else {
          exTitle.style.color = 'var(--terracotta)';
          exTitle.style.fontWeight = '700';
          exTitle.textContent = e.exception_type || 'Unknown';
        }
        exCell.appendChild(exTitle);
        if (e.call_site && e.call_site !== '-') {
          const csLabel = document.createElement('div');
          csLabel.style.fontSize = '10px';
          csLabel.style.color = 'var(--text-muted)';
          csLabel.style.fontFamily = 'monospace';
          csLabel.textContent = e.call_site;
          exCell.appendChild(csLabel);
        }
        tr.appendChild(exCell);

        textCell(tr, String(e.exception_message || '').substring(0, 50) + (String(e.exception_message || '').length > 50 ? '...' : ''));

        // Testers
        const usersStr = (e.users && e.users.length > 0) ? e.users.join(', ') : (e.username || '-');
        textCell(tr, usersStr);

        textCell(tr, e.active_tab || '-');
        textCell(tr, e.app_version || '-');
        const actionTd = textCell(tr, '');
        actionTd.style.whiteSpace = 'nowrap';
        actionButton(actionTd, isResolved ? 'Tekrar Aç' : '✓ Çözüldü', () => toggleErrorStatusDirect(e, isResolved ? 'open' : 'resolved'), isResolved ? 'btn-warning' : 'btn-success');
        actionButton(actionTd, 'Detay İncele', () => showTraceback(e), 'btn-secondary');
        tbody.appendChild(tr);
      });
    }

    function toggleErrorStatusDirect(e, targetStatus) {
      if (!e) return;
      const payload = { status: targetStatus };
      if (e.fingerprint) payload.fingerprint = e.fingerprint;
      if (e.id != null) payload.id = e.id;
      apiCall('/admin/api/errors/status', 'POST', payload).then(res => {
        if (res.status === 'ok') {
          e.status = targetStatus;
          showToast(targetStatus === 'resolved' ? "Hata çözüldü olarak işaretlendi!" : "Hata yeniden açık duruma getirildi.", "success");
          loadErrors();
        } else {
          showToast("Durum güncellenemedi: " + (res.message || 'Bilinmeyen hata'), "error");
        }
      }).catch(err => {
        showToast("İstek başarısız: " + (err.message || 'Bağlantı hatası'), "error");
      });
    }

    function toggleCurrentModalErrorStatus() {
      if (!currentModalError) return;
      const newStatus = (currentModalError.status === 'resolved') ? 'open' : 'resolved';
      const payload = { status: newStatus };
      if (currentModalError.fingerprint) payload.fingerprint = currentModalError.fingerprint;
      if (currentModalError.id != null) payload.id = currentModalError.id;
      apiCall('/admin/api/errors/status', 'POST', payload).then(res => {
        if (res.status === 'ok') {
          currentModalError.status = newStatus;
          showToast(newStatus === 'resolved' ? "Hata çözüldü olarak işaretlendi!" : "Hata yeniden açık duruma getirildi.", "success");
          updateModalStatusButton(newStatus);
          showTraceback(currentModalError);
          loadErrors();
        } else {
          showToast("Durum güncellenemedi: " + (res.message || 'Bilinmeyen hata'), "error");
        }
      }).catch(err => {
        showToast("İstek başarısız: " + (err.message || 'Bağlantı hatası'), "error");
      });
    }

    function updateModalStatusButton(st) {
      const btn = document.getElementById('btnModalStatus');
      if (!btn) return;
      btn.style.display = 'inline-flex';
      if (st === 'resolved') {
        btn.className = 'btn btn-sm btn-warning';
        btn.textContent = 'Tekrar Aç';
      } else {
        btn.className = 'btn btn-sm btn-success';
        btn.textContent = '✓ Çözüldü Olarak İşaretle';
      }
    }

    function showTraceback(e) {
      currentModalError = e;
      updateModalStatusButton(e.status || 'open');

      const ctx = e.extra_context_data || {};
      const isDiag = (e.exception_type === 'UserDiagnosticReport') || (ctx && ctx.manual_report);
      document.getElementById('modalTitle').innerText = isDiag
        ? `Tanı Raporu: ${e.username || 'Kullanıcı'} (${e.occurrence_count || 1}x Gönderim)`
        : `Hata Detayı: ${e.exception_type} (${e.occurrence_count || 1}x Tekrar)`;
      const firstStr = e.first_seen ? new Date(e.first_seen * 1000).toLocaleString('tr-TR') : '-';
      const lastStr = new Date((e.last_seen || e.timestamp) * 1000).toLocaleString('tr-TR');
      const usersStr = (e.users && e.users.length > 0) ? e.users.join(', ') : e.username;

      let overview = `=======================================================\n` +
                     (isDiag ? `KULLANICI MANUEL TANI RAPORU & SİSTEM ÖZETİ\n` : `HATA DETAYI & GELİŞTİRİCİ RAPORU\n`) +
                     `=======================================================\n` +
                     `Hata Türü      : ${e.exception_type}\n` +
                     `Hata Mesajı    : ${e.exception_message}\n` +
                     `Çağrı Konumu   : ${e.call_site || '-'}\n` +
                     `Durum          : ${(e.status === 'resolved' ? 'ÇÖZÜLDÜ' : 'AÇIK')}\n` +
                     `Tekrar Sayısı  : ${e.occurrence_count || 1} kez kaydedildi\n` +
                     `İlk Görülme    : ${firstStr}\n` +
                     `Son Görülme    : ${lastStr}\n` +
                     `Etkilenenler   : ${usersStr}\n` +
                     `Sürüm          : ${e.app_version || '-'}\n` +
                     `Platform       : ${e.platform || '-'}\n` +
                     `Aktif Sekme    : ${e.active_tab || '-'}\n\n`;

      if (ctx && Object.keys(ctx).length > 0) {
        const runtime = ctx.runtime_diagnostics || {};
        const memory = runtime.memory_rss_mb ?? ctx.rss_memory_mb;
        const python = e.platform && e.platform.match(/Python ([0-9.]+)/);
        overview +=  `=======================================================\n` +
                     `[SİSTEM VE ÇALIŞMA ZAMANI TANILARI]:\n` +
                     `=======================================================\n` +
                     `RAM (RSS)      : ${memory != null ? memory + ' MB' : '-'}\n` +
                     `Pencere Ortamı : ${runtime.session_type || ctx.window_system || '-'}\n` +
                     `Masaüstü (DE)  : ${runtime.desktop_env || ctx.desktop_env || '-'}\n` +
                     `Ekran          : ${runtime.screen || (ctx.screen_dpi ? ctx.screen_dpi + ' DPI' : '-')}\n` +
                     `Thread Sayısı  : ${runtime.threads_count ?? ctx.thread_count ?? '-'}\n` +
                     `Python Sürümü  : ${ctx.python_version || (python && python[1]) || '-'}\n\n`;

        if (Array.isArray(ctx.breadcrumbs) && ctx.breadcrumbs.length > 0) {
          overview += `=======================================================\n` +
                      `[KULLANICI EYLEM AKIŞI (BREADCRUMBS - SON ${ctx.breadcrumbs.length} EYLEM)]:\n` +
                      `=======================================================\n`;
          ctx.breadcrumbs.forEach(b => {
            const t = b.time_str || (b.timestamp ? new Date(b.timestamp * 1000).toLocaleTimeString('tr-TR') : '--:--:--');
            overview += `[${t}] [${b.category || 'event'}] ${b.message || ''}\n`;
          });
          overview += `\n`;
        }
      }

      overview +=    `=======================================================\n` +
                     `[PYTHON TRACEBACK]:\n` +
                     `=======================================================\n` +
                     `${e.traceback || 'Traceback bulunmuyor'}\n\n` +
                     `=======================================================\n` +
                     `[SON UYGULAMA LOGLARI]:\n` +
                     `=======================================================\n` +
                     `${e.recent_logs || 'Log bulunmuyor'}\n`;

      document.getElementById('modalBody').innerText = overview;
      document.getElementById('detailModal').style.display = 'flex';
    }

    function filterScripts() {
      const query = (document.getElementById('searchScripts').value || '').toLowerCase().trim();
      if (!query) {
        renderScriptsTable(scriptsCache);
        return;
      }
      const filtered = scriptsCache.filter(s => 
        (s.username && s.username.toLowerCase().includes(query)) ||
        (s.project_name && s.project_name.toLowerCase().includes(query))
      );
      renderScriptsTable(filtered);
    }

    function loadScripts() {
      apiCall('/admin/api/scripts').then(data => {
        scriptsCache = data.scripts || [];
        updateStats();
        renderScriptsTable(scriptsCache);
      });
    }

    function renderScriptsTable(list) {
      lastScriptsRendered = list;
      const tbody = document.getElementById('scriptsTableBody');
      tbody.innerHTML = '';
      if (!list || list.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding:24px; color:var(--text-muted);">Kaydedilmiş betik yok.</td></tr>';
        return;
      }
      list.forEach(s => {
        const tr = document.createElement('tr');
        const timeStr = new Date(s.timestamp * 1000).toLocaleString('tr-TR');
        textCell(tr, timeStr);
        textCell(tr, s.username);
        textCell(tr, s.project_name || '-');
        textCell(tr, (s.size / 1024).toFixed(1) + ' KB');
        actionButton(textCell(tr, ''), 'Betiği Gör', () => viewScript(s.id), 'btn-secondary');
        tbody.appendChild(tr);
      });
    }

    function viewScript(id) {
      apiCall('/admin/api/script/' + id).then(data => {
        document.getElementById('modalTitle').innerText = "Serpent Girdi Betiği";
        document.getElementById('modalBody').innerText = data.content;
        document.getElementById('detailModal').style.display = 'flex';
      });
    }

    function copyDetailModalContent() {
      const text = document.getElementById('modalBody').innerText;
      if (!text) return;
      navigator.clipboard.writeText(text).then(() => {
        showToast("Panoya kopyalandı!", "success");
      }).catch(() => {
        showToast("Kopyalanamadı, lütfen metni seçip kopyalayın.", "error");
      });
    }

    function closeModal() {
      document.getElementById('detailModal').style.display = 'none';
      currentModalError = null;
      const btn = document.getElementById('btnModalStatus');
      if (btn) btn.style.display = 'none';
    }

    function loadAll() {
      loadLatestDesktopVersion();
      loadSystemStatus();
      loadUsers();
      loadErrors();
      loadScripts();
      loadAnnouncements();
      if (document.getElementById('tab-activity').style.display !== 'none') loadPanelUsage();
    }

    function renderVersionDistribution() {
      const container = document.getElementById('versionBars');
      if (!container) return;
      while (container.firstChild) container.removeChild(container.firstChild);
      const summary = document.getElementById('versionSummaryBadge');
      let desktopCount = 0;
      const counts = Object.create(null);
      let latestCount = 0;
      usersCache.forEach(u => {
        const v = String(u.client_version || '').trim() || 'Bilinmiyor';
        counts[v] = (counts[v] || 0) + 1;
        if (desktopVersionPattern.test(v)) {
          desktopCount += 1;
          if (v === latestDesktopVersion) latestCount += 1;
        }
      });
      const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
      if (!entries.length) {
        const empty = document.createElement('div');
        empty.style.cssText = 'font-size: 12px; color: var(--text-muted); padding: 4px 0;';
        empty.textContent = 'Henüz istemci sürümü bildirilmedi.';
        container.appendChild(empty);
        if (summary) summary.textContent = latestDesktopVersion
          ? 'Güncel (' + latestDesktopVersion + '): 0 / 0'
          : 'Masaüstü sürümü bildirilmedi';
        return;
      }
      const maxCount = entries[0][1];
      entries.forEach(entry => {
        const version = entry[0];
        const count = entry[1];
        const row = document.createElement('div');
        row.className = 'vbar-row';
        const label = document.createElement('span');
        label.className = 'vbar-label';
        label.textContent = version;
        const track = document.createElement('div');
        track.className = 'vbar-track';
        const fill = document.createElement('div');
        fill.className = 'vbar-fill';
        const isUnknown = !latestDesktopVersion || !desktopVersionPattern.test(version);
        const isLatest = version === latestDesktopVersion;
        fill.style.width = Math.max(6, Math.round((count / maxCount) * 100)) + '%';
        fill.style.background = isUnknown
          ? 'linear-gradient(90deg, #94A3B8, #CBD5E1)'
          : (isLatest ? 'linear-gradient(90deg, #0284C7, #0EA5E9)' : 'linear-gradient(90deg, #B45309, #D97706)');
        track.appendChild(fill);
        const countLabel = document.createElement('span');
        countLabel.className = 'vbar-count';
        countLabel.textContent = count + ' kişi';
        row.appendChild(label); row.appendChild(track); row.appendChild(countLabel);
        container.appendChild(row);
      });
      if (summary) {
        summary.textContent = latestDesktopVersion
          ? 'Güncel (' + latestDesktopVersion + '): ' + latestCount + ' / ' + desktopCount
          : (desktopVersionLookup ? 'Masaüstü sürümü sorgulanıyor…' : 'Son masaüstü sürümü alınamadı');
      }
    }

    function csvEscape(value) {
      const str = (value == null) ? '' : String(value);
      if (str.indexOf('"') >= 0 || str.indexOf(',') >= 0 || str.indexOf('\\n') >= 0) {
        return '"' + str.split('"').join('""') + '"';
      }
      return str;
    }

    function csvRows(header, rows) {
      const lines = [header].concat(rows);
      return lines.map(row => row.map(csvEscape).join(',')).join('\\n');
    }

    function downloadFile(filename, content, mime) {
      const blob = new Blob([content], {type: mime});
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    }

    function exportUsers(format) {
      const list = lastUsersRendered || [];
      if (!list.length) { showToast('Dışa aktarılacak kullanıcı kaydı yok.', 'error'); return; }
      if (format === 'json') {
        downloadFile('serpent-kullanicilar.json', JSON.stringify(list, null, 2), 'application/json');
      } else {
        const rows = list.map(u => [
          u.username || '', u.display_name || '', u.role || '',
          u.account_status === 'expired' ? 'suresi_doldu' : u.is_active ? 'aktif' : 'askida',
          u.client_version || '',
          (u.device_count || 0) + '/' + (u.device_limit || 2),
          u.license_expires_at ? new Date(u.license_expires_at * 1000).toISOString() : '',
          u.license_status || '',
          Array.isArray(u.restricted_panels) ? u.restricted_panels.join('|') : '',
          u.last_seen ? new Date(u.last_seen * 1000).toISOString() : '',
          u.panel_policy_preview?.version || '',
          u.panel_policy_preview?.restricted.join('|') || '',
          u.panel_policy_preview?.opened.join('|') || ''
        ]);
        downloadFile('serpent-kullanicilar.csv', csvRows(['username','display_name','role','durum','son_surum','cihazlar','lisans_bitis','lisans_durumu','panel_kisitlari','son_gorulme','kural_senaryo_surumu','surume_gore_kisitlar','surumle_acilanlar'], rows), 'text/csv;charset=utf-8');
      }
      showToast('Kullanıcı listesi indirildi (' + (format === 'json' ? 'JSON' : 'CSV') + ').', 'success');
    }

    function exportErrors(format) {
      const list = lastErrorsRendered || [];
      if (!list.length) { showToast('Dışa aktarılacak hata kaydı yok.', 'error'); return; }
      if (format === 'json') {
        downloadFile('serpent-hatalar.json', JSON.stringify(list, null, 2), 'application/json');
      } else {
        const rows = list.map(e => {
          const names = (e.users && e.users.length) ? e.users.join('|') : (e.username || '');
          const timeVal = e.last_seen || e.timestamp;
          return [
            timeVal ? new Date(timeVal * 1000).toISOString() : '',
            e.status || 'open',
            e.occurrence_count || 1,
            e.exception_type || '',
            e.call_site || '',
            e.exception_message || '',
            names,
            e.active_tab || '',
            e.app_version || ''
          ];
        });
        downloadFile('serpent-hatalar.csv', csvRows(['zaman','durum','tekrar','tur','cagri_konumu','mesaj','kullanicilar','sekme','surum'], rows), 'text/csv;charset=utf-8');
      }
      showToast('Hata listesi indirildi (' + (format === 'json' ? 'JSON' : 'CSV') + ').', 'success');
    }

    function exportScripts(format) {
      const list = lastScriptsRendered || [];
      if (!list.length) { showToast('Dışa aktarılacak betik kaydı yok.', 'error'); return; }
      if (format === 'json') {
        downloadFile('serpent-betikler.json', JSON.stringify(list, null, 2), 'application/json');
      } else {
        const rows = list.map(s => [
          s.timestamp ? new Date(s.timestamp * 1000).toISOString() : '',
          s.username || '',
          s.project_name || '',
          ((s.size || 0) / 1024).toFixed(1) + ' KB'
        ]);
        downloadFile('serpent-betikler.csv', csvRows(['zaman','kullanici','proje','boyut'], rows), 'text/csv;charset=utf-8');
      }
      showToast('Betik listesi indirildi (' + (format === 'json' ? 'JSON' : 'CSV') + ').', 'success');
    }

    function loadAnnouncements() {
      apiCall('/admin/api/announcements').then(data => {
        announcementsCache = data.announcements || [];
        updateStats();
        filterAnnouncements();
      });
    }

    function renderAnnouncementsTable(list) {
      const tbody = document.getElementById('announcementsTableBody');
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (!list || list.length === 0) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 7;
        td.style.textAlign = 'center';
        td.style.padding = '24px';
        td.style.color = 'var(--text-muted)';
        td.textContent = 'Bu görünümde duyuru yok.';
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      list.forEach(a => {
        const tr = document.createElement('tr');
        textCell(tr, formatDeviceTime(a.starts_at || a.created_at));

        const msgCell = textCell(tr, '');
        const msgDiv = document.createElement('div');
        const fullMsg = String(a.title || a.message || '');
        msgDiv.textContent = fullMsg.length > 60 ? (fullMsg.substring(0, 60) + '...') : fullMsg;
        msgDiv.title = fullMsg;
        msgDiv.style.maxWidth = '340px';
        msgCell.appendChild(msgDiv);

        const targetStr = (a.target_type === 'selected')
          ? ('Seçili: ' + (Array.isArray(a.target_usernames) ? a.target_usernames.join(', ') : ''))
          : 'Tüm kullanıcılar';
        textCell(tr, targetStr);

        textCell(tr, (a.seen_count || 0) + ' / ' + (a.target_count || 0));

        if (a.is_expired) {
          textCell(tr, 'Süresi doldu');
        } else if (a.expires_at) {
          textCell(tr, new Date(a.expires_at * 1000).toLocaleString('tr-TR'));
        } else {
          textCell(tr, 'Süresiz');
        }

        const stCell = textCell(tr, '');
        const stBadge = document.createElement('span');
        stBadge.style.display = 'inline-block';
        stBadge.style.padding = '2px 8px';
        stBadge.style.borderRadius = '99px';
        stBadge.style.fontWeight = '600';
        stBadge.style.fontSize = '11px';
        if (a.is_expired) {
          stBadge.style.backgroundColor = 'var(--surface-hover)';
          stBadge.style.color = 'var(--text-muted)';
          stBadge.textContent = 'Süresi Doldu';
        } else if (announcementState(a) === 'scheduled') {
          stBadge.textContent = 'Planlandı';
          stBadge.style.color = 'var(--ochre-light)';
        } else if (a.is_active) {
          stBadge.style.backgroundColor = 'var(--stream-subtle)';
          stBadge.style.color = 'var(--stream-light)';
          stBadge.style.border = '1px solid var(--stream-border)';
          stBadge.textContent = '● Yayında';
        } else {
          stBadge.style.backgroundColor = 'var(--terracotta-subtle)';
          stBadge.style.color = 'var(--terracotta)';
          stBadge.style.border = '1px solid var(--terracotta-border)';
          stBadge.textContent = 'Yayından Kaldırıldı';
        }
        stCell.appendChild(stBadge);

        const actionTd = textCell(tr, '');
        actionTd.style.whiteSpace = 'nowrap';
        actionButton(actionTd, 'Görüntüle', () => previewAnnouncement(a), 'btn-secondary');
        actionButton(actionTd, 'Taslağa kopyala', () => copyAnnouncement(a), 'btn-secondary');
        if (!a.is_expired) {
          actionButton(actionTd, a.is_active ? (a.is_scheduled ? 'Planı durdur' : 'Yayından kaldır') : 'Yeniden etkinleştir',
            () => toggleAnnouncement(a.id, !a.is_active), a.is_active ? 'btn-danger' : 'btn-success');
        }
        tbody.appendChild(tr);
      });
    }

    function announcementState(item) {
      if (item.is_expired) return 'expired';
      if (!item.is_active) return 'inactive';
      return item.is_scheduled ? 'scheduled' : 'live';
    }

    function filterAnnouncements() {
      const state = document.getElementById('announcementStatusFilter').value;
      renderAnnouncementsTable(announcementsCache.filter(item => !state || announcementState(item) === state));
    }

    function updateAnnouncementCounter() {
      const length = document.getElementById('announcementMessage').value.length;
      document.getElementById('announcementCounter').textContent = length + ' / 2000';
    }

    function previewAnnouncement(item) {
      const title = item ? item.title : document.getElementById('announcementTitle').value.trim();
      const message = item ? item.message : document.getElementById('announcementMessage').value.trim();
      if (!message) return showToast('Önce bir duyuru metni yazın.', 'error');
      document.getElementById('announcementPreviewText').textContent = [title, message].filter(Boolean).join('\\n\\n');
      document.getElementById('announcementPreview').showModal();
    }

    function copyAnnouncement(item) {
      document.getElementById('announcementTitle').value = item.title || '';
      document.getElementById('announcementMessage').value = item.message || '';
      document.getElementById('announcementStarts').value = '';
      document.getElementById('announcementTarget').value = item.target_type;
      document.getElementById('announcementSearch').value = '';
      announcementSelected.clear();
      for (const username of item.target_usernames || []) {
        if (usersCache.some(user => user.username === username && user.account_status === 'active'))
          announcementSelected.add(username);
      }
      onAnnouncementTargetChange();
      updateAnnouncementCounter();
      document.getElementById('announcementTitle').focus();
    }

    const usagePanels = [
      ['model', 'Model'], ['analysis', 'Analiz'], ['design_history', 'Tasarım Geçmişi'],
      ['thermal_hydraulics', 'Termal Hidrolik'], ['surrogate_optimizer', 'Optimizasyon Asistanı']
    ];
    let activityRequest = 0;

    function usageDuration(seconds) {
      if (!seconds) return '—';
      if (seconds < 60) return seconds + ' sn';
      const minutes = Math.floor(seconds / 60);
      return minutes >= 60 ? Math.floor(minutes / 60) + ' sa ' + (minutes % 60) + ' dk' : minutes + ' dk';
    }

    function loadPanelUsage() {
      const request = ++activityRequest;
      const days = document.getElementById('activityDays').value;
      const tbody = document.getElementById('activityRows');
      const summary = document.getElementById('activitySummary');
      summary.replaceChildren('Yükleniyor…');
      tbody.replaceChildren();
      return apiCall('/admin/api/panel-usage?days=' + encodeURIComponent(days)).then(response => {
        if (request !== activityRequest) return;
        if (response.status !== 'ok') throw Error(response.message || 'Ekran süreleri alınamadı.');
        const accounts = new Map();
        for (const row of response.usage || []) {
          if (!accounts.has(row.username)) accounts.set(row.username, new Map());
          accounts.get(row.username).set(row.panel, Number(row.seconds) || 0);
        }
        summary.replaceChildren(detailChip('Paylaşım verisi bulunan hesap', String(accounts.size)));
        for (const [username, counts] of accounts) {
          const tr = document.createElement('tr');
          actionButton(textCell(tr, ''), username, () => openUserDetail(username), 'btn-secondary');
          let total = 0;
          for (const [panel] of usagePanels) {
            const seconds = counts.get(panel) || 0;
            total += seconds;
            textCell(tr, usageDuration(seconds));
          }
          textCell(tr, usageDuration(total));
          tbody.append(tr);
        }
        if (!accounts.size) fillDetailEmptyRow(tbody, 6, 'Bu dönemde paylaşılan ekran süresi yok.');
      }).catch(error => {
        if (request === activityRequest) summary.replaceChildren(error.message || 'Ekran süreleri alınamadı.');
      });
    }

    function toggleAnnouncement(id, isActive) {
      apiCall('/admin/api/announcements/toggle', 'POST', {id: id, is_active: isActive}).then(res => {
        if (res.status === 'ok') {
          showToast(isActive ? 'Duyuru yeniden yayınlandı.' : 'Duyuru yayından kaldırıldı.', 'success');
          loadAnnouncements();
        } else {
          showToast('Duyuru güncellenemedi.', 'error');
        }
      }).catch(err => showToast('İstek başarısız: ' + (err.message || 'Bağlantı hatası'), 'error'));
    }

    function onAnnouncementTargetChange() {
      const targetSel = document.getElementById('announcementTarget');
      const wrap = document.getElementById('announcementTargets');
      if (!targetSel || !wrap) return;
      const isSelected = (targetSel.value === 'selected');
      wrap.style.display = isSelected ? 'block' : 'none';
      if (isSelected) buildAnnouncementUserPicker();
    }

    const announcementSelected = new Set();
    function buildAnnouncementUserPicker() {
      const picker = document.getElementById('announcementUserPicker');
      if (!picker) return;
      while (picker.firstChild) picker.removeChild(picker.firstChild);
      const search = document.getElementById('announcementSearch').value.trim().toLocaleLowerCase('tr');
      const candidates = usersCache.filter(user => user.account_status === 'active' &&
        [user.username, user.display_name].some(value => String(value || '').toLocaleLowerCase('tr').includes(search)));
      if (!candidates.length) {
        const empty = document.createElement('div');
        empty.style.fontSize = '12px';
        empty.style.color = 'var(--text-muted)';
        empty.textContent = 'Aktif kullanıcı bulunmuyor.';
        picker.appendChild(empty);
        return;
      }
      candidates.forEach(u => {
        const card = document.createElement('label');
        card.className = 'panel-card';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.value = u.username || '';
        cb.className = 'announcement-user-check';
        cb.checked = announcementSelected.has(cb.value);
        cb.onchange = () => {
          if (cb.checked) announcementSelected.add(cb.value);
          else announcementSelected.delete(cb.value);
        };
        const span = document.createElement('span');
        span.textContent = (u.display_name || u.username || '') + ' (' + (u.username || '') + ')';
        span.style.fontSize = '12px';
        card.appendChild(cb);
        card.appendChild(span);
        picker.appendChild(card);
      });
    }

    function createAnnouncement(button) {
      const msgEl = document.getElementById('announcementMessage');
      const message = (msgEl.value || '').trim();
      const targetType = document.getElementById('announcementTarget').value;
      const expiry = document.getElementById('announcementExpiry').value;
      const when = document.getElementById('announcementStarts').value;
      const starts = when ? new Date(when).getTime() / 1000 : null;
      if (when && (!Number.isFinite(starts) || starts < Date.now() / 1000 - 60))
        return showToast('İleri bir yayın zamanı seçin.', 'error');
      if (!message) { showToast('Duyuru metni boş olamaz.', 'error'); return; }
      let usernames = [];
      if (targetType === 'selected') {
        usernames = Array.from(announcementSelected).filter(username =>
          usersCache.some(user => user.username === username && user.account_status === 'active'));
        if (!usernames.length) { showToast('En az bir hedef kullanıcı seçin.', 'error'); return; }
      }
      button.disabled = true;
      apiCall('/admin/api/announcements/create', 'POST', {
        title: document.getElementById('announcementTitle').value.trim(),
        message: message,
        target_type: targetType,
        usernames: usernames,
        expires_in_hours: expiry,
        starts_at: starts
      }).then(res => {
        if (res.status === 'ok') {
          showToast(when ? 'Duyuru planlandı.' : 'Duyuru yayınlandı.', 'success');
          document.getElementById('announcementTitle').value = '';
          msgEl.value = '';
          document.getElementById('announcementStarts').value = '';
          announcementSelected.clear();
          buildAnnouncementUserPicker();
          updateAnnouncementCounter();
          loadAnnouncements();
        } else {
          showToast('Duyuru gönderilemedi: ' + (res.message || 'Bilinmeyen hata'), 'error');
        }
      }).catch(err => showToast('İstek başarısız: ' + (err.message || 'Bağlantı hatası'), 'error'))
        .finally(() => { button.disabled = false; });
    }

    function formatDeviceTime(value) {
      return value ? new Date(value * 1000).toLocaleString('tr-TR') : '-';
    }

    function shortFingerprint(value) {
      const fp = String(value || '');
      return fp ? (fp.substring(0, 10) + '…' + fp.substring(fp.length - 6)) : '-';
    }

    function fillDeviceTable(tbody, devices, username) {
      while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
      if (!devices.length) {
        fillDetailEmptyRow(tbody, 8, 'Kayıtlı cihaz yok. Başarılı masaüstü girişinde cihaz kaydedilir.');
        return;
      }
      devices.forEach(d => {
        const tr = document.createElement('tr');
        const labelCell = textCell(tr, d.label || 'Bilinmeyen cihaz');
        labelCell.title = d.last_ip ? ('Son IP: ' + d.last_ip) : '';
        const fpCell = textCell(tr, shortFingerprint(d.fingerprint));
        fpCell.title = d.fingerprint || '';
        fpCell.style.fontFamily = 'monospace';
        fpCell.style.fontSize = '11px';
        textCell(tr, d.platform || '-');
        textCell(tr, formatDeviceTime(d.first_seen));
        textCell(tr, formatDeviceTime(d.last_seen));
        const state = textCell(tr, d.is_revoked ? 'Kaldırıldı' : 'Bağlı');
        state.style.color = d.is_revoked ? 'var(--text-muted)' : 'var(--pine-light)';
        state.style.fontWeight = '600';
        showLicense(textCell(tr, ''), d, true);
        const actions = textCell(tr, '');
        if (!d.is_revoked) {
          actionButton(actions, 'Sıfırla', () => resetUserDevices(username, d.id), 'btn-danger');
        } else {
          actions.textContent = '—';
          actions.style.color = 'var(--text-muted)';
        }
        tbody.appendChild(tr);
      });
    }

    function loadDevicesForUser(username) {
      if (!username) return;
      const request = ++devicesRequest;
      apiCall('/admin/api/users/devices?username=' + encodeURIComponent(username)).then(data => {
        if (request !== devicesRequest || currentDevicesUser !== username) return;
        if (data.status !== 'ok') {
          showToast('Cihaz listesi alınamadı.', 'error');
          return;
        }
        const devices = data.devices || [];
        const modalBody = document.getElementById('devicesTableBody');
        if (modalBody) fillDeviceTable(modalBody, devices, username);
        const label = document.getElementById('devicesModalUsername');
        if (label) label.textContent = username;
        const capacity = document.getElementById('devicesModalCapacity');
        const limitInput = document.getElementById('deviceLimitInput');
        if (limitInput) {
          limitInput.value = data.device_limit;
          limitInput.disabled = false;
        }
        document.getElementById('saveDeviceLimitButton').disabled = false;
        document.getElementById('resetAllDevicesModal').disabled = !(data.device_count > 0);
        if (capacity) {
          capacity.textContent = `(${data.device_count || 0}/${data.device_limit || 2} cihaz)`;
          capacity.style.color = (data.device_count || 0) >= (data.device_limit || 2) ? 'var(--ochre-light)' : 'var(--pine-light)';
          capacity.style.fontWeight = '600';
        }
      }).catch(err => {
        if (request === devicesRequest && currentDevicesUser === username)
          showToast('Cihaz isteği başarısız: ' + (err.message || 'Bağlantı hatası'), 'error');
      });
    }

    function openDevicesModal(username) {
      currentDevicesUser = username;
      document.getElementById('deviceLimitInput').disabled = true;
      document.getElementById('saveDeviceLimitButton').disabled = true;
      document.getElementById('resetAllDevicesModal').disabled = true;
      document.getElementById('devicesModalCapacity').textContent = '';
      const body = document.getElementById('devicesTableBody');
      body.replaceChildren();
      fillDetailEmptyRow(body, 8, 'Cihazlar yükleniyor…');
      const modal = document.getElementById('devicesModal');
      if (modal) modal.style.display = 'flex';
      const label = document.getElementById('devicesModalUsername');
      if (label) label.textContent = username;
      loadDevicesForUser(username);
    }

    function closeDevicesModal() {
      currentDevicesUser = '';
      const modal = document.getElementById('devicesModal');
      if (modal) modal.style.display = 'none';
    }

    function saveDeviceLimit() {
      const username = currentDevicesUser;
      if (!username) return;
      const device_limit = Number(document.getElementById('deviceLimitInput').value);
      if (!Number.isInteger(device_limit) || device_limit < 1 || device_limit > 100) {
        return showToast('Kayıtlı cihaz sınırı 1–100 arasında tam sayı olmalıdır.', 'error');
      }
      const button = document.getElementById('saveDeviceLimitButton');
      button.disabled = true;
      apiCall('/admin/api/users/set-device-limit', 'POST', { username, device_limit }).then(res => {
        showToast(res.message || 'Cihaz sınırı güncellenemedi.', res.status === 'ok' ? 'success' : 'error');
        if (res.status === 'ok') {
          loadUsers();
          if (currentDevicesUser === username) loadDevicesForUser(username);
          if (userDetailUsername === username) openUserDetail(username);
        }
      }).catch(err => showToast('Cihaz sınırı kaydedilemedi: ' + (err.message || 'Bağlantı hatası'), 'error'))
        .finally(() => { if (currentDevicesUser === username) button.disabled = false; });
    }

    function resetUserDevices(username, deviceId = null) {
      if (!username) {
        showToast('Önce bir kullanıcı seçin.', 'error');
        return;
      }
      const scope = deviceId === null ? 'TÜM cihazları ve oturumları' : 'seçili cihazı ve oturumlarını';
      if (!confirm(username + ' için ' + scope + ' sıfırlamak istediğinize emin misiniz?')) return;
      const payload = {username: username};
      if (deviceId !== null) payload.device_id = deviceId;
      apiCall('/admin/api/users/reset-device', 'POST', payload).then(res => {
        if (res.status === 'ok') {
          showToast(res.message || 'Cihaz sıfırlandı.', 'success');
          loadUsers();
          if (currentDevicesUser === username) loadDevicesForUser(username);
          if (userDetailUsername === username) openUserDetail(username);
        } else {
          showToast(res.message || 'Cihaz sıfırlanamadı.', 'error');
        }
      }).catch(err => showToast('İstek başarısız: ' + (err.message || 'Bağlantı hatası'), 'error'));
    }

    function openUserDetail(username) {
      const request = ++detailRequest;
      apiCall('/admin/api/users/detail?username=' + encodeURIComponent(username)).then(data => {
        if (request !== detailRequest) return;
        if (data.status !== 'ok' || !data.detail) {
          showToast('Kullanıcı detayı alınamadı.', 'error');
          return;
        }
        renderUserDetail(data.detail);
      }).catch(err => {
        if (request === detailRequest)
          showToast('İstek başarısız: ' + (err.message || 'Bağlantı hatası'), 'error');
      });
    }

    function detailChip(label, value, colorValue) {
      const chip = document.createElement('span');
      chip.style.display = 'inline-flex';
      chip.style.alignItems = 'center';
      chip.style.gap = '6px';
      chip.style.padding = '6px 10px';
      chip.style.borderRadius = '9px';
      chip.style.background = 'var(--surface-hover)';
      chip.style.border = '1px solid var(--border-stone)';
      chip.style.fontSize = '12px';
      chip.style.color = 'var(--text-muted)';
      chip.textContent = label + ': ';
      const strong = document.createElement('strong');
      strong.style.color = colorValue || 'var(--text-main)';
      strong.textContent = value;
      chip.appendChild(strong);
      return chip;
    }

    function fillDetailEmptyRow(tbody, columns, message) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = columns;
      td.textContent = message;
      td.style.textAlign = 'center';
      td.style.padding = '14px';
      td.style.color = 'var(--text-muted)';
      tr.appendChild(td);
      tbody.appendChild(tr);
    }

    function renderUserDetailDevices(detail) {
      const body = document.getElementById('userDetailDevices');
      if (!body) return;
      const devices = detail.devices || [];
      fillDeviceTable(body, devices, detail.username);
      const countLabel = document.getElementById('userDetailDeviceCount');
      if (countLabel) {
        const limit = detail.device_limit || 2;
        countLabel.textContent = `(${detail.device_count || 0}/${limit})`;
        countLabel.style.color = (detail.device_count || 0) >= limit ? 'var(--ochre-light)' : 'var(--text-muted)';
      }
    }

    function renderUserDetail(detail) {
      userDetailUsername = detail.username || '';
      document.getElementById('userDetailTitle').textContent = 'Kullanıcı Detayı: ' + (detail.username || '');
      const summary = document.getElementById('userDetailSummary');
      while (summary.firstChild) summary.removeChild(summary.firstChild);
      summary.appendChild(detailChip('Rol', detail.role || '-'));
      summary.appendChild(detailChip('Hesap', accountState(detail), detail.account_status === 'active' ? 'var(--pine-light)' : 'var(--terracotta)'));
      summary.appendChild(detailChip('İsim', detail.display_name || '-'));
      summary.appendChild(detailChip('Son Sürüm', detail.client_version || 'Bilinmiyor'));
      summary.appendChild(detailChip('Son Görülme', detail.last_seen ? new Date(detail.last_seen * 1000).toLocaleString('tr-TR') : 'Hiç giriş yapmadı'));
      summary.appendChild(detailChip('Cihazlar', (detail.device_count || 0) + '/' + (detail.device_limit || 2), (detail.device_count || 0) >= (detail.device_limit || 2) ? 'var(--ochre-light)' : 'var(--pine-light)'));
      const license = licensePresentation(detail);
      summary.appendChild(detailChip('Şifre son değişiklik', detail.password_changed_at ? formatDeviceTime(detail.password_changed_at) : 'Kayıt yok'));
      const licensed = detail.license_active ? ` · ${detail.license_device_count || 0} cihaz` : '';
      summary.appendChild(detailChip('Lisans', license.label + licensed, license.color));
      if (detail.last_issued_license_expires_at) {
        summary.appendChild(detailChip('En ileri imzalı lisans bitişi', formatDeviceTime(detail.last_issued_license_expires_at)));
      }
      summary.appendChild(detailChip('Hesap Bitişi', detail.expires_at ? formatDeviceTime(detail.expires_at) : 'Süresiz'));
      const licenseHelp = document.getElementById('userDetailLicenseHelp');
      const messages = [];
      if (detail.account_status === 'suspended') messages.push('Hesap askıda. Yeni masaüstü girişi için hesabı etkinleştirin.');
      if (detail.account_status === 'expired') messages.push('Hesap süresi dolduğu için yeni masaüstü oturumu açılamaz.');
      if (detail.account_status === 'active' && detail.device_count >= detail.device_limit)
        messages.push('Yeni bilgisayar için cihaz kotası dolu. Cihaz ve Lisans ekranında kotayı veya eski kayıtları inceleyin.');
      if (detail.license_status === 'offline_remaining')
        messages.push('Daha önce lisans almış bir cihaz, çevrimdışıysa listelenen imzalı bitişe kadar çalışabilir.');
      if (detail.account_status === 'active' && detail.license_status === 'none')
        messages.push(systemStatusCache?.license_signing === false
          ? 'Sunucu şu anda imzalı lisans üretemiyor.'
          : 'İmzalı lisans, başarılı çevrimiçi masaüstü girişinde otomatik düzenlenir.');
      licenseHelp.textContent = messages.join(' ');
      licenseHelp.hidden = !messages.length;
      document.getElementById('resetAllDetailDevices').disabled = !(detail.device_count > 0);
      const rp = Array.isArray(detail.restricted_panels) ? detail.restricted_panels : [];
      summary.appendChild(detailChip('Hesapta kayıtlı kısıtlar', panelNames(rp)));
      const policy = detail.panel_policy_preview;
      summary.appendChild(detailChip('Sürüme göre beklenen kısıtlar', policy ? panelNames(policy.restricted) : 'Belirlenemedi'));
      if (policy?.opened.length) summary.appendChild(detailChip('Sürümle açık', panelNames(policy.opened), 'var(--pine-light)'));
      renderUserDetailDevices(detail);
      const usage = document.getElementById('userDetailUsage');
      usage.replaceChildren();
      const measured = new Map((detail.panel_usage || []).map(item => [item.panel, Number(item.seconds)]));
      if (measured.size) {
        usage.append(detailChip('Ekran süreleri', 'Son 30 gün'));
        for (const [panel, label] of usagePanels) usage.append(detailChip(label, usageDuration(measured.get(panel))));
      }

      const sessions = detail.sessions || [];
      const sessBody = document.getElementById('userDetailSessions');
      while (sessBody.firstChild) sessBody.removeChild(sessBody.firstChild);
      if (!sessions.length) {
        fillDetailEmptyRow(sessBody, 8, 'Kayıtlı oturum yok.');
      } else {
        sessions.forEach(s => {
          const tr = document.createElement('tr');
          textCell(tr, s.created_at ? new Date(s.created_at * 1000).toLocaleString('tr-TR') : '-');
          textCell(tr, s.last_heartbeat ? new Date(s.last_heartbeat * 1000).toLocaleString('tr-TR') : '-');
          textCell(tr, s.client_version || '-');
          policyCell(tr, s.panel_policy_preview, rp);
          textCell(tr, s.platform || '-');
          textCell(tr, formatDeviceTime(s.session_expires_at));
          textCell(tr, formatDeviceTime(s.license_expires_at));
          const states = {active: 'Geçerli', closed: 'Kapatıldı', expired: 'Süresi doldu', suspended: 'Hesap askıda'};
          const stCell = textCell(tr, states[s.session_status] || '—');
          stCell.style.color = s.session_status === 'active' ? 'var(--pine-light)' : 'var(--text-muted)';
          stCell.style.fontWeight = '600';
          sessBody.appendChild(tr);
        });
      }

      const errors = detail.errors || [];
      const errBody = document.getElementById('userDetailErrors');
      while (errBody.firstChild) errBody.removeChild(errBody.firstChild);
      if (!errors.length) {
        fillDetailEmptyRow(errBody, 5, 'Bu kullanıcıya ait hata kaydı yok.');
      } else {
        errors.forEach(e => {
          const tr = document.createElement('tr');
          const timeVal = e.last_seen || e.timestamp;
          textCell(tr, timeVal ? new Date(timeVal * 1000).toLocaleString('tr-TR') : '-');
          const typeCell = textCell(tr, e.exception_type || '-');
          typeCell.style.color = 'var(--terracotta)';
          typeCell.style.fontWeight = '600';
          const msg = String(e.exception_message || '');
          textCell(tr, msg.length > 48 ? (msg.substring(0, 48) + '...') : msg);
          textCell(tr, (e.occurrence_count || 1) + 'x');
          const stCell = textCell(tr, e.status === 'resolved' ? 'Çözüldü' : 'Açık');
          stCell.style.color = e.status === 'resolved' ? 'var(--pine-light)' : 'var(--terracotta)';
          stCell.style.fontWeight = '600';
          errBody.appendChild(tr);
        });
      }

      const scripts = detail.scripts || [];
      const sBody = document.getElementById('userDetailScripts');
      while (sBody.firstChild) sBody.removeChild(sBody.firstChild);
      if (!scripts.length) {
        fillDetailEmptyRow(sBody, 3, 'Paylaşılan betik yok.');
      } else {
        scripts.forEach(s => {
          const tr = document.createElement('tr');
          textCell(tr, s.timestamp ? new Date(s.timestamp * 1000).toLocaleString('tr-TR') : '-');
          textCell(tr, s.project_name || '-');
          textCell(tr, ((s.size || 0) / 1024).toFixed(1) + ' KB');
          sBody.appendChild(tr);
        });
      }

      document.getElementById('userDetailModal').style.display = 'flex';
    }

    function closeUserDetail() {
      ++detailRequest;
      userDetailUsername = '';
      document.getElementById('userDetailModal').style.display = 'none';
    }

    function initTopoAnimation() {
      const canvas = document.getElementById('topoCanvas');
      if (!canvas || !canvas.getContext) return;
      const ctx = canvas.getContext('2d');
      if (!ctx) return;

      let width = 0, height = 0;
      function resize() {
        if (typeof window === 'undefined') return;
        width = canvas.width = window.innerWidth || 1400;
        height = canvas.height = window.innerHeight || 900;
      }
      if (typeof window !== 'undefined') {
        window.addEventListener('resize', resize);
      }
      resize();

      const reducedMotion = (typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
      const N = 16;
      const steps = 110;

      function renderFrame(time) {
        ctx.clearRect(0, 0, width, height);

        const t = time || 0;
        // Ultra-slow, serene geological undulation speeds
        const t1 = t * 0.00010;
        const t2 = t * 0.00007;
        const t3 = t * 0.00012;

        const isDark = (typeof document !== 'undefined' && document.documentElement && document.documentElement.dataset.theme === 'dark');
        // Hypsometric azure spectrum (non-intersecting contours, theme-aware)
        const levelStyles = isDark ? [
          { color: 'rgba(56, 189, 248, 0.22)', index: true },
          { color: 'rgba(14, 165, 233, 0.14)', index: false },
          { color: 'rgba(125, 211, 252, 0.18)', index: true },
          { color: 'rgba(56, 189, 248, 0.11)', index: false },
        ] : [
          { color: 'rgba(11, 99, 166, 0.20)', index: true },
          { color: 'rgba(2, 132, 199, 0.13)', index: false },
          { color: 'rgba(14, 165, 233, 0.17)', index: true },
          { color: 'rgba(56, 189, 248, 0.12)', index: false },
        ];

        for (let i = 0; i < N; i++) {
          const u = (i + 0.6) / (N + 0.8);
          const levelStyle = levelStyles[i % levelStyles.length];

          ctx.beginPath();
          ctx.lineWidth = levelStyle.index ? 1.35 : 0.85;
          ctx.strokeStyle = levelStyle.color;

          for (let s = 0; s <= steps; s++) {
            const nx = s / steps;
            const x = nx * width;

            // Strictly bounded wave components: sum of |A_m * beta_m| <= 0.28 < 1.0
            // Guarantees du/dy > 0 strictly across all x and t (zero intersections mathematically)
            const w1 = 0.048 * Math.sin(nx * 3.4 + t1 + u * 1.6);
            const w2 = 0.034 * Math.sin(nx * 5.8 - t2 + u * 2.2 + 0.8);
            const w3 = 0.022 * Math.cos(nx * 2.2 + t3 - u * 1.4 + 1.8);
            const ridge = 0.040 * Math.sin(nx * Math.PI) * (1.0 - Math.pow(2 * u - 1, 2)) * Math.sin(t1 * 0.75 + nx * 1.8);

            const delta = w1 + w2 + w3 + ridge;
            const y = height * (u + delta);

            if (s === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          }
          ctx.stroke();
        }

        // Top-right natural peak summit (concentric elevation rings, strictly non-intersecting)
        const sx = width * 0.82;
        const sy = height * 0.22;
        const summitLevels = [18, 38, 64, 96, 134];
        for (let k = 0; k < summitLevels.length; k++) {
          const R = summitLevels[k];
          const isIndex = (k % 2 === 0);
          ctx.beginPath();
          ctx.lineWidth = isIndex ? 1.3 : 0.8;
          ctx.strokeStyle = isIndex ? 'rgba(2, 132, 199, 0.19)' : 'rgba(14, 165, 233, 0.12)';

          const ringSteps = 60;
          for (let s = 0; s <= ringSteps; s++) {
            const theta = (s / ringSteps) * Math.PI * 2;
            const warp = 1.0 + 0.10 * Math.sin(2 * theta + t1 * 1.2) + 0.06 * Math.cos(3 * theta - t2 * 0.9 + 1.0);
            const r = R * warp;
            const px = sx + r * Math.cos(theta);
            const py = sy + r * Math.sin(theta) * 0.85;
            if (s === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
          }
          ctx.closePath();
          ctx.stroke();
        }

        // Spot elevation peak dot
        ctx.beginPath();
        ctx.arc(sx, sy, 2, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(3, 105, 161, 0.50)';
        ctx.fill();

        if (!reducedMotion && typeof requestAnimationFrame === 'function') {
          requestAnimationFrame(renderFrame);
        }
      }

      if (typeof requestAnimationFrame === 'function') {
        requestAnimationFrame(renderFrame);
      }
    }

    function applyTheme(theme) {
      const next = theme === 'dark' ? 'dark' : 'light';
      if (typeof document !== 'undefined' && document.documentElement) {
        document.documentElement.dataset.theme = next;
      }
      const btn = (typeof document !== 'undefined') ? document.getElementById('themeToggleBtn') : null;
      if (btn) {
        btn.textContent = next === 'dark' ? 'Açık Tema' : 'Koyu Tema';
        if (typeof btn.setAttribute === 'function') {
          btn.setAttribute('aria-pressed', next === 'dark' ? 'true' : 'false');
        }
      }
    }

    function toggleTheme() {
      const current = (typeof document !== 'undefined' && document.documentElement)
        ? document.documentElement.dataset.theme
        : 'light';
      const next = current === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      try {
        appStorage.setItem('serpent_admin_theme', next);
      } catch (_err) {}
    }

    try {
      const savedTheme = appStorage.getItem('serpent_admin_theme');
      applyTheme(savedTheme === 'dark' ? 'dark' : 'light');
    } catch (_err) {
      applyTheme('light');
    }

    initTopoAnimation();
    checkAuth();
  </script>
</body>
</html>
"""


def run_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, db_path: str = DB_PATH) -> http.server.HTTPServer:
    database_url = os.environ.get('SERPENT_DATABASE_URL', '').strip()
    validate_storage_configuration(db_path, database_url)
    db = Database(db_path, database_url=database_url)
    # Every listening server owns its authority. Starting another instance must
    # never replace the database used by an already-running server's handlers.
    handler = type('BoundControlPlaneHandler', (ControlPlaneHandler,), {'db':db})
    server = BoundedHTTPServer((host, port), handler)
    logger.info("Fissionfield Control Plane running on http://%s:%d (Admin UI: /admin)", host, port)
    return server


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    parser = argparse.ArgumentParser(description="Fissionfield Control Plane & Telemetry Server")
    parser.add_argument("port_positional", nargs="?", type=int, default=None, help="Port number (e.g. 8080)")
    parser.add_argument("--port", "-p", type=int, default=DEFAULT_PORT, help="Port number (default: 8080)")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Host to bind (default: 0.0.0.0)")
    parser.add_argument("--db", default=DB_PATH, help="Path to sqlite database file")
    args = parser.parse_args()

    port = args.port_positional if args.port_positional is not None else args.port
    host = args.host
    db_file = args.db

    server = run_server(host, port, db_file)
    print(f"==================================================================", flush=True)
    print(f"⚛️  Fissionfield Control Plane Server Started", flush=True)
    print(f"👉  Admin Web Panel: http://localhost:{port}/admin", flush=True)
    print("Admin credentials are supplied by environment configuration.", flush=True)
    print("👉  Storage        : " + ('persistent PostgreSQL' if server.RequestHandlerClass.db._backend.postgres else 'SQLite'), flush=True)
    print(f"==================================================================", flush=True)
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...", flush=True)
        server.shutdown()
