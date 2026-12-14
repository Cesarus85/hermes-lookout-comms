"""Isolated SQLite storage for hermes-lookout-comms.

All persistent data lives strictly under ``<HERMES_HOME>/plugin-data/hermes-lookout-comms/``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import sqlite3
import threading
import time
from typing import Any, Optional, Sequence

PLUGIN_STORAGE_NAME = "hermes-lookout-comms"
DB_FILENAME = "comms.db"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    reason TEXT NOT NULL,
    suggested_action TEXT NOT NULL,
    emitted INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    source_key TEXT NOT NULL DEFAULT '',
    expires_at INTEGER,
    resolved_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_comms_findings_time
    ON findings (created_at);
CREATE TABLE IF NOT EXISTS triage_cache (
    cache_key TEXT PRIMARY KEY,
    actionable INTEGER NOT NULL,
    priority TEXT NOT NULL DEFAULT 'normal',
    reason TEXT NOT NULL DEFAULT '',
    suggested_action TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_comms_triage_cache_time
    ON triage_cache (created_at);
CREATE TABLE IF NOT EXISTS source_health (
    source_name TEXT PRIMARY KEY,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    first_failed_at INTEGER,
    last_failed_at INTEGER,
    last_ok_at INTEGER,
    alert_fingerprint TEXT NOT NULL DEFAULT '',
    alerted_at INTEGER
);
CREATE TABLE IF NOT EXISTS watch_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern TEXT NOT NULL,
    pattern_norm TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    matched_count INTEGER NOT NULL DEFAULT 0,
    last_matched_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_comms_watch_expires
    ON watch_items (expires_at);
"""


def _chmod_safe(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def resolve_default_data_dir() -> Path:
    try:
        from plugins.plugin_storage import plugin_data_dir
        path = plugin_data_dir(PLUGIN_STORAGE_NAME)
    except Exception:
        hermes_home = Path(os.environ.get("HERMES_HOME", "~/.hermes")).expanduser()
        path = hermes_home / "plugin-data" / PLUGIN_STORAGE_NAME
        path.mkdir(parents=True, exist_ok=True)
    _chmod_safe(path, 0o700)
    return path


class CommsStore:
    """Thread-safe, profile-isolated SQLite dedup store for hermes-lookout-comms."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self._explicit_dir = Path(data_dir) if data_dir is not None else None
        self._lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None
        self._active_dir: Optional[Path] = None

    @property
    def data_dir(self) -> Path:
        if self._explicit_dir is not None:
            self._explicit_dir.mkdir(parents=True, exist_ok=True)
            _chmod_safe(self._explicit_dir, 0o700)
            return self._explicit_dir
        return resolve_default_data_dir()

    @property
    def db_path(self) -> Path:
        return self.data_dir / DB_FILENAME

    def _connect(self) -> sqlite3.Connection:
        with self._lock:
            target_dir = self.data_dir
            if self._conn is not None and self._active_dir == target_dir:
                return self._conn
            self.close()
            db_file = target_dir / DB_FILENAME
            conn: Optional[sqlite3.Connection] = None
            if self._explicit_dir is None:
                try:
                    from plugins.plugin_storage import plugin_db
                    conn = plugin_db(PLUGIN_STORAGE_NAME, DB_FILENAME)
                except Exception:
                    conn = None
            if conn is None:
                conn = sqlite3.connect(
                    str(db_file),
                    timeout=5.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=NORMAL")
                    conn.execute("PRAGMA busy_timeout=5000")
                except sqlite3.DatabaseError:
                    pass
            else:
                conn.isolation_level = None
            conn.row_factory = sqlite3.Row
            conn.executescript(_SCHEMA_SQL)
            # Forward-compatible additive migrations for existing v0.1/v0.2 databases
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
            if "source_key" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN source_key TEXT NOT NULL DEFAULT ''")
            if "expires_at" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN expires_at INTEGER")
            if "resolved_at" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN resolved_at INTEGER")
            _chmod_safe(db_file, 0o600)
            self._conn = conn
            self._active_dir = target_dir
            return conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
                self._active_dir = None

    def purge_data_dir(self) -> bool:
        with self._lock:
            target_dir = self._explicit_dir or self._active_dir
            if target_dir is None:
                try:
                    from hermes_constants import get_hermes_home
                    target_dir = get_hermes_home() / "plugin-data" / PLUGIN_STORAGE_NAME
                except Exception:
                    target_dir = Path(os.environ.get("HERMES_HOME", "~/.hermes")).expanduser() / "plugin-data" / PLUGIN_STORAGE_NAME
            self.close()
            if target_dir.exists():
                shutil.rmtree(target_dir, ignore_errors=False)
                return True
            return False

    def record_if_new(
        self,
        *,
        fingerprint: str,
        source: str,
        title: str,
        reason: str,
        suggested_action: str,
        emitted: bool,
        source_key: str = "",
        expires_at: Optional[int] = None,
        now_ts: Optional[int] = None,
    ) -> Optional[int]:
        now = int(time.time() if now_ts is None else now_ts)
        fp = str(fingerprint or "").strip()[:64]
        if not fp:
            return None
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT id FROM findings WHERE fingerprint = ?",
                    (fp,),
                ).fetchone()
                if existing is not None:
                    conn.execute("ROLLBACK")
                    return None
                cur = conn.execute(
                    """
                    INSERT INTO findings
                        (fingerprint, source, title, reason, suggested_action, emitted, created_at, source_key, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fp,
                        source[:32],
                        title[:180],
                        reason[:280],
                        suggested_action[:280],
                        1 if emitted else 0,
                        now,
                        str(source_key or "")[:120],
                        int(expires_at) if expires_at is not None else None,
                    ),
                )
                conn.execute("COMMIT")
                return int(cur.lastrowid)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_emitted(self, finding_id: int) -> bool:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "UPDATE findings SET emitted = 1 WHERE id = ? AND emitted = 0",
                    (int(finding_id),),
                )
                conn.execute("COMMIT")
                return int(cur.rowcount) > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def delete_finding(self, finding_id: int) -> bool:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "DELETE FROM findings WHERE id = ?",
                    (int(finding_id),),
                )
                conn.execute("COMMIT")
                return int(cur.rowcount) > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_unresolved_emitted_findings(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                """
                SELECT * FROM findings
                WHERE emitted = 1 AND resolved_at IS NULL
                ORDER BY id ASC
                LIMIT ?
                """,
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_resolved(self, finding_ids: Sequence[int], *, now_ts: Optional[int] = None) -> int:
        ids = sorted({int(fid) for fid in finding_ids})
        if not ids:
            return 0
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                placeholders = ",".join("?" for _ in ids)
                cur = conn.execute(
                    f"UPDATE findings SET resolved_at = ? WHERE resolved_at IS NULL AND id IN ({placeholders})",
                    [now, *ids],
                )
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_resolved_by_fingerprints(self, fingerprints: Sequence[str], *, now_ts: Optional[int] = None) -> int:
        fps = sorted({str(fp or "").strip()[:64] for fp in fingerprints if str(fp or "").strip()})
        if not fps:
            return 0
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                placeholders = ",".join("?" for _ in fps)
                cur = conn.execute(
                    f"UPDATE findings SET resolved_at = ? WHERE resolved_at IS NULL AND fingerprint IN ({placeholders})",
                    [now, *fps],
                )
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_findings(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT * FROM findings ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def clear_findings(self) -> int:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute("DELETE FROM findings")
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def count_findings(self) -> int:
        with self._lock:
            conn = self._connect()
            return int(conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0])

    # ── Stage 2 AI header triage cache ────────────────────────────────────

    def get_triage_cache(self, cache_key: str) -> Optional[dict[str, Any]]:
        key = str(cache_key or "").strip()[:64]
        if not key:
            return None
        with self._lock:
            conn = self._connect()
            row = conn.execute(
                "SELECT * FROM triage_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            return dict(row) if row is not None else None

    def put_triage_cache(
        self,
        cache_key: str,
        *,
        actionable: bool,
        priority: str = "normal",
        reason: str = "",
        suggested_action: str = "",
        model: str = "",
        now_ts: Optional[int] = None,
    ) -> None:
        key = str(cache_key or "").strip()[:64]
        if not key:
            return
        now = int(time.time() if now_ts is None else now_ts)
        prio = "high" if str(priority or "").strip().lower() == "high" else "normal"
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO triage_cache
                        (cache_key, actionable, priority, reason, suggested_action, model, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        1 if actionable else 0,
                        prio,
                        str(reason or "")[:200],
                        str(suggested_action or "")[:200],
                        str(model or "")[:80],
                        now,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def prune_triage_cache(self, max_age_days: int = 30, *, now_ts: Optional[int] = None) -> int:
        now = int(time.time() if now_ts is None else now_ts)
        cutoff = now - max(1, int(max_age_days)) * 86400
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute("DELETE FROM triage_cache WHERE created_at < ?", (cutoff,))
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def clear_triage_cache(self) -> int:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute("DELETE FROM triage_cache")
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def count_triage_cache(self) -> int:
        with self._lock:
            conn = self._connect()
            return int(conn.execute("SELECT COUNT(*) FROM triage_cache").fetchone()[0])

    # ── Per-source degraded health tracking (v1.1) ────────────────────────

    def get_source_health(self, source_name: str) -> Optional[dict[str, Any]]:
        key = str(source_name or "").strip().lower()[:64]
        if not key:
            return None
        with self._lock:
            conn = self._connect()
            row = conn.execute(
                "SELECT * FROM source_health WHERE source_name = ?",
                (key,),
            ).fetchone()
            return dict(row) if row is not None else None

    def record_source_failure(
        self,
        source_name: str,
        error: str,
        *,
        now_ts: Optional[int] = None,
    ) -> dict[str, Any]:
        """Increment consecutive failure count for *source_name* and return updated row."""
        key = str(source_name or "").strip().lower()[:64]
        now = int(time.time() if now_ts is None else now_ts)
        err = str(error or "unknown error").strip()[:280]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                prev = conn.execute(
                    "SELECT * FROM source_health WHERE source_name = ?",
                    (key,),
                ).fetchone()
                if prev is None:
                    failures = 1
                    first_failed = now
                    last_ok = None
                    alert_fp = ""
                    alerted_at = None
                else:
                    prev_fail = int(prev["consecutive_failures"] or 0)
                    failures = prev_fail + 1
                    first_failed = int(prev["first_failed_at"]) if (prev_fail > 0 and prev["first_failed_at"]) else now
                    last_ok = prev["last_ok_at"]
                    alert_fp = str(prev["alert_fingerprint"] or "") if prev_fail > 0 else ""
                    alerted_at = prev["alerted_at"] if prev_fail > 0 else None
                conn.execute(
                    """
                    INSERT OR REPLACE INTO source_health
                        (source_name, consecutive_failures, last_error, first_failed_at,
                         last_failed_at, last_ok_at, alert_fingerprint, alerted_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (key, failures, err, first_failed, now, last_ok, alert_fp, alerted_at),
                )
                row = conn.execute(
                    "SELECT * FROM source_health WHERE source_name = ?",
                    (key,),
                ).fetchone()
                conn.execute("COMMIT")
                return dict(row) if row is not None else {}
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_source_alerted(
        self,
        source_name: str,
        *,
        alert_fingerprint: str,
        now_ts: Optional[int] = None,
    ) -> None:
        key = str(source_name or "").strip().lower()[:64]
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    UPDATE source_health
                    SET alert_fingerprint = ?, alerted_at = ?
                    WHERE source_name = ?
                    """,
                    (str(alert_fingerprint or "")[:64], now, key),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def record_source_ok(
        self,
        source_name: str,
        *,
        now_ts: Optional[int] = None,
    ) -> Optional[str]:
        """Reset failure streak on clean scan; return previous alert_fingerprint if one was active."""
        key = str(source_name or "").strip().lower()[:64]
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                prev = conn.execute(
                    "SELECT alert_fingerprint FROM source_health WHERE source_name = ?",
                    (key,),
                ).fetchone()
                prev_alert_fp = str(prev["alert_fingerprint"] or "").strip() if prev is not None else ""
                conn.execute(
                    """
                    INSERT OR REPLACE INTO source_health
                        (source_name, consecutive_failures, last_error, first_failed_at,
                         last_failed_at, last_ok_at, alert_fingerprint, alerted_at)
                    VALUES (?, 0, '', NULL, NULL, ?, '', NULL)
                    """,
                    (key, now),
                )
                conn.execute("COMMIT")
                return prev_alert_fp or None
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_source_health(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT * FROM source_health ORDER BY source_name ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def clear_source_health(self) -> int:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute("DELETE FROM source_health")
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    # ── User watch items ("tell me when X arrives", 0 tokens) ─────────────

    @staticmethod
    def _normalize_watch_pattern(pattern: str) -> str:
        return " ".join(str(pattern or "").strip().lower().split())[:180]

    def add_watch_item(
        self,
        pattern: str,
        *,
        label: str = "",
        expire_days: int = 30,
        now_ts: Optional[int] = None,
    ) -> tuple[int, bool]:
        """Add or refresh a read-only mail watch item. Returns ``(watch_id, created)``."""
        clean = " ".join(str(pattern or "").strip().split())[:180]
        norm = self._normalize_watch_pattern(clean)
        if not norm:
            raise ValueError("Watch pattern must not be empty.")
        clean_label = " ".join(str(label or "").strip().split())[:120]
        now = int(time.time() if now_ts is None else now_ts)
        days = max(0, min(int(expire_days), 365))
        expires_at = (now + days * 86400) if days > 0 else None
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT id FROM watch_items WHERE pattern_norm = ?",
                    (norm,),
                ).fetchone()
                if existing is not None:
                    wid = int(existing["id"])
                    conn.execute(
                        "UPDATE watch_items SET pattern = ?, label = ?, expires_at = ? WHERE id = ?",
                        (clean, clean_label, expires_at, wid),
                    )
                    conn.execute("COMMIT")
                    return wid, False
                cur = conn.execute(
                    """
                    INSERT INTO watch_items (pattern, pattern_norm, label, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (clean, norm, clean_label, now, expires_at),
                )
                conn.execute("COMMIT")
                return int(cur.lastrowid), True
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_watch_items(
        self,
        *,
        include_expired: bool = False,
        now_ts: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            if include_expired:
                rows = conn.execute(
                    "SELECT * FROM watch_items ORDER BY id ASC LIMIT 100"
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM watch_items
                    WHERE expires_at IS NULL OR expires_at > ?
                    ORDER BY id ASC
                    LIMIT 100
                    """,
                    (now,),
                ).fetchall()
            return [dict(r) for r in rows]

    def count_watch_items(self, *, now_ts: Optional[int] = None) -> int:
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM watch_items WHERE expires_at IS NULL OR expires_at > ?",
                    (now,),
                ).fetchone()[0]
            )

    def remove_watch_item(self, identifier: str) -> int:
        """Remove a watch item by numeric ID (e.g. ``3`` / ``#3``) or pattern text."""
        raw = str(identifier or "").strip()
        if not raw:
            return 0
        id_str = raw[1:].strip() if raw.startswith("#") else raw
        norm = self._normalize_watch_pattern(raw)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if id_str.isdigit():
                    cur = conn.execute("DELETE FROM watch_items WHERE id = ?", (int(id_str),))
                    if cur.rowcount > 0:
                        conn.execute("COMMIT")
                        return int(cur.rowcount)
                cur = conn.execute("DELETE FROM watch_items WHERE pattern_norm = ?", (norm,))
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def clear_watch_items(self) -> int:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute("DELETE FROM watch_items")
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def record_watch_match(self, watch_id: int, *, now_ts: Optional[int] = None) -> None:
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    UPDATE watch_items
                    SET matched_count = matched_count + 1, last_matched_at = ?
                    WHERE id = ?
                    """,
                    (now, int(watch_id)),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def prune_expired_watch_items(self, *, now_ts: Optional[int] = None) -> int:
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "DELETE FROM watch_items WHERE expires_at IS NOT NULL AND expires_at <= ?",
                    (now,),
                )
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise


def format_timestamp(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
