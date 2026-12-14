"""Isolated SQLite storage for hermes-lookout-comms.

All persistent data lives strictly under ``<HERMES_HOME>/plugin-data/hermes-lookout-comms/``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import sqlite3
import threading
import time
from typing import Any, Mapping, Optional, Sequence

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
    resolved_at INTEGER,
    delivery_state TEXT NOT NULL DEFAULT '',
    emit_attempts INTEGER NOT NULL DEFAULT 0,
    last_emit_attempt_at INTEGER,
    last_delivery_id TEXT NOT NULL DEFAULT '',
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    acked_at INTEGER,
    message_ts INTEGER,
    source_backend TEXT NOT NULL DEFAULT '',
    source_account TEXT NOT NULL DEFAULT '',
    source_folder TEXT NOT NULL DEFAULT '',
    source_event_id TEXT NOT NULL DEFAULT '',
    sensitive INTEGER NOT NULL DEFAULT 0,
    ever_dispatched INTEGER NOT NULL DEFAULT 0,
    operation_delivery_ids TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_comms_findings_time
    ON findings (created_at);
CREATE TABLE IF NOT EXISTS pending_resolves (
    fingerprint TEXT PRIMARY KEY,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER,
    state TEXT NOT NULL DEFAULT 'pending',
    last_delivery_id TEXT NOT NULL DEFAULT '',
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    operation_delivery_ids TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS completed_resolves (
    fingerprint TEXT PRIMARY KEY,
    completed_at INTEGER NOT NULL,
    last_delivery_id TEXT NOT NULL DEFAULT ''
);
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
CREATE TABLE IF NOT EXISTS watch_hits (
    watch_id INTEGER NOT NULL,
    message_fp TEXT NOT NULL,
    matched_at INTEGER NOT NULL,
    PRIMARY KEY (watch_id, message_fp)
);
CREATE INDEX IF NOT EXISTS idx_comms_watch_hits_time
    ON watch_hits (matched_at);
"""

MAX_ACTIVE_WATCH_ITEMS = 500


def delivery_backoff_seconds(attempts: int) -> int:
    """Bounded exponential retry backoff (60s -> 3600s max) for unacked/failed deliveries (R01/R14)."""
    n = max(1, int(attempts))
    return min(3600, 60 * (2 ** min(n - 1, 6)))


def resolve_backoff_seconds(attempts: int, *, age_seconds: int = 0) -> int:
    """Bounded exponential backoff for durable resolves that slows gracefully over weeks instead of dropping (A10)."""
    base = delivery_backoff_seconds(attempts)
    age = max(0, int(age_seconds))
    if age >= 30 * 86400:
        return max(base, 86400)
    if age >= 7 * 86400:
        return max(base, 21600)
    return base


_MAX_COMPLETED_RESOLVES = 5000
_MAX_OP_DELIVERY_IDS = 32
_ACCT_TAG_RE = re.compile(r"^\[[^\]]+\]\s*")
_FINDING_PREFIX_RE = re.compile(
    r"^(?:vip\s+mail|important\s+mail|watch\s+match|security\s+alert|mail\s*↔\s*calendar\s+check)\s*:\s*",
    re.IGNORECASE,
)
_EMAIL_IN_TEXT_RE = re.compile(r"([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})", re.IGNORECASE)
_GENERIC_PLACEHOLDER_TITLE_RE = re.compile(
    r"(?:sensitive\s+email\b|view\s+locally\s+in\s+/comms|details\s+kept\s+local|"
    r"withheld\s+from\s+automatic|\[sensitive\b)",
    re.IGNORECASE,
)
_REASON_ACCT_HINT_RE = re.compile(r"\(via\s+[a-z0-9_-]+/([^,\)]+)", re.IGNORECASE)


def _parse_op_dids(raw_csv: Any, last_did: Any = "") -> set[str]:
    out = {tok.strip() for tok in str(raw_csv or "").split(",") if tok.strip()}
    last = str(last_did or "").strip()
    if last:
        out.add(last)
    return out


def _append_op_did(raw_csv: Any, did: str, *, last_did: Any = "") -> str:
    items = [tok.strip() for tok in str(raw_csv or "").split(",") if tok.strip()]
    prev_last = str(last_did or "").strip()
    if prev_last and prev_last not in items:
        items.append(prev_last)
    clean_did = str(did or "").strip()
    if clean_did:
        items = [x for x in items if x != clean_did]
        items.append(clean_did)
    if len(items) > _MAX_OP_DELIVERY_IDS:
        items = items[-_MAX_OP_DELIVERY_IDS:]
    return ",".join(items)


def _normalize_core_title(title: str) -> str:
    txt = " ".join(str(title or "").strip().split())
    txt = _ACCT_TAG_RE.sub("", txt)
    txt = _FINDING_PREFIX_RE.sub("", txt)
    return " ".join(txt.lower().split())


def _extract_reason_email(reason: str) -> str:
    m = _EMAIL_IN_TEXT_RE.search(str(reason or ""))
    return m.group(1).lower() if m else ""


def _extract_reason_account_hint(reason: str) -> str:
    m = _REASON_ACCT_HINT_RE.search(str(reason or ""))
    return m.group(1).strip().lower() if m else ""


def _folders_equal(a: str, b: str) -> bool:
    fa = str(a or "").strip()
    fb = str(b or "").strip()
    if not fa or not fb:
        return True
    if fa.upper() == "INBOX" and fb.upper() == "INBOX":
        return True
    return fa == fb


def _rows_corroborate_identity(
    cand: Mapping[str, Any],
    *,
    source: str,
    title: str,
    reason: str,
    source_backend: str,
    source_account: str,
    source_folder: str,
    message_ts: Optional[int],
    expires_at: Optional[int] = None,
    source_event_id: str = "",
    require_title_match: bool = True,
    require_positive_proof: bool = False,
) -> bool:
    """Conservatively verify that an existing row represents the same underlying item (A11/A12/F03/F07)."""
    if str(cand.get("source") or "") != str(source or ""):
        return False
    c_backend = str(cand.get("source_backend") or "").strip()
    if c_backend and source_backend and c_backend != source_backend:
        return False
    c_acct = str(cand.get("source_account") or "").strip()
    if c_acct and source_account and c_acct != source_account:
        return False
    c_reason_acct = _extract_reason_account_hint(str(cand.get("reason") or ""))
    if c_reason_acct and source_account and c_reason_acct != source_account.strip().lower():
        return False
    c_folder = str(cand.get("source_folder") or "").strip()
    if c_folder and source_folder and not _folders_equal(c_folder, source_folder):
        return False
    if source == "mail_calendar":
        c_exp = cand.get("expires_at")
        if c_exp is None or expires_at is None or int(c_exp) != int(expires_at):
            return False
        c_ev_id = str(cand.get("source_event_id") or "").strip()
        inc_ev_id = str(source_event_id or "").strip()
        if c_ev_id or inc_ev_id:
            if c_ev_id != inc_ev_id:
                return False
        else:
            c_reason = " ".join(str(cand.get("reason") or "").strip().split())
            inc_reason = " ".join(str(reason or "").strip().split())
            if not c_reason or not inc_reason or c_reason != inc_reason:
                return False
    c_ts = cand.get("message_ts")
    ts_matched = False
    if c_ts is not None and message_ts is not None:
        if abs(int(c_ts) - int(message_ts)) > 60:
            return False
        ts_matched = True
    c_email = _extract_reason_email(str(cand.get("reason") or ""))
    inc_email = _extract_reason_email(reason)
    if c_email and inc_email and c_email != inc_email:
        return False
    email_matched = bool(c_email and inc_email and c_email == inc_email)
    acct_matched = bool(c_acct and source_account and c_acct == source_account)

    raw_c_title = str(cand.get("title") or "")
    raw_inc_title = str(title or "")
    if require_positive_proof:
        if _GENERIC_PLACEHOLDER_TITLE_RE.search(raw_c_title) or _GENERIC_PLACEHOLDER_TITLE_RE.search(raw_inc_title):
            return False
    c_title = _normalize_core_title(raw_c_title)
    inc_title = _normalize_core_title(raw_inc_title)
    if require_title_match:
        if not c_title or not inc_title or c_title != inc_title:
            return False
    else:
        if c_title and inc_title and c_title != inc_title and not ts_matched:
            return False

    if require_positive_proof:
        # F03: Matching subject + local UID alone is NOT sufficient proof for accountless legacy rows.
        # Require at least one positive independent identity signal (sender email, timestamp, or account).
        if not (email_matched or ts_matched or acct_matched):
            return False
    return True


class StoreClosedError(RuntimeError):
    """Raised when a permanently shut down store is accessed by a late worker (H11)."""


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
        self._closed_permanently: bool = False

    @property
    def is_shutdown(self) -> bool:
        with self._lock:
            return self._closed_permanently

    @property
    def data_dir(self) -> Path:
        if self._closed_permanently:
            raise StoreClosedError("CommsStore has been shut down.")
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
            if self._closed_permanently:
                raise StoreClosedError("CommsStore has been shut down.")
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
            # Forward-compatible additive migrations for existing v0.1..v1.3 databases
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
            if "source_key" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN source_key TEXT NOT NULL DEFAULT ''")
            if "expires_at" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN expires_at INTEGER")
            if "resolved_at" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN resolved_at INTEGER")
            if "delivery_state" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN delivery_state TEXT NOT NULL DEFAULT ''")
            if "emit_attempts" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN emit_attempts INTEGER NOT NULL DEFAULT 0")
            if "last_emit_attempt_at" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN last_emit_attempt_at INTEGER")
            if "last_delivery_id" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN last_delivery_id TEXT NOT NULL DEFAULT ''")
            if "next_retry_at" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN next_retry_at INTEGER NOT NULL DEFAULT 0")
            if "acked_at" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN acked_at INTEGER")
            if "message_ts" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN message_ts INTEGER")
            if "source_backend" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN source_backend TEXT NOT NULL DEFAULT ''")
            if "source_account" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN source_account TEXT NOT NULL DEFAULT ''")
            if "source_folder" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN source_folder TEXT NOT NULL DEFAULT ''")
            if "source_event_id" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN source_event_id TEXT NOT NULL DEFAULT ''")
            if "sensitive" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN sensitive INTEGER NOT NULL DEFAULT 0")
            if "ever_dispatched" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN ever_dispatched INTEGER NOT NULL DEFAULT 0")
                conn.execute(
                    """
                    UPDATE findings
                    SET ever_dispatched = 1
                    WHERE ever_dispatched = 0
                      AND (emitted = 1 OR delivery_state IN ('in_flight', 'acked', 'emitted'))
                    """
                )
            if "operation_delivery_ids" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN operation_delivery_ids TEXT NOT NULL DEFAULT ''")
                conn.execute(
                    "UPDATE findings SET operation_delivery_ids = last_delivery_id WHERE last_delivery_id != ''"
                )
            pr_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(pending_resolves)").fetchall()}
            if "state" not in pr_cols:
                conn.execute("ALTER TABLE pending_resolves ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'")
            if "last_delivery_id" not in pr_cols:
                conn.execute("ALTER TABLE pending_resolves ADD COLUMN last_delivery_id TEXT NOT NULL DEFAULT ''")
            if "next_retry_at" not in pr_cols:
                conn.execute("ALTER TABLE pending_resolves ADD COLUMN next_retry_at INTEGER NOT NULL DEFAULT 0")
            if "operation_delivery_ids" not in pr_cols:
                conn.execute("ALTER TABLE pending_resolves ADD COLUMN operation_delivery_ids TEXT NOT NULL DEFAULT ''")
                conn.execute(
                    "UPDATE pending_resolves SET operation_delivery_ids = last_delivery_id WHERE last_delivery_id != ''"
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_comms_findings_unresolved ON findings (resolved_at, emitted, id)"
            )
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

    def shutdown(self) -> None:
        """Permanently seal this store instance so late workers after unload cannot reopen it (H11)."""
        with self._lock:
            self._closed_permanently = True
            self.close()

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
        delivery_state: str = "",
        message_ts: Optional[int] = None,
        source_backend: str = "",
        source_account: str = "",
        source_folder: str = "",
        source_event_id: str = "",
        sensitive: bool = False,
        legacy_fingerprints: Sequence[str] = (),
    ) -> Optional[int]:
        row_id, is_new, _row = self.upsert_for_delivery(
            fingerprint=fingerprint,
            source=source,
            title=title,
            reason=reason,
            suggested_action=suggested_action,
            emitted=emitted,
            source_key=source_key,
            expires_at=expires_at,
            now_ts=now_ts,
            delivery_state=delivery_state,
            message_ts=message_ts,
            source_backend=source_backend,
            source_account=source_account,
            source_folder=source_folder,
            source_event_id=source_event_id,
            sensitive=sensitive,
            legacy_fingerprints=legacy_fingerprints,
        )
        return row_id if is_new else None

    def upsert_for_delivery(
        self,
        *,
        fingerprint: str,
        source: str,
        title: str,
        reason: str,
        suggested_action: str,
        emitted: bool = False,
        source_key: str = "",
        expires_at: Optional[int] = None,
        now_ts: Optional[int] = None,
        delivery_state: str = "",
        message_ts: Optional[int] = None,
        source_backend: str = "",
        source_account: str = "",
        source_folder: str = "",
        source_event_id: str = "",
        sensitive: bool = False,
        legacy_fingerprints: Sequence[str] = (),
        insert_if_missing: bool = True,
    ) -> tuple[Optional[int], bool, Optional[dict[str, Any]]]:
        """Insert a new finding or return an existing row for pending delivery retry (H06/M13).

        Returns ``(row_id, is_new, existing_row_or_none)``.
        """
        now = int(time.time() if now_ts is None else now_ts)
        fp = str(fingerprint or "").strip()[:64]
        if not fp:
            return None, False, None
        skey = str(source_key or "")[:120]
        dstate = str(delivery_state or ("emitted" if emitted else "recorded"))[:32]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM findings WHERE fingerprint = ?",
                    (fp,),
                ).fetchone()
                if existing is None and legacy_fingerprints:
                    clean_leg = [str(lfp).strip()[:64] for lfp in legacy_fingerprints if str(lfp or "").strip()]
                    if clean_leg:
                        ph = ",".join("?" for _ in clean_leg)
                        leg_rows = conn.execute(
                            f"SELECT * FROM findings WHERE fingerprint IN ({ph})",
                            clean_leg,
                        ).fetchall()
                        for cand in leg_rows:
                            cand_d = dict(cand)
                            cand_skey = str(cand_d.get("source_key") or "").strip()
                            if skey and cand_skey and cand_skey != skey:
                                continue
                            # A12/F03: Accountless legacy rows without source_key MUST be unresolved,
                            # non-placeholder, and backed by positive identity proof (sender email,
                            # timestamp, or explicit account match) — matching subject+UID alone is rejected.
                            if not cand_skey:
                                if cand_d.get("resolved_at") is not None:
                                    continue
                                if not _rows_corroborate_identity(
                                    cand_d,
                                    source=source,
                                    title=title,
                                    reason=reason,
                                    source_backend=str(source_backend or "").strip(),
                                    source_account=str(source_account or "").strip(),
                                    source_folder=str(source_folder or "").strip(),
                                    message_ts=message_ts,
                                    expires_at=expires_at,
                                    source_event_id=str(source_event_id or "").strip(),
                                    require_title_match=True,
                                    require_positive_proof=True,
                                ):
                                    continue
                            existing = cand
                            break
                # A11/F07: When IMAP UIDVALIDITY is temporarily missing on one scan (bare UID) or returns
                # after a bare-UID scan, reuse the unique matching unresolved row for the same account,
                # folder, UID, and (for mail_calendar) exact calendar event without merging distinct
                # explicit UIDVALIDITY epochs (e.g. 77:42 vs 88:42) or ambiguous provenance.
                upgrade_bare_skey = False
                acct_clean = str(source_account or "").strip()
                folder_clean = str(source_folder or "").strip()
                if (
                    existing is None
                    and source in {"mail", "mail_calendar"}
                    and str(source_backend or "").strip() == "imap"
                    and skey
                    and ":" in skey
                    and acct_clean
                    and folder_clean
                ):
                    acct_part, mid_part = skey.split(":", 1)
                    is_mc = source == "mail_calendar"
                    if ":" not in mid_part and mid_part:
                        ep_rows = conn.execute(
                            """
                            SELECT * FROM findings
                            WHERE source = ?
                              AND source_backend = 'imap'
                              AND resolved_at IS NULL
                              AND source_key LIKE ?
                            """,
                            (source, f"{acct_part}:%:{mid_part}"),
                        ).fetchall()
                        ep_matches = []
                        for cand in ep_rows:
                            cand_d = dict(cand)
                            c_sk = str(cand_d.get("source_key") or "")
                            if ":" not in c_sk:
                                continue
                            _, c_mid = c_sk.split(":", 1)
                            if ":" not in c_mid:
                                continue
                            _c_uv, c_uid = c_mid.split(":", 1)
                            if c_uid != mid_part:
                                continue
                            if not str(cand_d.get("source_account") or "").strip() or not str(cand_d.get("source_folder") or "").strip():
                                continue
                            if _rows_corroborate_identity(
                                cand_d,
                                source=source,
                                title=title,
                                reason=reason,
                                source_backend="imap",
                                source_account=acct_clean,
                                source_folder=folder_clean,
                                message_ts=message_ts,
                                expires_at=expires_at,
                                source_event_id=str(source_event_id or "").strip(),
                                require_title_match=is_mc,
                            ):
                                ep_matches.append(cand)
                        if len(ep_matches) == 1:
                            existing = ep_matches[0]
                    elif ":" in mid_part:
                        _inc_uv, inc_uid = mid_part.split(":", 1)
                        if inc_uid:
                            bare_rows = conn.execute(
                                """
                                SELECT * FROM findings
                                WHERE source = ?
                                  AND source_backend = 'imap'
                                  AND resolved_at IS NULL
                                  AND source_key = ?
                                """,
                                (source, f"{acct_part}:{inc_uid}"),
                            ).fetchall()
                            bare_matches = []
                            for cand in bare_rows:
                                cand_d = dict(cand)
                                if not str(cand_d.get("source_account") or "").strip() or not str(cand_d.get("source_folder") or "").strip():
                                    continue
                                if _rows_corroborate_identity(
                                    cand_d,
                                    source=source,
                                    title=title,
                                    reason=reason,
                                    source_backend="imap",
                                    source_account=acct_clean,
                                    source_folder=folder_clean,
                                    message_ts=message_ts,
                                    expires_at=expires_at,
                                    source_event_id=str(source_event_id or "").strip(),
                                    require_title_match=is_mc,
                                ):
                                    bare_matches.append(cand)
                            if len(bare_matches) == 1:
                                existing = bare_matches[0]
                                upgrade_bare_skey = True
                if existing is not None:
                    # R11/A11/A12: Conservatively backfill missing provenance fields on unambiguously
                    # re-identified legacy or bare-UID rows without altering fingerprint or Core linkage.
                    existing_dict = dict(existing)
                    if existing_dict.get("resolved_at") is None:
                        updates: list[str] = []
                        params: list[Any] = []
                        if not str(existing_dict.get("source_backend") or "").strip() and str(source_backend or "").strip():
                            updates.append("source_backend = ?")
                            params.append(str(source_backend)[:32])
                            existing_dict["source_backend"] = str(source_backend)[:32]
                        if not str(existing_dict.get("source_account") or "").strip() and str(source_account or "").strip():
                            updates.append("source_account = ?")
                            params.append(str(source_account)[:64])
                            existing_dict["source_account"] = str(source_account)[:64]
                        if not str(existing_dict.get("source_folder") or "").strip() and str(source_folder or "").strip():
                            updates.append("source_folder = ?")
                            params.append(str(source_folder)[:120])
                            existing_dict["source_folder"] = str(source_folder)[:120]
                        if not str(existing_dict.get("source_event_id") or "").strip() and str(source_event_id or "").strip():
                            updates.append("source_event_id = ?")
                            params.append(str(source_event_id).strip()[:160])
                            existing_dict["source_event_id"] = str(source_event_id).strip()[:160]
                        if existing_dict.get("message_ts") is None and message_ts is not None:
                            updates.append("message_ts = ?")
                            params.append(int(message_ts))
                            existing_dict["message_ts"] = int(message_ts)
                        if (not str(existing_dict.get("source_key") or "").strip() or upgrade_bare_skey) and skey:
                            updates.append("source_key = ?")
                            params.append(skey)
                            existing_dict["source_key"] = skey
                        if sensitive and not int(existing_dict.get("sensitive") or 0):
                            updates.append("sensitive = 1")
                            existing_dict["sensitive"] = 1
                        if updates:
                            params.append(int(existing_dict["id"]))
                            conn.execute(f"UPDATE findings SET {', '.join(updates)} WHERE id = ?", params)
                            conn.execute("COMMIT")
                            return int(existing_dict["id"]), False, existing_dict
                    conn.execute("ROLLBACK")
                    return int(existing_dict["id"]), False, existing_dict
                if not insert_if_missing:
                    conn.execute("ROLLBACK")
                    return None, False, None
                cur = conn.execute(
                    """
                    INSERT INTO findings
                        (fingerprint, source, title, reason, suggested_action, emitted, created_at,
                         source_key, expires_at, delivery_state, message_ts,
                         source_backend, source_account, source_folder, source_event_id, sensitive, ever_dispatched)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fp,
                        source[:32],
                        title[:180],
                        reason[:280],
                        suggested_action[:280],
                        1 if emitted else 0,
                        now,
                        skey,
                        int(expires_at) if expires_at is not None else None,
                        dstate,
                        int(message_ts) if message_ts is not None else None,
                        str(source_backend or "")[:32],
                        str(source_account or "")[:64],
                        str(source_folder or "")[:120],
                        str(source_event_id or "").strip()[:160],
                        1 if sensitive else 0,
                        1 if (emitted or dstate in {"in_flight", "acked", "emitted"}) else 0,
                    ),
                )
                conn.execute("COMMIT")
                return int(cur.lastrowid), True, None
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_emitted(self, finding_id: int, *, now_ts: Optional[int] = None) -> bool:
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    """
                    UPDATE findings
                    SET emitted = 1, ever_dispatched = 1, delivery_state = 'acked', acked_at = ?, next_retry_at = 0
                    WHERE id = ? AND delivery_state != 'terminal_declined'
                    """,
                    (now, int(finding_id)),
                )
                conn.execute("COMMIT")
                return int(cur.rowcount) > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_finding_dispatched(self, finding_id: int, *, delivery_id: str = "") -> bool:
        """Persistently record that a finding was dispatched to >=1 Core subscriber (A01)."""
        _ = delivery_id
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "UPDATE findings SET ever_dispatched = 1 WHERE id = ?",
                    (int(finding_id),),
                )
                conn.execute("COMMIT")
                return int(cur.rowcount) > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_finding_standalone(self, finding_id: int, *, delivery_id: str = "") -> bool:
        """Mark a finding recorded strictly standalone while Core is absent (A06)."""
        did = str(delivery_id or "").strip()[:64]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if did:
                    cur = conn.execute(
                        """
                        UPDATE findings
                        SET emitted = 0, delivery_state = 'standalone', next_retry_at = 0
                        WHERE id = ?
                          AND delivery_state NOT IN ('acked', 'terminal_declined')
                          AND (last_delivery_id = ? OR delivery_state != 'in_flight')
                        """,
                        (int(finding_id), did),
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE findings
                        SET emitted = 0, delivery_state = 'standalone', next_retry_at = 0
                        WHERE id = ? AND delivery_state NOT IN ('acked', 'terminal_declined')
                        """,
                        (int(finding_id),),
                    )
                conn.execute("COMMIT")
                return int(cur.rowcount) > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def begin_finding_delivery(
        self,
        finding_id: int,
        *,
        delivery_id: str,
        now_ts: Optional[int] = None,
    ) -> bool:
        """Atomically transition a finding into ``in_flight`` BEFORE async emit (R01/R14)."""
        now = int(time.time() if now_ts is None else now_ts)
        did = str(delivery_id or "").strip()[:64]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT emit_attempts, delivery_state, last_delivery_id, operation_delivery_ids, resolved_at "
                    "FROM findings WHERE id = ?",
                    (int(finding_id),),
                ).fetchone()
                if row is None or row["resolved_at"] is not None:
                    conn.execute("ROLLBACK")
                    return False
                if str(row["delivery_state"] or "") in {"acked", "terminal_declined"}:
                    conn.execute("ROLLBACK")
                    return False
                next_attempts = int(row["emit_attempts"] or 0) + 1
                retry_at = now + delivery_backoff_seconds(next_attempts)
                op_dids = _append_op_did(row["operation_delivery_ids"], did, last_did=row["last_delivery_id"])
                conn.execute(
                    """
                    UPDATE findings
                    SET delivery_state = 'in_flight',
                        last_delivery_id = ?,
                        operation_delivery_ids = ?,
                        emit_attempts = ?,
                        last_emit_attempt_at = ?,
                        next_retry_at = ?
                    WHERE id = ?
                    """,
                    (did, op_dids, next_attempts, now, retry_at, int(finding_id)),
                )
                conn.execute("COMMIT")
                return True
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def revert_finding_delivery_to_pending(
        self,
        finding_id: int,
        *,
        delivery_id: str,
    ) -> bool:
        """Revert ``in_flight`` back to ``pending`` on 0 subscribers/exception without clobbering ACKs (R01)."""
        did = str(delivery_id or "").strip()[:64]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    """
                    UPDATE findings
                    SET emitted = 0, delivery_state = 'pending'
                    WHERE id = ? AND delivery_state = 'in_flight' AND last_delivery_id = ?
                    """,
                    (int(finding_id), did),
                )
                conn.execute("COMMIT")
                return int(cur.rowcount) > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def apply_finding_ack(
        self,
        fingerprint: str,
        *,
        status: str,
        delivery_id: str = "",
        now_ts: Optional[int] = None,
    ) -> str:
        """Apply an asynchronous positive, terminal, or negative Core ACK idempotently (R01)."""
        fp = str(fingerprint or "").strip()[:64]
        st = str(status or "").strip().lower()
        did = str(delivery_id or "").strip()[:64]
        if not fp or not st:
            return "ignored"
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT id, delivery_state, last_delivery_id, operation_delivery_ids, emit_attempts, resolved_at "
                    "FROM findings WHERE fingerprint = ?",
                    (fp,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return "missing"
                cur_state = str(row["delivery_state"] or "")
                cur_did = str(row["last_delivery_id"] or "")
                op_dids = _parse_op_dids(row["operation_delivery_ids"], cur_did)
                if row["resolved_at"] is not None:
                    conn.execute("ROLLBACK")
                    return "stale_ignored"
                # F06: Reject unknown/foreign delivery_ids that never belonged to this finding's delivery operation.
                if did and (not op_dids or did not in op_dids):
                    conn.execute("ROLLBACK")
                    return "stale_ignored"
                if st == "filtered_declined":
                    if cur_state == "terminal_declined":
                        conn.execute("ROLLBACK")
                        return "terminal_declined"
                    # F06: Never allow a superseded earlier attempt (did != cur_did) or a legacy ACK without
                    # delivery_id to overwrite a newer confirmed delivery or active retry attempt!
                    if did and cur_did and did != cur_did:
                        conn.execute("ROLLBACK")
                        return "stale_ignored"
                    if not did and cur_state == "acked":
                        conn.execute("ROLLBACK")
                        return "stale_ignored"
                    conn.execute(
                        """
                        UPDATE findings
                        SET emitted = 1, ever_dispatched = 1, delivery_state = 'terminal_declined',
                            acked_at = ?, next_retry_at = 0
                        WHERE id = ?
                        """,
                        (now, int(row["id"])),
                    )
                    conn.execute("COMMIT")
                    return "terminal_declined"
                if st in {"persisted", "grouped", "filtered_duplicate"}:
                    if cur_state == "terminal_declined":
                        conn.execute("ROLLBACK")
                        return "stale_ignored"
                    if cur_state == "acked":
                        conn.execute("ROLLBACK")
                        return "acked"
                    conn.execute(
                        """
                        UPDATE findings
                        SET emitted = 1, ever_dispatched = 1, delivery_state = 'acked',
                            acked_at = ?, next_retry_at = 0
                        WHERE id = ?
                        """,
                        (now, int(row["id"])),
                    )
                    conn.execute("COMMIT")
                    return "acked"
                if st in {"deferred_off", "stopped", "error"}:
                    if cur_state in {"acked", "terminal_declined"}:
                        conn.execute("ROLLBACK")
                        return "stale_ignored"
                    if did and cur_did and did != cur_did:
                        conn.execute("ROLLBACK")
                        return "stale_ignored"
                    if not did and cur_did and cur_state != "in_flight":
                        conn.execute("ROLLBACK")
                        return "stale_ignored"
                    attempts = max(1, int(row["emit_attempts"] or 1))
                    retry_at = now + delivery_backoff_seconds(attempts)
                    conn.execute(
                        """
                        UPDATE findings
                        SET emitted = 0, delivery_state = 'pending', next_retry_at = ?
                        WHERE id = ?
                        """,
                        (retry_at, int(row["id"])),
                    )
                    conn.execute("COMMIT")
                    return "pending"
                conn.execute("ROLLBACK")
                return "ignored"
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def record_emit_attempt(
        self,
        finding_id: int,
        *,
        delivery_state: str = "pending",
        now_ts: Optional[int] = None,
    ) -> None:
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT emit_attempts FROM findings WHERE id = ?",
                    (int(finding_id),),
                ).fetchone()
                next_attempts = (int(row["emit_attempts"] or 0) + 1) if row is not None else 1
                retry_at = now + delivery_backoff_seconds(next_attempts)
                conn.execute(
                    """
                    UPDATE findings
                    SET emitted = 0,
                        delivery_state = ?,
                        emit_attempts = ?,
                        last_emit_attempt_at = ?,
                        next_retry_at = ?
                    WHERE id = ? AND delivery_state NOT IN ('acked', 'terminal_declined')
                    """,
                    (str(delivery_state or "pending")[:32], next_attempts, now, retry_at, int(finding_id)),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_pending_by_fingerprint(self, fingerprint: str, *, now_ts: Optional[int] = None) -> bool:
        """Re-mark a finding pending when Core reports ``deferred_off``/``stopped``/``error``."""
        return self.apply_finding_ack(fingerprint, status="deferred_off", now_ts=now_ts) == "pending"

    def enqueue_pending_resolves(
        self,
        fingerprints: Sequence[str],
        *,
        reason: str = "read_or_past",
        now_ts: Optional[int] = None,
    ) -> int:
        """Durably queue resolve events for idempotent bounded retry across restarts (H07/R01)."""
        clean = sorted({str(fp).strip()[:64] for fp in fingerprints if str(fp or "").strip()})
        if not clean:
            return 0
        now = int(time.time() if now_ts is None else now_ts)
        rsn = str(reason or "read_or_past")[:120]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                added = 0
                for fp in clean:
                    conn.execute("DELETE FROM completed_resolves WHERE fingerprint = ?", (fp,))
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO pending_resolves
                            (fingerprint, reason, created_at, attempts, last_attempt_at, state, last_delivery_id, next_retry_at)
                        VALUES (?, ?, ?, 0, NULL, 'pending', '', 0)
                        """,
                        (fp, rsn, now),
                    )
                    added += int(cur.rowcount)
                conn.execute("COMMIT")
                return added
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def count_pending_resolves(self) -> int:
        """Return count of unacknowledged resolve entries awaiting Core confirmation (A10)."""
        with self._lock:
            conn = self._connect()
            row = conn.execute("SELECT COUNT(*) FROM pending_resolves").fetchone()
            return int(row[0]) if row else 0

    def list_pending_resolves(
        self,
        *,
        max_age_days: int = 14,
        now_ts: Optional[int] = None,
        limit: int = 200,
        include_not_due: bool = False,
    ) -> list[dict[str, Any]]:
        """List due pending/unacked resolves with escalating backoff and NO silent age deletion (A10/R01/R14)."""
        _ = max_age_days
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            if include_not_due:
                rows = conn.execute(
                    """
                    SELECT fingerprint, reason, created_at, attempts, last_attempt_at, state, last_delivery_id, next_retry_at
                    FROM pending_resolves
                    ORDER BY next_retry_at ASC, created_at ASC, fingerprint ASC
                    LIMIT ?
                    """,
                    (max(1, min(limit, 500)),),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT fingerprint, reason, created_at, attempts, last_attempt_at, state, last_delivery_id, next_retry_at
                    FROM pending_resolves
                    WHERE next_retry_at <= ?
                    ORDER BY next_retry_at ASC, created_at ASC, fingerprint ASC
                    LIMIT ?
                    """,
                    (now, max(1, min(limit, 500))),
                ).fetchall()
            return [dict(r) for r in rows]

    def begin_pending_resolves_delivery(
        self,
        fingerprints: Sequence[str],
        *,
        delivery_id: str,
        now_ts: Optional[int] = None,
    ) -> None:
        """Mark resolve batch ``in_flight`` with escalating backoff BEFORE async emit (R01/R14/A10)."""
        clean = sorted({str(fp).strip()[:64] for fp in fingerprints if str(fp or "").strip()})
        if not clean:
            return
        now = int(time.time() if now_ts is None else now_ts)
        did = str(delivery_id or "").strip()[:64]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                ph = ",".join("?" for _ in clean)
                rows = conn.execute(
                    f"SELECT fingerprint, attempts, created_at, last_delivery_id, operation_delivery_ids "
                    f"FROM pending_resolves WHERE fingerprint IN ({ph})",
                    clean,
                ).fetchall()
                for r in rows:
                    nxt = int(r["attempts"] or 0) + 1
                    age_s = max(0, now - int(r["created_at"] or now))
                    retry_at = now + resolve_backoff_seconds(nxt, age_seconds=age_s)
                    op_dids = _append_op_did(r["operation_delivery_ids"], did, last_did=r["last_delivery_id"])
                    conn.execute(
                        """
                        UPDATE pending_resolves
                        SET state = 'in_flight',
                            last_delivery_id = ?,
                            operation_delivery_ids = ?,
                            attempts = ?,
                            last_attempt_at = ?,
                            next_retry_at = ?
                        WHERE fingerprint = ?
                        """,
                        (did, op_dids, nxt, now, retry_at, str(r["fingerprint"])),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def revert_pending_resolves_to_pending(
        self,
        fingerprints: Sequence[str],
        *,
        delivery_id: str,
    ) -> None:
        clean = sorted({str(fp).strip()[:64] for fp in fingerprints if str(fp or "").strip()})
        if not clean:
            return
        did = str(delivery_id or "").strip()[:64]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                ph = ",".join("?" for _ in clean)
                conn.execute(
                    f"UPDATE pending_resolves SET state = 'pending' WHERE state = 'in_flight' AND last_delivery_id = ? AND fingerprint IN ({ph})",
                    [did, *clean],
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    @staticmethod
    def _prune_completed_resolves(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            DELETE FROM completed_resolves
            WHERE fingerprint NOT IN (
                SELECT fingerprint FROM completed_resolves
                ORDER BY completed_at DESC
                LIMIT ?
            )
            """,
            (_MAX_COMPLETED_RESOLVES,),
        )

    def apply_resolve_ack(
        self,
        fingerprints: Sequence[str],
        *,
        status: str,
        delivery_id: str = "",
        now_ts: Optional[int] = None,
    ) -> int:
        """Apply an asynchronous positive or negative resolve ACK idempotently (R01/A02)."""
        clean = sorted({str(fp).strip()[:64] for fp in fingerprints if str(fp or "").strip()})
        st = str(status or "").strip().lower()
        did = str(delivery_id or "").strip()[:64]
        if not clean or not st:
            return 0
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if st == "resolved":
                    completed = 0
                    for fp in clean:
                        row = conn.execute(
                            "SELECT state, last_delivery_id, operation_delivery_ids FROM pending_resolves WHERE fingerprint = ?",
                            (fp,),
                        ).fetchone()
                        if row is None:
                            continue
                        cur_st = str(row["state"] or "")
                        cur_did = str(row["last_delivery_id"] or "")
                        op_dids = _parse_op_dids(row["operation_delivery_ids"], cur_did)
                        # F06: Accept delayed positive ACKs from retries of THIS SAME logical resolve operation
                        # (did in op_dids), while strictly rejecting stale positive ACKs from any earlier
                        # completed resolve operation (did not in op_dids, or before this op ever dispatched)!
                        if did:
                            if not op_dids or did not in op_dids:
                                continue
                        else:
                            if op_dids and cur_st != "in_flight":
                                continue
                        rec_did = did or cur_did
                        conn.execute("DELETE FROM pending_resolves WHERE fingerprint = ?", (fp,))
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO completed_resolves (fingerprint, completed_at, last_delivery_id)
                            VALUES (?, ?, ?)
                            """,
                            (fp, now, rec_did),
                        )
                        completed += 1
                    if completed > 0:
                        self._prune_completed_resolves(conn)
                    conn.execute("COMMIT")
                    return completed
                if st in {"deferred_off", "stopped", "error"}:
                    updated = 0
                    for fp in clean:
                        done_row = conn.execute(
                            "SELECT 1 FROM completed_resolves WHERE fingerprint = ?",
                            (fp,),
                        ).fetchone()
                        if done_row is not None:
                            continue
                        row = conn.execute(
                            "SELECT attempts, created_at, state, last_delivery_id FROM pending_resolves WHERE fingerprint = ?",
                            (fp,),
                        ).fetchone()
                        if row is None:
                            continue
                        cur_did = str(row["last_delivery_id"] or "")
                        cur_st = str(row["state"] or "")
                        if did and cur_did and did != cur_did:
                            continue
                        if not did and cur_did and cur_st != "in_flight":
                            continue
                        attempts = max(1, int(row["attempts"] or 1))
                        age_s = max(0, now - int(row["created_at"] or now))
                        conn.execute(
                            "UPDATE pending_resolves SET state = 'pending', next_retry_at = ? WHERE fingerprint = ?",
                            (now + resolve_backoff_seconds(attempts, age_seconds=age_s), fp),
                        )
                        updated += 1
                    conn.execute("COMMIT")
                    return updated
                conn.execute("ROLLBACK")
                return 0
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def complete_pending_resolves(self, fingerprints: Sequence[str], *, now_ts: Optional[int] = None) -> int:
        clean = sorted({str(fp).strip()[:64] for fp in fingerprints if str(fp or "").strip()})
        if not clean:
            return 0
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                completed = 0
                for fp in clean:
                    row = conn.execute(
                        "SELECT last_delivery_id FROM pending_resolves WHERE fingerprint = ?",
                        (fp,),
                    ).fetchone()
                    if row is None:
                        continue
                    conn.execute("DELETE FROM pending_resolves WHERE fingerprint = ?", (fp,))
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO completed_resolves (fingerprint, completed_at, last_delivery_id)
                        VALUES (?, ?, ?)
                        """,
                        (fp, now, str(row["last_delivery_id"] or "")),
                    )
                    completed += 1
                if completed > 0:
                    self._prune_completed_resolves(conn)
                conn.execute("COMMIT")
                return completed
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def record_pending_resolve_attempt(
        self,
        fingerprints: Sequence[str],
        *,
        now_ts: Optional[int] = None,
    ) -> None:
        clean = sorted({str(fp).strip()[:64] for fp in fingerprints if str(fp or "").strip()})
        if not clean:
            return
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                ph = ",".join("?" for _ in clean)
                rows = conn.execute(
                    f"SELECT fingerprint, attempts FROM pending_resolves WHERE fingerprint IN ({ph})",
                    clean,
                ).fetchall()
                for r in rows:
                    nxt = int(r["attempts"] or 0) + 1
                    conn.execute(
                        "UPDATE pending_resolves SET state = 'pending', attempts = ?, last_attempt_at = ?, next_retry_at = ? WHERE fingerprint = ?",
                        (nxt, now, now + delivery_backoff_seconds(nxt), str(r["fingerprint"])),
                    )
                conn.execute("COMMIT")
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

    def list_unresolved_emitted_findings(
        self,
        limit: int = 200,
        *,
        after_id: int = 0,
    ) -> list[dict[str, Any]]:
        """Keyset-paginated list of unresolved findings ever handed off to Core (M11/R01/A01)."""
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                """
                SELECT * FROM findings
                WHERE (emitted = 1 OR ever_dispatched = 1 OR delivery_state IN ('in_flight', 'acked'))
                  AND resolved_at IS NULL
                  AND id > ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (max(0, int(after_id)), max(1, min(limit, 500))),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_resolved_and_enqueue(
        self,
        finding_ids: Sequence[int],
        *,
        reason: str = "read_or_past",
        enqueue_resolve: bool = True,
        now_ts: Optional[int] = None,
    ) -> tuple[int, list[str]]:
        """Atomically mark findings resolved AND enqueue pending_resolves in ONE transaction (R06/A01)."""
        ids = sorted({int(fid) for fid in finding_ids})
        if not ids:
            return 0, []
        now = int(time.time() if now_ts is None else now_ts)
        rsn = str(reason or "read_or_past")[:120]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                placeholders = ",".join("?" for _ in ids)
                rows = conn.execute(
                    f"SELECT id, fingerprint, emitted, ever_dispatched, delivery_state FROM findings WHERE resolved_at IS NULL AND id IN ({placeholders})",
                    ids,
                ).fetchall()
                if not rows:
                    conn.execute("ROLLBACK")
                    return 0, []
                cur = conn.execute(
                    f"UPDATE findings SET resolved_at = ? WHERE resolved_at IS NULL AND id IN ({placeholders})",
                    [now, *ids],
                )
                enqueued_fps: list[str] = []
                if enqueue_resolve:
                    for r in rows:
                        fp = str(r["fingerprint"] or "").strip()[:64]
                        was_sent = (
                            bool(int(r["emitted"] or 0))
                            or bool(int(r["ever_dispatched"] or 0))
                            or str(r["delivery_state"] or "") in {"in_flight", "acked"}
                        )
                        if fp and was_sent:
                            conn.execute("DELETE FROM completed_resolves WHERE fingerprint = ?", (fp,))
                            conn.execute(
                                """
                                INSERT OR IGNORE INTO pending_resolves
                                    (fingerprint, reason, created_at, attempts, last_attempt_at, state, last_delivery_id, next_retry_at)
                                VALUES (?, ?, ?, 0, NULL, 'pending', '', 0)
                                """,
                                (fp, rsn, now),
                            )
                            enqueued_fps.append(fp)
                conn.execute("COMMIT")
                return int(cur.rowcount), enqueued_fps
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_resolved(self, finding_ids: Sequence[int], *, now_ts: Optional[int] = None) -> int:
        count, _fps = self.mark_resolved_and_enqueue(finding_ids, enqueue_resolve=False, now_ts=now_ts)
        return count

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
        enqueue_resolve: bool = False,
    ) -> Optional[str]:
        """Reset failure streak on clean scan; return previous alert_fingerprint if one was active.

        When ``enqueue_resolve=True``, atomically queues ``prev_alert_fp`` in ``pending_resolves``
        before clearing ``alert_fingerprint`` so recovery resolves cannot be lost on crash/error (H07).
        """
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
                if prev_alert_fp:
                    # R07/A01/A06: Always resolve the finding row; enqueue pending_resolves whenever the alert
                    # was ever handed off to Core (even after a failed retry or during shadow mode!).
                    frow = conn.execute(
                        "SELECT emitted, ever_dispatched, delivery_state FROM findings WHERE fingerprint = ?",
                        (prev_alert_fp,),
                    ).fetchone()
                    was_handed_off = (
                        frow is None
                        or bool(int(frow["emitted"] or 0))
                        or bool(int(frow["ever_dispatched"] or 0))
                        or str(frow["delivery_state"] or "") in {"in_flight", "acked"}
                    )
                    if enqueue_resolve and was_handed_off:
                        conn.execute("DELETE FROM completed_resolves WHERE fingerprint = ?", (prev_alert_fp,))
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO pending_resolves
                                (fingerprint, reason, created_at, attempts, last_attempt_at, state, last_delivery_id, next_retry_at)
                            VALUES (?, ?, ?, 0, NULL, 'pending', '', 0)
                            """,
                            (prev_alert_fp, f"source_recovered:{key}", now),
                        )
                    conn.execute(
                        "UPDATE findings SET resolved_at = ? WHERE resolved_at IS NULL AND fingerprint = ?",
                        (now, prev_alert_fp),
                    )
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
                # Prune expired rows first and enforce documented active watch limit (L02).
                conn.execute(
                    "DELETE FROM watch_items WHERE expires_at IS NOT NULL AND expires_at <= ?",
                    (now,),
                )
                active_cnt = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM watch_items WHERE expires_at IS NULL OR expires_at > ?",
                        (now,),
                    ).fetchone()[0]
                )
                if active_cnt >= MAX_ACTIVE_WATCH_ITEMS:
                    conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Active watch item limit reached ({MAX_ACTIVE_WATCH_ITEMS}). "
                        "Remove old watch items first."
                    )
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
        limit: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """List stored watch items without silently dropping entries past 100 (L02)."""
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            if limit is not None:
                lim = max(1, int(limit))
                if include_expired:
                    rows = conn.execute(
                        "SELECT * FROM watch_items ORDER BY id ASC LIMIT ?",
                        (lim,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT * FROM watch_items
                        WHERE expires_at IS NULL OR expires_at > ?
                        ORDER BY id ASC
                        LIMIT ?
                        """,
                        (now, lim),
                    ).fetchall()
            else:
                if include_expired:
                    rows = conn.execute("SELECT * FROM watch_items ORDER BY id ASC").fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT * FROM watch_items
                        WHERE expires_at IS NULL OR expires_at > ?
                        ORDER BY id ASC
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
                    wid = int(id_str)
                    cur = conn.execute("DELETE FROM watch_items WHERE id = ?", (wid,))
                    if cur.rowcount > 0:
                        conn.execute("DELETE FROM watch_hits WHERE watch_id = ?", (wid,))
                        conn.execute("COMMIT")
                        return int(cur.rowcount)
                matched = conn.execute("SELECT id FROM watch_items WHERE pattern_norm = ?", (norm,)).fetchall()
                cur = conn.execute("DELETE FROM watch_items WHERE pattern_norm = ?", (norm,))
                for r in matched:
                    conn.execute("DELETE FROM watch_hits WHERE watch_id = ?", (int(r["id"]),))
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
                conn.execute("DELETE FROM watch_hits")
                cur = conn.execute("DELETE FROM watch_items")
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def record_watch_match(
        self,
        watch_id: int,
        *,
        message_fp: str = "",
        now_ts: Optional[int] = None,
    ) -> bool:
        """Record a watch match; counts distinct messages when *message_fp* is provided (L03)."""
        now = int(time.time() if now_ts is None else now_ts)
        wid = int(watch_id)
        fp = str(message_fp or "").strip()[:64]
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                is_new_hit = True
                if fp:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO watch_hits (watch_id, message_fp, matched_at) VALUES (?, ?, ?)",
                        (wid, fp, now),
                    )
                    is_new_hit = int(cur.rowcount) > 0
                    # Bounded retention: prune hits older than 90 days and keep latest 500 per watch.
                    conn.execute("DELETE FROM watch_hits WHERE matched_at < ?", (now - 90 * 86400,))
                    conn.execute(
                        """
                        DELETE FROM watch_hits
                        WHERE watch_id = ?
                          AND message_fp NOT IN (
                              SELECT message_fp FROM watch_hits
                              WHERE watch_id = ?
                              ORDER BY matched_at DESC
                              LIMIT 500
                          )
                        """,
                        (wid, wid),
                    )
                if is_new_hit:
                    conn.execute(
                        """
                        UPDATE watch_items
                        SET matched_count = matched_count + 1, last_matched_at = ?
                        WHERE id = ?
                        """,
                        (now, wid),
                    )
                else:
                    conn.execute(
                        "UPDATE watch_items SET last_matched_at = ? WHERE id = ?",
                        (now, wid),
                    )
                conn.execute("COMMIT")
                return is_new_hit
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def prune_expired_watch_items(self, *, now_ts: Optional[int] = None) -> int:
        now = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    DELETE FROM watch_hits
                    WHERE watch_id IN (
                        SELECT id FROM watch_items WHERE expires_at IS NOT NULL AND expires_at <= ?
                    )
                    """,
                    (now,),
                )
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
