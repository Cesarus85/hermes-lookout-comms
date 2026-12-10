"""Strictly read-only email envelope readers (himalaya, gog, stdlib IMAP PEEK).

Invariants:
- NEVER sends, drafts, deletes, moves, or modifies messages.
- NEVER sets the ``\\Seen`` flag (``himalaya envelope list`` and ``IMAP BODY.PEEK`` are
  strictly non-mutating; ``gog`` is invoked with ``--gmail-no-send`` and
  ``--enable-commands=gmail.search``).
- Never shells out via ``shell=True``; always uses fixed argv lists and timeouts.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from email.header import decode_header
from email.utils import parsedate_to_datetime
import imaplib
import json
import os
import re
import shutil
import subprocess
from typing import Any, Mapping, Optional

from .config import (
    MailConfig,
    create_verified_ssl_context,
    resolve_imap_account_secrets,
)

_EXTRA_BIN_DIRS = ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")
_UIDVALIDITY_RE = re.compile(rb"UIDVALIDITY\s+(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class MailEnvelope:
    msg_id: str
    sender: str
    subject: str
    received_at: Optional[datetime]
    unread: bool
    source_backend: str
    account_label: str = ""
    folder: str = "INBOX"


def find_binary(name: str) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    for directory in _EXTRA_BIN_DIRS:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _read_single_account_mail_detailed(
    cfg: MailConfig,
    *,
    now: datetime,
    environ: Optional[Mapping[str, str]],
    multi_account: bool = False,
) -> tuple[list[MailEnvelope], str, Optional[str], bool]:
    order: list[str]
    if cfg.backend != "auto":
        order = [cfg.backend]
    else:
        order = []
        acct = cfg.account.strip()
        host, user, password, _port = resolve_imap_account_secrets(
            cfg,
            acct,
            environ=environ,
            multi_account=multi_account,
        )
        if host and user and password:
            order.append("imap")
        if find_binary("himalaya"):
            order.append("himalaya")
        if find_binary("gog"):
            order.append("gog")

    if not order:
        return [], "none", "No email backend configured/found (himalaya, gog, or LOOKOUT_IMAP_*).", False

    errors: list[str] = []
    for backend in order:
        if backend == "imap":
            items, err, truncated = _read_mail_imap_detailed(
                cfg,
                now_dt=now,
                env=environ,
                multi_account=multi_account,
            )
        elif backend == "himalaya":
            items, err, truncated = _read_mail_himalaya_detailed(cfg, now_dt=now)
        elif backend == "gog":
            items, err, truncated = _read_mail_gog_detailed(cfg, now_dt=now)
        else:
            continue
        if err is None:
            label = cfg.account.strip() or "default"
            tagged = [replace(m, account_label=label, folder=cfg.folder or "INBOX") for m in items]
            return tagged, backend, None, truncated
        errors.append(f"{backend}: {err}")

    return [], order[0], (" | ".join(errors) if errors else None), False


def _read_single_account_mail(
    cfg: MailConfig,
    *,
    now: datetime,
    environ: Optional[Mapping[str, str]],
) -> tuple[list[MailEnvelope], str, Optional[str]]:
    items, backend, err, _truncated = _read_single_account_mail_detailed(
        cfg,
        now=now,
        environ=environ,
        multi_account=False,
    )
    return items, backend, err


_DEFAULT_READ_SINGLE_ACCOUNT_MAIL = _read_single_account_mail


def read_unread_mail_detailed(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[dict[str, str]] = None,
) -> tuple[list[MailEnvelope], str, Optional[str], set[str]]:
    """Fetch recent unread mail envelopes read-only across one or more accounts.

    Returns ``(envelopes, backend_used, optional_error, truncated_account_labels)``.
    """
    if not cfg.enabled:
        return [], "disabled", None, set()
    now = now_dt or datetime.now().astimezone()
    environ = env

    accounts = cfg.effective_accounts()
    use_detailed = _read_single_account_mail is _DEFAULT_READ_SINGLE_ACCOUNT_MAIL
    if len(accounts) <= 1:
        acct = accounts[0] if accounts else ""
        single_cfg = replace(cfg, account=acct, accounts=())
        if use_detailed:
            items, backend, err, truncated = _read_single_account_mail_detailed(
                single_cfg,
                now=now,
                environ=environ,
                multi_account=False,
            )
        else:
            items, backend, err = _read_single_account_mail(single_cfg, now=now, environ=environ)
            truncated = False
        label = acct or "default"
        return items, backend, err, ({label} if truncated else set())

    all_items: list[MailEnvelope] = []
    backends: list[str] = []
    errors: list[str] = []
    truncated_accounts: set[str] = set()
    for acct in accounts:
        single_cfg = replace(cfg, account=acct, accounts=())
        if use_detailed:
            items, backend, err, truncated = _read_single_account_mail_detailed(
                single_cfg,
                now=now,
                environ=environ,
                multi_account=True,
            )
        else:
            items, backend, err = _read_single_account_mail(single_cfg, now=now, environ=environ)
            truncated = False
        if backend and backend not in backends:
            backends.append(backend)
        if err:
            errors.append(f"[{acct or 'default'}] {err}")
        else:
            all_items.extend(items)
            if truncated:
                truncated_accounts.add(acct or "default")

    backend_str = "+".join(backends) if backends else "none"
    err_str = "; ".join(errors) if errors else None
    return all_items, backend_str, err_str, truncated_accounts


def read_unread_mail(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[dict[str, str]] = None,
) -> tuple[list[MailEnvelope], str, Optional[str]]:
    """Fetch recent unread mail envelopes read-only across one or more accounts.

    Returns ``(envelopes, backend_used, optional_error)``.
    """
    items, backend, err, _truncated = read_unread_mail_detailed(cfg, now_dt=now_dt, env=env)
    return items, backend, err


def _read_mail_himalaya_detailed(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
) -> tuple[list[MailEnvelope], Optional[str], bool]:
    binary = find_binary("himalaya")
    if not binary:
        return [], "himalaya binary not found", False
    base_cmd = [
        binary,
        "envelope",
        "list",
        "--folder",
        cfg.folder,
        "--page-size",
        str(cfg.max_messages),
        "--output",
        "json",
        "--quiet",
    ]
    if cfg.account:
        base_cmd.extend(["--account", cfg.account])
    # Prefer server-side unread query (Himalaya v1+); fall back cleanly if unsupported
    proc = None
    for query_args in (["not", "flag", "seen"], []):
        cmd = [*base_cmd, *query_args]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=20,
                stdin=subprocess.DEVNULL,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return [], str(exc), False
        if proc.returncode == 0:
            break
    assert proc is not None
    if proc.returncode != 0:
        err_text = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return [], err_text[:220], False
    raw_out = (proc.stdout or "").strip()
    if raw_out:
        parsed_raw = loads_json_tolerant(raw_out, default=None)
        if parsed_raw is None:
            return [], "himalaya returned unparseable JSON output", False
        raw_count = len(parsed_raw) if isinstance(parsed_raw, list) else 0
    else:
        raw_count = 0
    truncated = raw_count >= cfg.max_messages
    items = parse_himalaya_envelopes(proc.stdout, lookback_hours=cfg.lookback_hours, now_dt=now_dt)
    return [replace(m, folder=cfg.folder or "INBOX") for m in items], None, truncated


def read_mail_himalaya(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
) -> tuple[list[MailEnvelope], Optional[str]]:
    items, err, _truncated = _read_mail_himalaya_detailed(cfg, now_dt=now_dt)
    return items, err


def loads_json_tolerant(raw_json: str, default: Any = None) -> Any:
    """Parse JSON while tolerating leading CLI log/warning lines before ``[`` or ``{``."""
    text = (raw_json or "").strip()
    if not text:
        return default
    try:
        return json.loads(text)
    except ValueError:
        pass
    for idx, ch in enumerate(text):
        if ch in "[{":
            try:
                return json.loads(text[idx:])
            except ValueError:
                continue
    return default


def parse_himalaya_envelopes(
    raw_json: str,
    *,
    lookback_hours: int = 48,
    now_dt: Optional[datetime] = None,
) -> list[MailEnvelope]:
    now = now_dt or datetime.now().astimezone()
    cutoff = now - timedelta(hours=max(1, lookback_hours))
    data = loads_json_tolerant(raw_json, default=[])
    if not isinstance(data, list):
        return []

    out: list[MailEnvelope] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        flags = row.get("flags") or []
        flags_lower = {str(f).strip().lower() for f in flags} if isinstance(flags, list) else set()
        unread = "seen" not in flags_lower
        if not unread:
            continue
        dt = _parse_mail_date(row.get("date"), default_tz=now.tzinfo or timezone.utc)
        if dt is not None and dt < cutoff:
            continue
        sender = _format_himalaya_addr(row.get("from"))
        subject = str(row.get("subject") or "").strip()
        msg_id = str(row.get("id") or "")
        out.append(MailEnvelope(
            msg_id=msg_id,
            sender=sender,
            subject=subject,
            received_at=dt,
            unread=True,
            source_backend="himalaya",
        ))
    return out


def _read_mail_gog_detailed(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
) -> tuple[list[MailEnvelope], Optional[str], bool]:
    binary = find_binary("gog")
    if not binary:
        return [], "gog binary not found", False
    days = max(1, (cfg.lookback_hours + 23) // 24)
    cmd = [
        binary,
        "gmail",
        "search",
        f"is:unread newer_than:{days}d",
        "--max",
        str(cfg.max_messages),
        "--json",
        "--results-only",
        "--gmail-no-send",
        "--enable-commands=gmail.search",
    ]
    if cfg.account:
        cmd.extend(["--account", cfg.account])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=20,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], str(exc), False
    if proc.returncode != 0:
        err_text = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return [], err_text[:220], False
    raw_out = (proc.stdout or "").strip()
    if raw_out:
        parsed_raw = loads_json_tolerant(raw_out, default=None)
        if parsed_raw is None:
            return [], "gog returned unparseable JSON output", False
        raw_items = (
            parsed_raw
            if isinstance(parsed_raw, list)
            else (parsed_raw.get("threads") or parsed_raw.get("messages") or [] if isinstance(parsed_raw, dict) else [])
        )
        raw_count = len(raw_items) if isinstance(raw_items, list) else 0
    else:
        raw_count = 0
    truncated = raw_count >= cfg.max_messages
    return parse_gog_gmail(proc.stdout, now_dt=now_dt), None, truncated


def read_mail_gog(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
) -> tuple[list[MailEnvelope], Optional[str]]:
    items, err, _truncated = _read_mail_gog_detailed(cfg, now_dt=now_dt)
    return items, err


def parse_gog_gmail(raw_json: str, *, now_dt: Optional[datetime] = None) -> list[MailEnvelope]:
    now = now_dt or datetime.now().astimezone()
    data = loads_json_tolerant(raw_json, default=[])
    items = data if isinstance(data, list) else (data.get("threads") or data.get("messages") or [] if isinstance(data, dict) else [])
    out: list[MailEnvelope] = []
    for row in items:
        if not isinstance(row, dict):
            continue
        dt = _parse_mail_date(row.get("date") or row.get("internalDate"), default_tz=now.tzinfo or timezone.utc)
        out.append(MailEnvelope(
            msg_id=str(row.get("id") or row.get("threadId") or ""),
            sender=str(row.get("from") or row.get("sender") or "").strip(),
            subject=str(row.get("subject") or "").strip(),
            received_at=dt,
            unread=True,
            source_backend="gog",
        ))
    return out


def _extract_imap_uidvalidity(conn: Any) -> str:
    """Extract numeric ``UIDVALIDITY`` from an ``imaplib`` connection after ``EXAMINE``."""
    if hasattr(conn, "response"):
        try:
            _typ, vals = conn.response("UIDVALIDITY")
            if isinstance(vals, (list, tuple)):
                for v in vals:
                    if isinstance(v, (bytes, bytearray)):
                        s = v.decode("ascii", errors="ignore").strip()
                        if s.isdigit():
                            return s
                        m = _UIDVALIDITY_RE.search(bytes(v))
                        if m:
                            return m.group(1).decode("ascii", errors="ignore")
                    elif isinstance(v, int):
                        return str(v)
        except Exception:
            pass
    untagged = getattr(conn, "untagged_responses", None)
    if isinstance(untagged, dict):
        for bucket in ("UIDVALIDITY", "OK"):
            entries = untagged.get(bucket)
            if not isinstance(entries, (list, tuple)):
                continue
            for item in entries:
                raw = item if isinstance(item, (bytes, bytearray)) else str(item or "").encode("ascii", errors="ignore")
                if bucket == "UIDVALIDITY":
                    s = bytes(raw).decode("ascii", errors="ignore").strip()
                    if s.isdigit():
                        return s
                m = _UIDVALIDITY_RE.search(bytes(raw))
                if m:
                    return m.group(1).decode("ascii", errors="ignore")
    return ""


def _read_mail_imap_detailed(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
    multi_account: bool = False,
) -> tuple[list[MailEnvelope], Optional[str], bool]:
    acct = cfg.account.strip()
    host, user, password, port = resolve_imap_account_secrets(
        cfg,
        acct,
        environ=env,
        multi_account=multi_account,
    )
    if not (host and user and password):
        acct_note = f" for account '{acct}'" if acct else ""
        return [], f"missing profile secrets{acct_note} ({cfg.imap_host_env}, {cfg.imap_user_env}, {cfg.imap_pass_env})", False

    now = now_dt or datetime.now().astimezone()
    cutoff = now - timedelta(hours=max(1, cfg.lookback_hours))
    conn: Optional[imaplib.IMAP4_SSL] = None
    try:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=create_verified_ssl_context(), timeout=15)
        conn.login(user, password)
        status, _ = conn.select(cfg.folder, readonly=True)
        if status != "OK":
            return [], f"could not open folder {cfg.folder!r} read-only", False
        uidvalidity = _extract_imap_uidvalidity(conn)
        status, data = conn.uid("search", None, "UNSEEN")
        if status != "OK" or not data or not data[0]:
            return [], None, False
        all_uids = data[0].split()
        truncated = len(all_uids) > cfg.max_messages
        msg_uids = all_uids[-cfg.max_messages:]
        envelopes: list[MailEnvelope] = []
        for raw_uid in reversed(msg_uids):
            try:
                st, fetched = conn.uid("fetch", raw_uid, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
                if st != "OK" or not fetched:
                    continue
                header_bytes = b""
                for part in fetched:
                    if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                        header_bytes = bytes(part[1])
                        break
                sender, subject, dt = _parse_rfc822_headers(header_bytes, default_tz=now.tzinfo or timezone.utc)
                if dt is not None and dt < cutoff:
                    continue
                uid_str = raw_uid.decode("ascii", errors="ignore").strip()
                stable_id = f"{uidvalidity}:{uid_str}" if (uidvalidity and uid_str) else uid_str
                envelopes.append(MailEnvelope(
                    msg_id=stable_id,
                    sender=sender,
                    subject=subject,
                    received_at=dt,
                    unread=True,
                    source_backend="imap",
                    folder=cfg.folder or "INBOX",
                ))
            except Exception:
                continue
        return envelopes, None, truncated
    except Exception as exc:
        return [], str(exc)[:220], False
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass


def read_mail_imap(
    cfg: MailConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
    multi_account: bool = False,
) -> tuple[list[MailEnvelope], Optional[str]]:
    items, err, _truncated = _read_mail_imap_detailed(
        cfg,
        now_dt=now_dt,
        env=env,
        multi_account=multi_account,
    )
    return items, err


def _format_himalaya_addr(raw: Any) -> str:
    if isinstance(raw, dict):
        name = str(raw.get("name") or "").strip()
        addr = str(raw.get("addr") or raw.get("email") or "").strip()
        if name and addr:
            return f"{name} <{addr}>"
        return addr or name
    return str(raw or "").strip()


def _decode_mime_header(value: str) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            enc = (charset or "utf-8").strip() or "utf-8"
            try:
                parts.append(chunk.decode(enc, errors="replace"))
            except (LookupError, UnicodeDecodeError):
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts).strip()


def _parse_rfc822_headers(raw: bytes, *, default_tz: Any) -> tuple[str, str, Optional[datetime]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
    headers: dict[str, str] = {}
    current_key = ""
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and current_key:
            headers[current_key] = f"{headers[current_key]} {line.strip()}".strip()
        elif ":" in line:
            k, v = line.split(":", 1)
            current_key = k.strip().lower()
            headers[current_key] = v.strip()
    sender = _decode_mime_header(headers.get("from", ""))
    subject = _decode_mime_header(headers.get("subject", ""))
    dt = _parse_mail_date(headers.get("date"), default_tz=default_tz)
    return sender, subject, dt


def _parse_mail_date(raw: Any, *, default_tz: Any) -> Optional[datetime]:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        ts = float(raw)
        if abs(ts) >= 1e11:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(default_tz)
        except (OSError, OverflowError, ValueError):
            return None
    text = str(raw).strip()
    if not text:
        return None
    if text.isdigit() and len(text) in {10, 13}:
        try:
            ts = int(text) / (1000.0 if len(text) == 13 else 1.0)
            return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(default_tz)
        except (OSError, OverflowError, ValueError):
            pass
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=default_tz)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=default_tz)
    except (TypeError, ValueError, IndexError):
        return None


# ── Read-only contact warmup header scan (0 LLM tokens, never fetches bodies) ──


def parse_himalaya_warmup_headers(
    raw_json: str,
    *,
    now_dt: Optional[datetime] = None,
) -> list[tuple[str, Optional[datetime]]]:
    """Parse ``(From, Date)`` pairs from both read & unread Himalaya envelopes."""
    now = now_dt or datetime.now().astimezone()
    data = loads_json_tolerant(raw_json, default=[])
    if not isinstance(data, list):
        return []
    out: list[tuple[str, Optional[datetime]]] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        sender = _format_himalaya_addr(row.get("from"))
        if not sender:
            continue
        dt = _parse_mail_date(row.get("date"), default_tz=now.tzinfo or timezone.utc)
        out.append((sender, dt))
    return out


def _read_single_account_warmup_headers(
    cfg: MailConfig,
    *,
    limit: int,
    now: datetime,
    environ: Optional[Mapping[str, str]],
    multi_account: bool = False,
) -> tuple[list[tuple[str, Optional[datetime]]], str, Optional[str]]:
    order: list[str]
    acct = cfg.account.strip()
    if cfg.backend != "auto":
        order = [cfg.backend]
    else:
        order = []
        host, user, password, _port = resolve_imap_account_secrets(
            cfg,
            acct,
            environ=environ,
            multi_account=multi_account,
        )
        if host and user and password:
            order.append("imap")
        if find_binary("himalaya"):
            order.append("himalaya")
        if find_binary("gog"):
            order.append("gog")

    if not order:
        return [], "none", "No email backend configured/found for read-only warmup."

    cap = max(10, min(int(limit), 200))
    last_err: Optional[str] = None
    for backend in order:
        if backend == "himalaya":
            binary = find_binary("himalaya")
            if not binary:
                last_err = "himalaya binary not found"
                continue
            cmd = [
                binary, "envelope", "list",
                "--folder", cfg.folder,
                "--page-size", str(cap),
                "--output", "json",
                "--quiet",
            ]
            if cfg.account:
                cmd.extend(["--account", cfg.account])
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                last_err = f"himalaya: {exc}"
                continue
            if proc.returncode != 0:
                last_err = f"himalaya: {(proc.stderr or proc.stdout or f'exit {proc.returncode}').strip()[:180]}"
                continue
            return parse_himalaya_warmup_headers(proc.stdout, now_dt=now), "himalaya", None

        if backend == "imap":
            host, user, password, port = resolve_imap_account_secrets(
                cfg,
                acct,
                environ=environ,
                multi_account=multi_account,
            )
            if not (host and user and password):
                last_err = f"imap: missing profile secrets ({cfg.imap_host_env}, {cfg.imap_user_env}, {cfg.imap_pass_env})"
                continue
            conn: Optional[imaplib.IMAP4_SSL] = None
            try:
                conn = imaplib.IMAP4_SSL(host, port, ssl_context=create_verified_ssl_context(), timeout=15)
                conn.login(user, password)
                st, _ = conn.select(cfg.folder, readonly=True)
                if st != "OK":
                    last_err = f"imap: could not EXAMINE {cfg.folder!r}"
                    continue
                st, data = conn.uid("search", None, "ALL")
                if st != "OK" or not data or not data[0]:
                    return [], "imap", None
                msg_uids = data[0].split()[-cap:]
                headers_out: list[tuple[str, Optional[datetime]]] = []
                for raw_uid in reversed(msg_uids):
                    try:
                        fst, fetched = conn.uid("fetch", raw_uid, "(BODY.PEEK[HEADER.FIELDS (FROM DATE)])")
                        if fst != "OK" or not fetched:
                            continue
                        raw_bytes = b""
                        for part in fetched:
                            if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                                raw_bytes = bytes(part[1])
                                break
                        sender, _subj, dt = _parse_rfc822_headers(raw_bytes, default_tz=now.tzinfo or timezone.utc)
                        if sender:
                            headers_out.append((sender, dt))
                    except Exception:
                        continue
                return headers_out, "imap", None
            except Exception as exc:
                last_err = f"imap: {str(exc)[:180]}"
                continue
            finally:
                if conn is not None:
                    try:
                        conn.logout()
                    except Exception:
                        pass

        if backend == "gog":
            binary = find_binary("gog")
            if not binary:
                last_err = "gog binary not found"
                continue
            cmd = [
                binary, "gmail", "search", "newer_than:60d",
                "--max", str(cap),
                "--json", "--results-only",
                "--gmail-no-send",
                "--enable-commands=gmail.search",
            ]
            if cfg.account:
                cmd.extend(["--account", cfg.account])
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                last_err = f"gog: {exc}"
                continue
            if proc.returncode != 0:
                last_err = f"gog: {(proc.stderr or proc.stdout or f'exit {proc.returncode}').strip()[:180]}"
                continue
            envs = parse_gog_gmail(proc.stdout, now_dt=now)
            return [(e.sender, e.received_at) for e in envs if e.sender], "gog", None

    return [], order[0], last_err


def read_recent_headers_for_warmup(
    cfg: MailConfig,
    *,
    limit: int = 100,
    now_dt: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[list[tuple[str, Optional[datetime]]], str, Optional[str]]:
    """Strictly read-only ``From`` + ``Date`` header scan for VIP contact warmup.

    NEVER fetches message bodies and NEVER sets ``\\Seen``.
    """
    if not cfg.enabled:
        return [], "disabled", None
    now = now_dt or datetime.now().astimezone()
    environ = env
    accounts = cfg.effective_accounts()
    if len(accounts) <= 1:
        acct = accounts[0] if accounts else ""
        return _read_single_account_warmup_headers(
            replace(cfg, account=acct, accounts=()),
            limit=limit,
            now=now,
            environ=environ,
            multi_account=False,
        )

    all_headers: list[tuple[str, Optional[datetime]]] = []
    backends: list[str] = []
    errors: list[str] = []
    for acct in accounts:
        items, backend, err = _read_single_account_warmup_headers(
            replace(cfg, account=acct, accounts=()),
            limit=limit,
            now=now,
            environ=environ,
            multi_account=True,
        )
        if backend and backend not in backends:
            backends.append(backend)
        if err:
            errors.append(f"[{acct or 'default'}] {err}")
        else:
            all_headers.extend(items)
    return all_headers, ("+".join(backends) if backends else "none"), ("; ".join(errors) if errors else None)
