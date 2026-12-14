"""Strictly read-only RFC 2177 IMAP IDLE watcher for near-instant mail alerts.

Production reliability invariants:
- ALWAYS opens the mailbox with ``EXAMINE`` (``conn.select(folder, readonly=True)``) so
  the IMAP server itself forbids setting ``\\Seen`` or modifying any message.
- Portable zero-poisoning wait: uses ``select.select`` + ``SSLSocket.pending()`` +
  buffered-reader checks instead of short ``socket.settimeout()`` loops on
  ``conn.readline()``, preventing Python 3.11-3.13 ``OSError: cannot read from timed out object``.
- NAT / firewall / macOS-sleep resilience:
  - Enables OS-level TCP Keepalive (``SO_KEEPALIVE``, 60s idle / 15s interval / 4 probes)
    so home routers (e.g. FritzBox) and ISP NATs never silently drop idle connections.
  - Renews ``IDLE`` every 8 minutes (``renew_seconds=480``) via RFC 3501 read-only
    ``EXAMINE`` to verify end-to-end TLS liveness and re-sync authoritative ``EXISTS`` +
    ``UIDNEXT``.
  - Detects wall-clock sleep/wake jumps and exits ``IDLE`` immediately to re-verify.
- Zero missed emails across deletes, renewals, slow scans, or reconnects:
  - Tracks strictly monotonic ``UIDNEXT`` across renewals, post-scan checks, and
    reconnects so delete-then-receive sequences or brief network drops never swallow mail.
  - Inspects untagged ``EXISTS`` / ``EXPUNGE`` lines during ``IDLE`` entry AND ``DONE`` drain.
- Credentials are resolved strictly through Hermes's profile-scoped
  ``agent.secret_scope.get_secret`` (``LOOKOUT_IMAP_HOST``, ``LOOKOUT_IMAP_USER``,
  ``LOOKOUT_IMAP_PASSWORD``, optional ``LOOKOUT_IMAP_PORT`` or per-account
  ``LOOKOUT_IMAP_*_<ACCOUNT>``), never reading third-party CLI configs or keychains,
  never logged and never written to disk.
- Cleanly stops within <= 2 seconds on ``stop()`` / plugin unload (no leaked threads or FDs).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import imaplib
import logging
import re
import select
import socket
import ssl
import threading
import time
from typing import Any, Callable, Mapping, Optional

from .config import (
    CommsConfig,
    MailConfig,
    create_verified_ssl_context,
    resolve_imap_account_secrets,
    sanitize_error_message,
)


def default_imap_ssl_factory(host: str, port: int, *, timeout: float = 20.0) -> imaplib.IMAP4_SSL:
    """Connect over IMAPS with mandatory TLS certificate and hostname verification."""
    return imaplib.IMAP4_SSL(host, port, ssl_context=create_verified_ssl_context(), timeout=timeout)

logger = logging.getLogger("hermes_lookout_comms.imap_idle")

_EXISTS_RE = re.compile(rb"^\*\s+(\d+)\s+EXISTS\b", re.IGNORECASE)
_EXPUNGE_RE = re.compile(rb"^\*\s+(\d+)\s+EXPUNGE\b", re.IGNORECASE)
_BYE_RE = re.compile(rb"^\*\s+BYE\b", re.IGNORECASE)
_UIDNEXT_RE = re.compile(rb"UIDNEXT\s+(\d+)", re.IGNORECASE)
_UIDVALIDITY_RE = re.compile(rb"UIDVALIDITY\s+(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class ImapCredentials:
    host: str
    port: int
    user: str
    password: str
    source: str  # "env" | "himalaya:<account>"


@dataclass(frozen=True)
class IdleWatcherSnapshot:
    running: bool
    connected: bool
    host: str
    source: str
    last_event_ts: Optional[int]
    events_seen: int
    last_error: str
    reconnects: int = 0
    last_uidnext: Optional[int] = None


def resolve_imap_credentials(
    cfg: MailConfig,
    *,
    env: Optional[Mapping[str, str]] = None,
    multi_account: bool = False,
) -> tuple[Optional[ImapCredentials], Optional[str]]:
    """Resolve IMAP TLS credentials strictly via Hermes's profile-scoped ``secret_scope``.

    Reads ``LOOKOUT_IMAP_HOST``, ``LOOKOUT_IMAP_USER``, ``LOOKOUT_IMAP_PASSWORD`` (and
    optional ``LOOKOUT_IMAP_PORT``, with per-account ``_<ACCOUNT>`` overrides and legacy
    ``PROACTIVE_IMAP_*`` fallback). Never reads third-party CLI config files or keychains.
    """
    acct = (cfg.account or "").strip()
    is_multi = bool(multi_account or len(cfg.accounts) > 1)
    env_host, env_user, env_pass, port = resolve_imap_account_secrets(
        cfg,
        acct,
        environ=env,
        multi_account=is_multi,
    )
    if env_host and env_user and env_pass:
        src = f"env:{acct}" if acct else "env"
        return ImapCredentials(host=env_host, port=port, user=env_user, password=env_pass, source=src), None

    acct_hint = f" for account '{acct}'" if acct else ""
    return (
        None,
        (
            f"Configure {cfg.imap_host_env}, {cfg.imap_user_env}, and {cfg.imap_pass_env}{acct_hint} "
            "(via Hermes profile secrets / .env) to enable IMAP IDLE."
        ),
    )


def parse_exists_count(line: bytes) -> Optional[int]:
    """Parse ``* <N> EXISTS`` push notification line from an IMAP server."""
    m = _EXISTS_RE.match((line or b"").strip())
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def is_expunge_line(line: bytes) -> bool:
    """Return True for ``* <seq> EXPUNGE`` (RFC 3501 mailbox shrink notification)."""
    return bool(_EXPUNGE_RE.match((line or b"").strip()))


def enable_tcp_keepalive(sock: Any, *, idle_sec: int = 60, interval_sec: int = 15, count: int = 4) -> bool:
    """Enable OS-level TCP keepalive on an IMAP socket (macOS & Linux, strictly fail-open)."""
    if sock is None or not hasattr(sock, "setsockopt"):
        return False
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        return False
    idle_opt = getattr(socket, "TCP_KEEPIDLE", getattr(socket, "TCP_KEEPALIVE", None))
    if idle_opt is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, idle_opt, int(idle_sec))
        except OSError:
            pass
    if hasattr(socket, "TCP_KEEPINTVL"):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, int(interval_sec))
        except OSError:
            pass
    if hasattr(socket, "TCP_KEEPCNT"):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, int(count))
        except OSError:
            pass
    return True


def _extract_imap_int_response(conn: Any, key: str, pattern: re.Pattern[bytes]) -> Optional[int]:
    """Read an integer mailbox metadata item (e.g. ``UIDNEXT``, ``UIDVALIDITY``) from ``imaplib``."""
    if hasattr(conn, "response"):
        try:
            _typ, vals = conn.response(key)
            if isinstance(vals, (list, tuple)):
                for v in vals:
                    if isinstance(v, (bytes, bytearray)):
                        s = v.decode("ascii", errors="ignore").strip()
                        if s.isdigit():
                            return int(s)
                        m = pattern.search(bytes(v))
                        if m:
                            return int(m.group(1))
                    elif isinstance(v, int):
                        return v
        except Exception:
            pass
    untagged = getattr(conn, "untagged_responses", None)
    if isinstance(untagged, dict):
        for bucket in (key, "OK"):
            entries = untagged.get(bucket)
            if not isinstance(entries, (list, tuple)):
                continue
            for item in entries:
                raw = item if isinstance(item, (bytes, bytearray)) else str(item or "").encode("ascii", errors="ignore")
                if bucket == key:
                    s = bytes(raw).decode("ascii", errors="ignore").strip()
                    if s.isdigit():
                        return int(s)
                m = pattern.search(bytes(raw))
                if m:
                    return int(m.group(1))
    return None


def _examine_mailbox(conn: Any, folder: str) -> tuple[int, Optional[int], Optional[int]]:
    """Run strictly read-only ``EXAMINE <folder>`` and return ``(exists, uidnext, uidvalidity)``."""
    status, data = conn.select(folder, readonly=True)
    if status != "OK":
        raise RuntimeError(f"EXAMINE {folder} failed: {status}")
    exists = 0
    if data and isinstance(data[0], (bytes, bytearray)):
        try:
            exists = int(data[0].decode("ascii", errors="ignore").strip())
        except ValueError:
            exists = 0
    uidnext = _extract_imap_int_response(conn, "UIDNEXT", _UIDNEXT_RE)
    uidvalidity = _extract_imap_int_response(conn, "UIDVALIDITY", _UIDVALIDITY_RE)
    return exists, uidnext, uidvalidity


def _wait_for_readable(conn: Any, sock: Any, timeout: float) -> bool:
    """Wait up to ``timeout`` seconds for incoming IMAP bytes without poisoning ``SocketIO``.

    Checks all three buffering layers cleanly before sleeping in ``select.select``:
    1. Python 3.14 ``imaplib.IMAP4._readbuf`` (already-read chunk list)
    2. Python 3.11-3.13 ``conn.file`` / mock ``conn._rfile`` via non-blocking ``peek(1)``
    3. OpenSSL ``SSLSocket.pending()`` (decrypted TLS bytes waiting in OpenSSL buffer)
    4. Kernel readability via ``select.select([sock], [], [], timeout)``
    """
    has_readbuf = hasattr(conn, "_readbuf")
    readbuf = getattr(conn, "_readbuf", None) if has_readbuf else None
    if isinstance(readbuf, list) and any(bool(chunk) for chunk in readbuf):
        return True

    if sock is None:
        return True

    # Python 3.14+ imaplib uses ``_readbuf`` and emits RuntimeWarning if ``conn.file`` is accessed.
    # Only touch ``conn.file`` / mock ``conn._rfile`` when ``_readbuf`` is absent (Python 3.11-3.13 / mocks).
    rfile = None if has_readbuf else (getattr(conn, "file", None) or getattr(conn, "_rfile", None))
    if rfile is not None and hasattr(rfile, "peek"):
        prev_timeout = sock.gettimeout() if hasattr(sock, "gettimeout") else None
        try:
            if hasattr(sock, "setblocking"):
                sock.setblocking(False)
            try:
                peeked = rfile.peek(1)
                if peeked:
                    return True
            except (BlockingIOError, ssl.SSLWantReadError):
                pass
        finally:
            if hasattr(sock, "settimeout"):
                try:
                    sock.settimeout(prev_timeout if prev_timeout is not None else 20.0)
                except OSError:
                    pass

    if hasattr(sock, "pending"):
        try:
            if sock.pending() > 0:
                return True
        except Exception:
            pass

    try:
        readable, _, _ = select.select([sock], [], [], max(0.05, float(timeout)))
        return bool(readable)
    except (OSError, ValueError) as exc:
        raise ConnectionError(f"IMAP socket select failed: {exc}") from exc


def _close_imap_safely(conn: Any) -> None:
    """Close IMAP session and underlying socket cleanly with a short timeout (zero FD leaks)."""
    sock = conn.socket() if hasattr(conn, "socket") else None
    if sock is not None and hasattr(sock, "settimeout"):
        try:
            sock.settimeout(3.0)
        except OSError:
            pass
    try:
        conn.logout()
    except Exception:
        pass
    if hasattr(conn, "shutdown"):
        try:
            conn.shutdown()
        except Exception:
            pass
    if sock is not None and hasattr(sock, "close"):
        try:
            sock.close()
        except Exception:
            pass


class ImapIdleWatcher:
    """Background RFC 2177 IMAP IDLE watcher (strictly read-only via ``EXAMINE``)."""

    def __init__(
        self,
        *,
        get_mail_config: Callable[[], MailConfig],
        on_new_mail: Callable[[], None],
        cred_resolver: Callable[[MailConfig], tuple[Optional[ImapCredentials], Optional[str]]] = resolve_imap_credentials,
        imap_factory: Callable[[str, int], Any] = default_imap_ssl_factory,
        renew_seconds: float = 480.0,
        debounce_seconds: float = 2.0,
        poll_slice_seconds: float = 2.0,
        initial_backoff_seconds: float = 3.0,
    ) -> None:
        self._get_mail_config = get_mail_config
        self._on_new_mail = on_new_mail
        self._cred_resolver = cred_resolver
        self._imap_factory = imap_factory
        self._renew_seconds = max(5.0, float(renew_seconds))
        self._debounce_seconds = max(0.0, float(debounce_seconds))
        self._poll_slice_seconds = max(0.05, min(float(poll_slice_seconds), 5.0))
        self._initial_backoff_seconds = max(0.05, float(initial_backoff_seconds))

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._generation = 0
        self._connected = False
        self._host = ""
        self._source = ""
        self._last_event_ts: Optional[int] = None
        self._events_seen = 0
        self._reconnects = 0
        self._last_error = ""
        self._has_established_once = False
        self._last_uidnext: Optional[int] = None
        self._last_uidvalidity: Optional[int] = None
        self._active_conn: Any = None

    def start(self) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._generation += 1
            gen = self._generation
            self._stop_event = threading.Event()
            self._last_error = ""
            t = threading.Thread(
                target=self._run_loop,
                args=(self._stop_event, gen),
                name="hermes-lookout-comms-imap-idle",
                daemon=True,
            )
            self._thread = t
            t.start()
            return True

    def stop(self, *, join_timeout: float = 0.0) -> Optional[threading.Thread]:
        with self._lock:
            ev = self._stop_event
            ev.set()
            self._generation += 1
            self._connected = False
            t = self._thread
            self._thread = None
            conn = self._active_conn
            self._active_conn = None
        if conn is not None:
            _close_imap_safely(conn)
        if join_timeout > 0 and t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=float(join_timeout))
        return t

    def snapshot(self) -> IdleWatcherSnapshot:
        with self._lock:
            running = self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()
            return IdleWatcherSnapshot(
                running=running,
                connected=self._connected if running else False,
                host=self._host,
                source=self._source,
                last_event_ts=self._last_event_ts,
                events_seen=self._events_seen,
                last_error=self._last_error,
                reconnects=self._reconnects,
                last_uidnext=self._last_uidnext,
            )

    def _set_state(
        self,
        *,
        connected: Optional[bool] = None,
        host: Optional[str] = None,
        source: Optional[str] = None,
        last_error: Optional[str] = None,
        event_ts: Optional[int] = None,
        reconnect_inc: bool = False,
        uidnext: Optional[int] = None,
        gen: Optional[int] = None,
    ) -> None:
        with self._lock:
            if gen is not None and gen != self._generation:
                return
            if connected is not None:
                self._connected = connected
            if host is not None:
                self._host = host
            if source is not None:
                self._source = source
            if last_error is not None:
                self._last_error = last_error
            if event_ts is not None:
                self._last_event_ts = event_ts
                self._events_seen += 1
            if reconnect_inc:
                self._reconnects += 1
            if uidnext is not None:
                self._last_uidnext = uidnext

    def _has_uidnext_advanced(
        self,
        cur_uidnext: Optional[int],
        cur_uidvalidity: Optional[int],
        *,
        fallback_when_missing: bool = False,
    ) -> bool:
        prev_uidnext = self._last_uidnext
        prev_uidvalidity = self._last_uidvalidity
        if cur_uidvalidity is not None and prev_uidvalidity is not None and cur_uidvalidity != prev_uidvalidity:
            return True
        if cur_uidnext is not None and prev_uidnext is not None:
            return cur_uidnext > prev_uidnext
        return fallback_when_missing

    def _update_uid_markers(
        self,
        uidnext: Optional[int],
        uidvalidity: Optional[int],
        *,
        gen: Optional[int] = None,
    ) -> None:
        with self._lock:
            if gen is not None and gen != self._generation:
                return
            if uidnext is not None:
                self._last_uidnext = uidnext
            if uidvalidity is not None:
                self._last_uidvalidity = uidvalidity

    def _fire_new_mail(
        self,
        *,
        reason: str,
        host: str,
        stop_event: threading.Event,
        gen: Optional[int] = None,
    ) -> bool:
        """Record event, apply debounce, and invoke callback with explicit error logging."""
        if stop_event.is_set():
            return False
        self._set_state(event_ts=int(time.time()), gen=gen)
        logger.info("IMAP IDLE wake (%s) on %s", reason, host)
        if self._debounce_seconds > 0 and stop_event.wait(self._debounce_seconds):
            return False
        if stop_event.is_set():
            return False
        try:
            self._on_new_mail()
        except Exception as exc:
            logger.warning("IMAP IDLE callback error on %s: %s: %s", host, type(exc).__name__, str(exc)[:160])
        return not stop_event.is_set()

    def _run_catchup_rounds(
        self,
        *,
        conn: Any,
        creds: ImapCredentials,
        folder: str,
        initial_reason: str,
        last_exists: int,
        stop_event: threading.Event,
        gen: Optional[int] = None,
        max_rounds: int = 3,
    ) -> tuple[bool, int, bool]:
        """Run bounded scan catch-up rounds without consuming unscanned UIDNEXT advances (M08).

        Returns ``(continue_session, updated_last_exists, pending_catchup)``.
        """
        reason = initial_reason
        cur_exists = last_exists
        for round_idx in range(max(1, int(max_rounds))):
            if not self._fire_new_mail(reason=reason, host=creds.host, stop_event=stop_event, gen=gen):
                return False, cur_exists, False
            prev_exists = cur_exists
            after_exists, after_uidnext, after_uidvalidity = _examine_mailbox(conn, folder)
            arrived_during_scan = self._has_uidnext_advanced(
                after_uidnext,
                after_uidvalidity,
                fallback_when_missing=(after_exists > prev_exists),
            )
            if not arrived_during_scan:
                cur_exists = after_exists
                self._update_uid_markers(after_uidnext, after_uidvalidity, gen=gen)
                return True, cur_exists, False
            if round_idx < max_rounds - 1:
                cur_exists = after_exists
                self._update_uid_markers(after_uidnext, after_uidvalidity, gen=gen)
                reason = "arrived_during_scan"
                continue
            # Final bounded round still saw a newer UIDNEXT: keep the previously scanned
            # UIDNEXT marker so the next cycle detects and scans the pending advance (M08).
            return True, prev_exists, True
        return True, cur_exists, False

    def _is_stale_worker(self, stop_event: threading.Event, gen: Optional[int]) -> bool:
        """Return True if this worker has been stopped or superseded by a newer generation (H11)."""
        with self._lock:
            return stop_event.is_set() or (gen is not None and gen != self._generation)

    def _run_loop(self, stop_event: threading.Event, gen: int) -> None:
        backoff = self._initial_backoff_seconds
        while not stop_event.is_set():
            try:
                cfg = self._get_mail_config()
            except Exception as exc:
                err_text = f"{type(exc).__name__}: {sanitize_error_message(exc)}"
                self._set_state(connected=False, last_error=err_text, gen=gen)
                logger.warning("IMAP IDLE config error (%s); retrying in %.1fs", err_text, backoff)
                if stop_event.wait(backoff):
                    return
                backoff = min(300.0, max(0.02, backoff * 2.0))
                continue

            if self._is_stale_worker(stop_event, gen):
                return
            if not cfg.enabled or not cfg.realtime_idle:
                self._set_state(connected=False, gen=gen)
                return

            try:
                creds, err = self._cred_resolver(cfg)
            except Exception as exc:
                if self._is_stale_worker(stop_event, gen):
                    return
                # R17: Never emit raw str(exc) from credential resolvers into status or logs.
                err_text = f"Credential resolver error ({type(exc).__name__})"
                self._set_state(connected=False, last_error=err_text, gen=gen)
                logger.warning("IMAP IDLE %s; retrying in %.1fs", err_text, backoff)
                if stop_event.wait(backoff):
                    return
                backoff = min(300.0, max(0.02, backoff * 2.0))
                continue

            if self._is_stale_worker(stop_event, gen):
                return

            if err or creds is None:
                safe_err = sanitize_error_message(err) if err else "No IMAP credentials available"
                self._set_state(connected=False, last_error=safe_err, gen=gen)
                wait_s = min(300.0, max(self._initial_backoff_seconds, backoff))
                if stop_event.wait(wait_s):
                    return
                backoff = min(300.0, max(0.02, backoff * 2.0))
                continue

            self._set_state(host=creds.host, source=creds.source, gen=gen)
            session_started = time.monotonic()
            try:
                self._watch_session(creds=creds, folder=cfg.folder or "INBOX", stop_event=stop_event, gen=gen)
                backoff = self._initial_backoff_seconds
            except Exception as exc:
                if stop_event.is_set():
                    break
                elapsed = time.monotonic() - session_started
                if elapsed >= 60.0:
                    backoff = self._initial_backoff_seconds
                safe_detail = sanitize_error_message(exc, secrets=(creds.password,))
                err_text = f"{type(exc).__name__}: {safe_detail}" if safe_detail else type(exc).__name__
                self._set_state(connected=False, last_error=err_text, reconnect_inc=True, gen=gen)
                logger.warning(
                    "IMAP IDLE disconnected from %s after %.0fs (%s); retrying in %.0fs",
                    creds.host,
                    elapsed,
                    err_text,
                    backoff,
                )
                if stop_event.wait(backoff):
                    return
                backoff = min(300.0, max(0.02, backoff * 2.0))

        self._set_state(connected=False, gen=gen)

    def _watch_session(
        self,
        *,
        creds: ImapCredentials,
        folder: str,
        stop_event: threading.Event,
        gen: Optional[int] = None,
    ) -> None:
        if self._is_stale_worker(stop_event, gen):
            return
        conn = self._imap_factory(creds.host, creds.port)
        with self._lock:
            if stop_event.is_set() or (gen is not None and gen != self._generation):
                _close_imap_safely(conn)
                return
            self._active_conn = conn
        try:
            sock = conn.socket() if hasattr(conn, "socket") else None
            enable_tcp_keepalive(sock)

            conn.login(creds.user, creds.password)
            if stop_event.is_set():
                return
            # Optional RFC 2971 IMAP ID (fail-open for servers that require or ignore client ID)
            _send_imap_id_safe(conn)
            # CRITICAL: readonly=True sends IMAP EXAMINE — server-enforced read-only!
            last_exists, cur_uidnext, cur_uidvalidity = _examine_mailbox(conn, folder)
            if stop_event.is_set():
                return
            is_reconnect = self._has_established_once
            missed_during_drop = (
                is_reconnect
                and self._has_uidnext_advanced(cur_uidnext, cur_uidvalidity, fallback_when_missing=True)
            )
            self._has_established_once = True
            self._update_uid_markers(cur_uidnext, cur_uidvalidity, gen=gen)
            self._set_state(connected=True, last_error="", gen=gen)
            logger.info(
                "IMAP IDLE connected to %s (%s, folder=%s, exists=%d, uidnext=%s%s)",
                creds.host,
                creds.source,
                folder,
                last_exists,
                cur_uidnext,
                ", reconnect" if is_reconnect else "",
            )

            pending_catchup = False
            # Reconnect catch-up: if new mail arrived while disconnected, trigger immediately
            # AND preserve any second UIDNEXT advance arriving during the catch-up scan (M08).
            if missed_during_drop and not stop_event.is_set():
                keep_going, last_exists, pending_catchup = self._run_catchup_rounds(
                    conn=conn,
                    creds=creds,
                    folder=folder,
                    initial_reason="reconnect_catchup",
                    last_exists=last_exists,
                    stop_event=stop_event,
                    gen=gen,
                )
                if not keep_going:
                    return

            while not stop_event.is_set():
                tag = conn._new_tag()  # standard imaplib tag bytes
                tag_bytes = tag if isinstance(tag, bytes) else str(tag).encode("ascii")
                triggered = False
                server_bye = False
                try:
                    conn.send(tag_bytes + b" IDLE\r\n")
                    # Skip any untagged server lines (* EXPUNGE / * EXISTS / * OK) arriving before "+ idling"
                    cont = b""
                    pre_triggered = False
                    for _ in range(20):
                        cont = conn.readline()
                        if not cont:
                            raise ConnectionError("IMAP connection closed before IDLE continuation")
                        if cont.startswith(b"+"):
                            break
                        if _BYE_RE.match(cont.strip()):
                            raise ConnectionError("IMAP server sent BYE before IDLE")
                        if is_expunge_line(cont):
                            last_exists = max(0, last_exists - 1)
                            continue
                        pre_exists = parse_exists_count(cont)
                        if pre_exists is not None:
                            if pre_exists > last_exists:
                                pre_triggered = True
                            last_exists = pre_exists
                            continue
                        if cont.startswith(tag_bytes):
                            raise RuntimeError(f"Server rejected IMAP IDLE: {cont[:80]!r}")
                    if not cont.startswith(b"+"):
                        raise RuntimeError(f"Server rejected IMAP IDLE: {cont[:80]!r}")

                    idle_started = time.monotonic()
                    triggered = pre_triggered
                    sock = conn.socket() if hasattr(conn, "socket") else None
                    last_wall = time.time()
                    last_mono = time.monotonic()
                    effective_renew = (
                        min(self._renew_seconds, max(self._debounce_seconds, 0.25))
                        if pending_catchup
                        else self._renew_seconds
                    )

                    while not stop_event.is_set() and not triggered:
                        if (time.monotonic() - idle_started) >= effective_renew:
                            break
                        has_data = _wait_for_readable(conn, sock, self._poll_slice_seconds)
                        now_wall = time.time()
                        now_mono = time.monotonic()
                        wall_jump = (now_wall - last_wall) - (now_mono - last_mono)
                        last_wall, last_mono = now_wall, now_mono
                        if not has_data:
                            # Detect macOS/laptop sleep-wake wall-clock jump and immediately re-verify liveness!
                            if wall_jump > 30.0:
                                logger.info("IMAP IDLE detected system wake jump (%.0fs); renewing session", wall_jump)
                                break
                            continue

                        try:
                            line = conn.readline()
                        except (socket.timeout, TimeoutError) as exc:
                            raise ConnectionError("IMAP IDLE read timed out after socket became readable") from exc
                        if not line:
                            raise ConnectionError("IMAP connection closed by server")
                        if _BYE_RE.match(line.strip()):
                            server_bye = True
                            break
                        if is_expunge_line(line):
                            # RFC 3501: deleted/archived message shrinks mailbox count by 1
                            last_exists = max(0, last_exists - 1)
                            continue
                        new_count = parse_exists_count(line)
                        if new_count is not None:
                            if new_count > last_exists:
                                last_exists = new_count
                                triggered = True
                                break
                            # Mailbox shrunk (deleted/archived); track new baseline without alerting
                            last_exists = new_count

                    # Exit IDLE cleanly (RFC 2177) and preserve any untagged EXISTS/EXPUNGE raced with DONE
                    if stop_event.is_set():
                        try:
                            conn.send(b"DONE\r\n")
                        except Exception:
                            pass
                        return
                    if not server_bye:
                        conn.send(b"DONE\r\n")
                        last_exists, done_triggered, done_bye = _drain_until_tag(
                            conn,
                            tag_bytes,
                            last_exists=last_exists,
                        )
                        if done_bye:
                            raise ConnectionError("IMAP server sent BYE during DONE")
                        if done_triggered:
                            triggered = True
                    else:
                        raise ConnectionError("IMAP server sent BYE")
                finally:
                    # L04: clean up ONLY our owned completed IDLE tag from imaplib.tagged_commands
                    _release_imap_tag(conn, tag, tag_bytes)

                # Re-EXAMINE (strictly read-only RFC 3501): verifies TLS liveness, refreshes EXISTS,
                # and checks strictly monotonic UIDNEXT so delete-then-receive or missed EXISTS are caught!
                post_exists, post_uidnext, post_uidvalidity = _examine_mailbox(conn, folder)
                uid_advanced = self._has_uidnext_advanced(post_uidnext, post_uidvalidity, fallback_when_missing=False)
                last_exists = post_exists
                self._update_uid_markers(post_uidnext, post_uidvalidity, gen=gen)

                if triggered or uid_advanced or pending_catchup:
                    reason = (
                        "exists_push"
                        if triggered
                        else ("pending_catchup" if pending_catchup and not uid_advanced else "uidnext_renew_catchup")
                    )
                    keep_going, last_exists, pending_catchup = self._run_catchup_rounds(
                        conn=conn,
                        creds=creds,
                        folder=folder,
                        initial_reason=reason,
                        last_exists=last_exists,
                        stop_event=stop_event,
                        gen=gen,
                    )
                    if not keep_going:
                        return
        finally:
            with self._lock:
                if self._active_conn is conn:
                    self._active_conn = None
            self._set_state(connected=False, gen=gen)
            _close_imap_safely(conn)


def _release_imap_tag(conn: Any, tag: Any, tag_bytes: bytes) -> None:
    """Remove only our own completed command tag from stdlib ``imaplib.tagged_commands`` (L04)."""
    tagged = getattr(conn, "tagged_commands", None)
    if not isinstance(tagged, dict):
        return
    for key in (tag, tag_bytes):
        if key in tagged:
            tagged.pop(key, None)


def _send_imap_id_safe(conn: Any, *, version: str = "1.3.2") -> bool:
    """Send RFC 2971 IMAP ``ID`` right after login (strictly fail-open, zero SocketIO poisoning)."""
    if not (hasattr(conn, "_new_tag") and hasattr(conn, "send") and hasattr(conn, "readline")):
        return False
    sock = conn.socket() if hasattr(conn, "socket") else None
    tag: Any = None
    tag_bytes = b""
    try:
        tag = conn._new_tag()
        tag_bytes = tag if isinstance(tag, bytes) else str(tag).encode("ascii")
        payload = (
            tag_bytes
            + f' ID ("name" "hermes-lookout-comms" "version" "{version}" "vendor" "Hermes Lookout")\r\n'.encode("ascii")
        )
        conn.send(payload)
        deadline = time.monotonic() + 5.0
        for _ in range(20):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if sock is not None and not _wait_for_readable(conn, sock, min(1.0, remaining)):
                continue
            line = conn.readline()
            if not line:
                return False
            if line.startswith(tag_bytes):
                return b" OK" in line.upper()
        return False
    except Exception:
        return False
    finally:
        if tag is not None:
            _release_imap_tag(conn, tag, tag_bytes)


def _drain_until_tag(
    conn: Any,
    tag_bytes: bytes,
    *,
    last_exists: int = 0,
    max_lines: int = 500,
) -> tuple[int, bool, bool]:
    """Read lines until the tagged IDLE completion response arrives.

    Returns ``(updated_last_exists, saw_new_mail, saw_bye)`` so untagged events racing
    with ``DONE`` are never silently discarded. Raises :class:`ConnectionError` if the
    tagged completion response does not arrive within *max_lines* so the session reconnects
    cleanly instead of leaving the IMAP protocol stream desynchronized.
    """
    cur_exists = last_exists
    saw_new = False
    saw_bye = False
    for _ in range(max_lines):
        line = conn.readline()
        if not line:
            return cur_exists, saw_new, True
        if line.startswith(tag_bytes):
            return cur_exists, saw_new, saw_bye
        if _BYE_RE.match(line.strip()):
            saw_bye = True
        elif is_expunge_line(line):
            cur_exists = max(0, cur_exists - 1)
        else:
            cnt = parse_exists_count(line)
            if cnt is not None:
                if cnt > cur_exists:
                    saw_new = True
                cur_exists = cnt
    raise ConnectionError("IMAP IDLE DONE tag not received; stream desynchronized")


class MultiImapIdleManager:
    """Manages one read-only :class:`ImapIdleWatcher` per configured mail account."""

    def __init__(
        self,
        *,
        get_mail_config: Callable[[], MailConfig],
        on_new_mail: Callable[[], None],
        cred_resolver: Callable[[MailConfig], tuple[Optional[ImapCredentials], Optional[str]]] = resolve_imap_credentials,
        imap_factory: Callable[[str, int], Any] = default_imap_ssl_factory,
        initial_backoff_seconds: float = 3.0,
    ) -> None:
        self._get_mail_config = get_mail_config
        self._on_new_mail = on_new_mail
        self._cred_resolver = cred_resolver
        self._imap_factory = imap_factory
        self._initial_backoff_seconds = max(0.05, float(initial_backoff_seconds))
        self._lock = threading.RLock()
        self._watchers: dict[str, ImapIdleWatcher] = {}
        self._last_multi: Optional[bool] = None

    def sync(self, cfg: CommsConfig, *, runtime_allowed: bool) -> None:
        with self._lock:
            if not runtime_allowed or cfg.is_off or not cfg.mail.enabled or not cfg.mail.realtime_idle:
                self._last_multi = None
                self.stop()
                return
            want = list(cfg.mail.effective_accounts())
            is_multi = len(want) > 1
            mode_changed = self._last_multi is not None and self._last_multi != is_multi
            self._last_multi = is_multi
            want_set = set(want)
            for acct in list(self._watchers.keys()):
                if acct not in want_set:
                    self._watchers.pop(acct).stop()
            for acct in want:
                watcher = self._watchers.get(acct)
                if watcher is None:
                    def _acct_cfg_factory(name: str = acct) -> MailConfig:
                        base = self._get_mail_config()
                        eff = base.effective_accounts()
                        return replace(base, account=name, accounts=eff if len(eff) > 1 else ())

                    watcher = ImapIdleWatcher(
                        get_mail_config=_acct_cfg_factory,
                        on_new_mail=self._on_new_mail,
                        cred_resolver=self._cred_resolver,
                        imap_factory=self._imap_factory,
                        initial_backoff_seconds=self._initial_backoff_seconds,
                    )
                    self._watchers[acct] = watcher
                elif mode_changed:
                    # Re-resolve credentials immediately when switching single <-> multi account (M09).
                    watcher.stop()
                if not watcher.snapshot().running:
                    watcher.start()

    def stop(self, *, join_timeout: float = 0.0) -> None:
        with self._lock:
            watchers = list(self._watchers.values())
            self._watchers.clear()
        threads: list[threading.Thread] = []
        for watcher in watchers:
            t = watcher.stop()
            if t is not None:
                threads.append(t)
        if join_timeout > 0:
            deadline = time.monotonic() + float(join_timeout)
            for t in threads:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                if t.is_alive() and t is not threading.current_thread():
                    t.join(timeout=rem)

    def snapshots(self) -> dict[str, IdleWatcherSnapshot]:
        with self._lock:
            return {acct: w.snapshot() for acct, w in self._watchers.items()}

    def snapshot(self) -> IdleWatcherSnapshot:
        snaps = self.snapshots()
        if not snaps:
            return IdleWatcherSnapshot(False, False, "", "", None, 0, "")
        if len(snaps) == 1:
            return next(iter(snaps.values()))
        vals = list(snaps.values())
        running = any(s.running for s in vals)
        connected = any(s.connected for s in vals)
        hosts = ", ".join(s.host for s in vals if s.host)
        sources = ", ".join(s.source for s in vals if s.source)
        event_ts_list = [s.last_event_ts for s in vals if s.last_event_ts is not None]
        errors = "; ".join(f"{k or 'default'}: {s.last_error}" for k, s in snaps.items() if s.last_error)
        return IdleWatcherSnapshot(
            running=running,
            connected=connected,
            host=hosts,
            source=sources,
            last_event_ts=max(event_ts_list) if event_ts_list else None,
            events_seen=sum(s.events_seen for s in vals),
            last_error=errors,
            reconnects=sum(s.reconnects for s in vals),
            last_uidnext=max((s.last_uidnext for s in vals if s.last_uidnext is not None), default=None),
        )
