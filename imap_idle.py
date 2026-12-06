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
- Credentials are resolved purely in memory from ``LOOKOUT_IMAP_*`` (or legacy
  ``PROACTIVE_IMAP_*``) env vars or ``~/.config/himalaya/config.toml``, never logged
  and never written to disk.
- Cleanly stops within <= 2 seconds on ``stop()`` / plugin unload (no leaked threads or FDs).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import imaplib
import logging
import os
from pathlib import Path
import re
import select
import shlex
import socket
import ssl
import subprocess
import threading
import time
from typing import Any, Callable, Mapping, Optional

from .config import CommsConfig, MailConfig, resolve_env_value

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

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
    himalaya_config_path: Optional[Path] = None,
    command_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
) -> tuple[Optional[ImapCredentials], Optional[str]]:
    """Resolve IMAP TLS credentials strictly in memory from env or Himalaya config."""
    environ = env if env is not None else os.environ

    env_host = resolve_env_value(environ, cfg.imap_host_env)
    env_user = resolve_env_value(environ, cfg.imap_user_env)
    env_pass = resolve_env_value(environ, cfg.imap_pass_env)
    if env_host and env_user and env_pass:
        raw_port = resolve_env_value(environ, "LOOKOUT_IMAP_PORT", "PROACTIVE_IMAP_PORT") or "993"
        port = int(raw_port) if raw_port.isdigit() else 993
        return ImapCredentials(host=env_host, port=port, user=env_user, password=env_pass, source="env"), None

    # Fallback: auto-discover IMAP settings from ~/.config/himalaya/config.toml
    cfg_path = himalaya_config_path
    if cfg_path is None:
        raw_h = str(environ.get("HIMALAYA_CONFIG") or "").strip()
        cfg_path = Path(raw_h).expanduser() if raw_h else (Path.home() / ".config" / "himalaya" / "config.toml")
    if not cfg_path.is_file():
        return None, "Neither LOOKOUT_IMAP_* nor ~/.config/himalaya/config.toml found."
    if tomllib is None:
        return None, "Python >= 3.11 (tomllib) required to read Himalaya config."
    try:
        parsed = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"Himalaya config unreadable: {str(exc)[:120]}"

    accounts = parsed.get("accounts")
    if not isinstance(accounts, dict) or not accounts:
        return None, "No accounts found in Himalaya config."

    acct_name = (cfg.account or "").strip()
    acct_data: Optional[dict[str, Any]] = None
    if acct_name and isinstance(accounts.get(acct_name), dict):
        acct_data = accounts[acct_name]
    elif not acct_name:
        for name, entry in accounts.items():
            if isinstance(entry, dict) and entry.get("default"):
                acct_name = str(name)
                acct_data = entry
                break
        if acct_data is None:
            first_name = next(iter(accounts.keys()))
            acct_name = str(first_name)
            acct_data = accounts[first_name] if isinstance(accounts[first_name], dict) else None
    if acct_data is None:
        return None, f"Himalaya account `{acct_name}` not found."

    backend = acct_data.get("backend")
    if not isinstance(backend, dict) or str(backend.get("type") or "").lower() != "imap":
        return None, f"Himalaya account `{acct_name}` does not use an IMAP backend."

    host = str(backend.get("host") or "").strip()
    port = int(backend.get("port") or 993)
    user = str(backend.get("login") or acct_data.get("email") or "").strip()
    if not host or not user:
        return None, f"Himalaya account `{acct_name}` is missing host/login."

    auth = backend.get("auth") if isinstance(backend.get("auth"), dict) else {}
    password = ""
    if isinstance(auth.get("raw"), str) and auth["raw"].strip():
        password = auth["raw"].strip()
    elif isinstance(auth.get("cmd"), str) and auth["cmd"].strip():
        cmd_str = auth["cmd"].strip()
        try:
            argv = shlex.split(cmd_str)
        except ValueError as exc:
            return None, f"Invalid Himalaya auth.cmd: {exc}"
        if not argv:
            return None, "Empty Himalaya auth.cmd."
        if command_runner is not None:
            rc, stdout, stderr = command_runner(argv)
        else:
            try:
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    stdin=subprocess.DEVNULL,
                    check=False,
                )
                rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
            except (OSError, subprocess.SubprocessError) as exc:
                return None, f"Password command failed: {str(exc)[:120]}"
        if rc != 0:
            err = (stderr or stdout or f"exit {rc}").strip()[:140]
            return None, f"Password command failed ({err})"
        password = (stdout or "").strip()
    else:
        return None, f"Himalaya account `{acct_name}` has no supported password auth (`raw`/`cmd`)."

    if not password:
        return None, f"Empty password for Himalaya account `{acct_name}`."

    return ImapCredentials(
        host=host,
        port=port,
        user=user,
        password=password,
        source=f"himalaya:{acct_name}",
    ), None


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
    readbuf = getattr(conn, "_readbuf", None)
    if isinstance(readbuf, list) and any(bool(chunk) for chunk in readbuf):
        return True

    if sock is None:
        return True

    rfile = getattr(conn, "file", None) or getattr(conn, "_rfile", None)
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
        imap_factory: Callable[[str, int], Any] = lambda h, p: imaplib.IMAP4_SSL(h, p, timeout=20),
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

    def start(self) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event = threading.Event()
            self._last_error = ""
            t = threading.Thread(
                target=self._run_loop,
                args=(self._stop_event,),
                name="hermes-lookout-comms-imap-idle",
                daemon=True,
            )
            self._thread = t
            t.start()
            return True

    def stop(self) -> None:
        with self._lock:
            ev = self._stop_event
            ev.set()
            self._connected = False
            self._thread = None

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
    ) -> None:
        with self._lock:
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

    def _update_uid_markers(self, uidnext: Optional[int], uidvalidity: Optional[int]) -> None:
        with self._lock:
            if uidnext is not None:
                self._last_uidnext = uidnext
            if uidvalidity is not None:
                self._last_uidvalidity = uidvalidity

    def _fire_new_mail(self, *, reason: str, host: str, stop_event: threading.Event) -> bool:
        """Record event, apply debounce, and invoke callback with explicit error logging."""
        self._set_state(event_ts=int(time.time()))
        logger.info("IMAP IDLE wake (%s) on %s", reason, host)
        if self._debounce_seconds > 0 and stop_event.wait(self._debounce_seconds):
            return False
        try:
            self._on_new_mail()
        except Exception as exc:
            logger.warning("IMAP IDLE callback error on %s: %s: %s", host, type(exc).__name__, str(exc)[:160])
        return not stop_event.is_set()

    def _run_loop(self, stop_event: threading.Event) -> None:
        backoff = self._initial_backoff_seconds
        while not stop_event.is_set():
            cfg = self._get_mail_config()
            if not cfg.enabled or not cfg.realtime_idle:
                self._set_state(connected=False)
                return

            creds, err = self._cred_resolver(cfg)
            if err or creds is None:
                self._set_state(connected=False, last_error=err or "No IMAP credentials available")
                if stop_event.wait(min(300.0, max(60.0, backoff))):
                    return
                backoff = min(300.0, backoff * 2.0)
                continue

            self._set_state(host=creds.host, source=creds.source)
            session_started = time.monotonic()
            try:
                self._watch_session(creds=creds, folder=cfg.folder or "INBOX", stop_event=stop_event)
                backoff = self._initial_backoff_seconds
            except Exception as exc:
                elapsed = time.monotonic() - session_started
                if elapsed >= 60.0:
                    backoff = self._initial_backoff_seconds
                err_text = f"{type(exc).__name__}: {str(exc)[:140]}"
                self._set_state(connected=False, last_error=err_text, reconnect_inc=True)
                logger.warning(
                    "IMAP IDLE disconnected from %s after %.0fs (%s); retrying in %.0fs",
                    creds.host,
                    elapsed,
                    err_text,
                    backoff,
                )
                if stop_event.wait(backoff):
                    return
                backoff = min(300.0, backoff * 2.0)

        self._set_state(connected=False)

    def _watch_session(self, *, creds: ImapCredentials, folder: str, stop_event: threading.Event) -> None:
        conn = self._imap_factory(creds.host, creds.port)
        try:
            sock = conn.socket() if hasattr(conn, "socket") else None
            enable_tcp_keepalive(sock)

            conn.login(creds.user, creds.password)
            # Optional RFC 2971 IMAP ID (fail-open for servers that require or ignore client ID)
            _send_imap_id_safe(conn)
            # CRITICAL: readonly=True sends IMAP EXAMINE — server-enforced read-only!
            last_exists, cur_uidnext, cur_uidvalidity = _examine_mailbox(conn, folder)
            is_reconnect = self._has_established_once
            missed_during_drop = (
                is_reconnect
                and self._has_uidnext_advanced(cur_uidnext, cur_uidvalidity, fallback_when_missing=True)
            )
            self._has_established_once = True
            self._update_uid_markers(cur_uidnext, cur_uidvalidity)
            self._set_state(connected=True, last_error="")
            logger.info(
                "IMAP IDLE connected to %s (%s, folder=%s, exists=%d, uidnext=%s%s)",
                creds.host,
                creds.source,
                folder,
                last_exists,
                cur_uidnext,
                ", reconnect" if is_reconnect else "",
            )

            # Reconnect catch-up: if new mail arrived while disconnected, trigger immediately!
            if missed_during_drop and not stop_event.is_set():
                if not self._fire_new_mail(reason="reconnect_catchup", host=creds.host, stop_event=stop_event):
                    return
                last_exists, cur_uidnext, cur_uidvalidity = _examine_mailbox(conn, folder)
                self._update_uid_markers(cur_uidnext, cur_uidvalidity)

            while not stop_event.is_set():
                tag = conn._new_tag()  # standard imaplib tag bytes
                tag_bytes = tag if isinstance(tag, bytes) else str(tag).encode("ascii")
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
                server_bye = False
                sock = conn.socket() if hasattr(conn, "socket") else None
                last_wall = time.time()
                last_mono = time.monotonic()

                while not stop_event.is_set() and not triggered:
                    if (time.monotonic() - idle_started) >= self._renew_seconds:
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

                # Re-EXAMINE (strictly read-only RFC 3501): verifies TLS liveness, refreshes EXISTS,
                # and checks strictly monotonic UIDNEXT so delete-then-receive or missed EXISTS are caught!
                post_exists, post_uidnext, post_uidvalidity = _examine_mailbox(conn, folder)
                uid_advanced = self._has_uidnext_advanced(post_uidnext, post_uidvalidity, fallback_when_missing=False)
                last_exists = post_exists
                self._update_uid_markers(post_uidnext, post_uidvalidity)

                if triggered or uid_advanced:
                    reason = "exists_push" if triggered else "uidnext_renew_catchup"
                    for _catchup_round in range(3):
                        if not self._fire_new_mail(reason=reason, host=creds.host, stop_event=stop_event):
                            return
                        # Catch any second mail that arrived while the scan/Stage-2 LLM triage was running!
                        after_exists, after_uidnext, after_uidvalidity = _examine_mailbox(conn, folder)
                        arrived_during_scan = self._has_uidnext_advanced(
                            after_uidnext,
                            after_uidvalidity,
                            fallback_when_missing=False,
                        )
                        last_exists = after_exists
                        self._update_uid_markers(after_uidnext, after_uidvalidity)
                        if not arrived_during_scan:
                            break
                        reason = "arrived_during_scan"
        finally:
            self._set_state(connected=False)
            _close_imap_safely(conn)


def _send_imap_id_safe(conn: Any, *, version: str = "0.5.1") -> bool:
    """Send RFC 2971 IMAP ``ID`` right after login (strictly fail-open)."""
    if not (hasattr(conn, "_new_tag") and hasattr(conn, "send") and hasattr(conn, "readline")):
        return False
    sock = conn.socket() if hasattr(conn, "socket") else None
    prev_timeout = None
    try:
        if sock is not None and hasattr(sock, "gettimeout"):
            prev_timeout = sock.gettimeout()
            sock.settimeout(5.0)
        tag = conn._new_tag()
        tag_bytes = tag if isinstance(tag, bytes) else str(tag).encode("ascii")
        payload = (
            tag_bytes
            + f' ID ("name" "hermes-lookout-comms" "version" "{version}" "vendor" "Hermes Lookout")\r\n'.encode("ascii")
        )
        conn.send(payload)
        for _ in range(20):
            line = conn.readline()
            if not line:
                return False
            if line.startswith(tag_bytes):
                return b" OK" in line.upper()
        return False
    except Exception:
        return False
    finally:
        if sock is not None and prev_timeout is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass


def _drain_until_tag(
    conn: Any,
    tag_bytes: bytes,
    *,
    last_exists: int = 0,
    max_lines: int = 50,
) -> tuple[int, bool, bool]:
    """Read lines until the tagged IDLE completion response arrives.

    Returns ``(updated_last_exists, saw_new_mail, saw_bye)`` so untagged events racing
    with ``DONE`` are never silently discarded.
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
    return cur_exists, saw_new, saw_bye


class MultiImapIdleManager:
    """Manages one read-only :class:`ImapIdleWatcher` per configured mail account."""

    def __init__(
        self,
        *,
        get_mail_config: Callable[[], MailConfig],
        on_new_mail: Callable[[], None],
        cred_resolver: Callable[[MailConfig], tuple[Optional[ImapCredentials], Optional[str]]] = resolve_imap_credentials,
        imap_factory: Callable[[str, int], Any] = lambda h, p: imaplib.IMAP4_SSL(h, p, timeout=20),
    ) -> None:
        self._get_mail_config = get_mail_config
        self._on_new_mail = on_new_mail
        self._cred_resolver = cred_resolver
        self._imap_factory = imap_factory
        self._lock = threading.RLock()
        self._watchers: dict[str, ImapIdleWatcher] = {}

    def sync(self, cfg: CommsConfig, *, runtime_allowed: bool) -> None:
        with self._lock:
            if not runtime_allowed or cfg.is_off or not cfg.mail.enabled or not cfg.mail.realtime_idle:
                self.stop()
                return
            want = list(cfg.mail.effective_accounts())
            want_set = set(want)
            for acct in list(self._watchers.keys()):
                if acct not in want_set:
                    self._watchers.pop(acct).stop()
            for acct in want:
                watcher = self._watchers.get(acct)
                if watcher is None:
                    def _acct_cfg_factory(name: str = acct) -> MailConfig:
                        return replace(self._get_mail_config(), account=name, accounts=())

                    watcher = ImapIdleWatcher(
                        get_mail_config=_acct_cfg_factory,
                        on_new_mail=self._on_new_mail,
                        cred_resolver=self._cred_resolver,
                        imap_factory=self._imap_factory,
                    )
                    self._watchers[acct] = watcher
                if not watcher.snapshot().running:
                    watcher.start()

    def stop(self) -> None:
        with self._lock:
            for watcher in self._watchers.values():
                watcher.stop()
            self._watchers.clear()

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
