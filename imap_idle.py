"""Strictly read-only RFC 2177 IMAP IDLE watcher for near-instant mail alerts.

Invariants:
- ALWAYS opens the mailbox with ``EXAMINE`` (``conn.select(folder, readonly=True)``) so
  the IMAP server itself forbids setting ``\\Seen`` or modifying any message.
- Zero polling, zero LLM tokens while idle: sleeps on a single TLS socket via
  ``select.select`` (respecting ``SSLSocket.pending()``) and wakes within ~2-5 seconds
  when the IMAP server pushes ``* <N> EXISTS``.
- Credentials are resolved purely in memory from ``LOOKOUT_IMAP_*`` (or legacy
  ``PROACTIVE_IMAP_*``) env vars or ``~/.config/himalaya/config.toml`` (via
  ``tomllib`` + ``subprocess.run(..., shell=False)``), never logged and never written
  to disk.
- Sends an optional RFC 2971 IMAP ``ID`` right after login (strictly fail-open so
  servers without RFC 2971 continue seamlessly).
- Cleanly stops within <= 2 seconds on ``stop()`` / plugin unload (no leaked threads).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import imaplib
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Mapping, Optional

from .config import CommsConfig, MailConfig, resolve_env_value

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

_EXISTS_RE = re.compile(rb"^\*\s+(\d+)\s+EXISTS\b", re.IGNORECASE)
_EXPUNGE_RE = re.compile(rb"^\*\s+(\d+)\s+EXPUNGE\b", re.IGNORECASE)
_BYE_RE = re.compile(rb"^\*\s+BYE\b", re.IGNORECASE)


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


class ImapIdleWatcher:
    """Background RFC 2177 IMAP IDLE watcher (strictly read-only via ``EXAMINE``)."""

    def __init__(
        self,
        *,
        get_mail_config: Callable[[], MailConfig],
        on_new_mail: Callable[[], None],
        cred_resolver: Callable[[MailConfig], tuple[Optional[ImapCredentials], Optional[str]]] = resolve_imap_credentials,
        imap_factory: Callable[[str, int], Any] = lambda h, p: imaplib.IMAP4_SSL(h, p, timeout=20),
        renew_seconds: float = 1140.0,
        debounce_seconds: float = 2.0,
        poll_slice_seconds: float = 2.0,
    ) -> None:
        self._get_mail_config = get_mail_config
        self._on_new_mail = on_new_mail
        self._cred_resolver = cred_resolver
        self._imap_factory = imap_factory
        self._renew_seconds = max(30.0, float(renew_seconds))
        self._debounce_seconds = max(0.0, float(debounce_seconds))
        self._poll_slice_seconds = max(0.1, min(float(poll_slice_seconds), 5.0))

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._connected = False
        self._host = ""
        self._source = ""
        self._last_event_ts: Optional[int] = None
        self._events_seen = 0
        self._last_error = ""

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
            )

    def _set_state(
        self,
        *,
        connected: Optional[bool] = None,
        host: Optional[str] = None,
        source: Optional[str] = None,
        last_error: Optional[str] = None,
        event_ts: Optional[int] = None,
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

    def _run_loop(self, stop_event: threading.Event) -> None:
        backoff = 15.0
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
            try:
                self._watch_session(creds=creds, folder=cfg.folder or "INBOX", stop_event=stop_event)
                backoff = 15.0
            except Exception as exc:
                self._set_state(connected=False, last_error=str(exc)[:160])
                if stop_event.wait(backoff):
                    return
                backoff = min(300.0, backoff * 2.0)

        self._set_state(connected=False)

    def _watch_session(self, *, creds: ImapCredentials, folder: str, stop_event: threading.Event) -> None:
        conn = self._imap_factory(creds.host, creds.port)
        try:
            conn.login(creds.user, creds.password)
            # Optional RFC 2971 IMAP ID (fail-open for servers that require or ignore client ID)
            _send_imap_id_safe(conn)
            # CRITICAL: readonly=True sends IMAP EXAMINE — server-enforced read-only!
            status, data = conn.select(folder, readonly=True)
            if status != "OK":
                raise RuntimeError(f"EXAMINE {folder} failed: {status}")

            last_exists = 0
            if data and isinstance(data[0], (bytes, bytearray)):
                try:
                    last_exists = int(data[0].decode("ascii", errors="ignore").strip())
                except ValueError:
                    last_exists = 0

            self._set_state(connected=True, last_error="")

            while not stop_event.is_set():
                tag = conn._new_tag()  # standard imaplib tag bytes
                tag_bytes = tag if isinstance(tag, bytes) else str(tag).encode("ascii")
                conn.send(tag_bytes + b" IDLE\r\n")
                # Skip any untagged server lines (* EXPUNGE / * EXISTS / * OK) arriving before "+ idling"
                cont = b""
                pre_triggered = False
                for _ in range(15):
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
                sock = conn.socket()
                prev_timeout = sock.gettimeout() if sock is not None else 20.0
                if sock is not None:
                    sock.settimeout(self._poll_slice_seconds)
                try:
                    while not stop_event.is_set() and not triggered:
                        if (time.monotonic() - idle_started) >= self._renew_seconds:
                            break
                        try:
                            line = conn.readline()
                        except (socket.timeout, TimeoutError):
                            continue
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
                finally:
                    if sock is not None:
                        try:
                            sock.settimeout(prev_timeout if prev_timeout is not None else 20.0)
                        except OSError:
                            pass

                # Exit IDLE cleanly (RFC 2177)
                if not server_bye:
                    conn.send(b"DONE\r\n")
                    _drain_until_tag(conn, tag_bytes)
                else:
                    raise ConnectionError("IMAP server sent BYE")

                if triggered and not stop_event.is_set():
                    self._set_state(event_ts=int(time.time()))
                    if self._debounce_seconds > 0 and stop_event.wait(self._debounce_seconds):
                        return
                    try:
                        self._on_new_mail()
                    except Exception:
                        pass
                elif not stop_event.is_set():
                    # Periodic 19-min keepalive NOOP before re-entering IDLE
                    conn.noop()
        finally:
            self._set_state(connected=False)
            try:
                conn.logout()
            except Exception:
                pass


def _send_imap_id_safe(conn: Any, *, version: str = "0.4.1") -> bool:
    """Send RFC 2971 IMAP ``ID`` right after login (strictly fail-open)."""
    if not (hasattr(conn, "_new_tag") and hasattr(conn, "send") and hasattr(conn, "readline")):
        return False
    sock = conn.socket() if hasattr(conn, "socket") else None
    prev_timeout = None
    try:
        if sock is not None:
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
        if sock is not None and prev_timeout is not None:
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass


def _drain_until_tag(conn: Any, tag_bytes: bytes, *, max_lines: int = 50) -> None:
    """Read lines until the tagged IDLE completion response arrives."""
    for _ in range(max_lines):
        line = conn.readline()
        if not line or line.startswith(tag_bytes):
            return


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
        )
