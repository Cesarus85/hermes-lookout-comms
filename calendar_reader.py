"""Strictly read-only calendar readers (Hermes-managed Google OAuth GET, stdlib ICS, gog).

Invariants:
- NEVER creates, modifies, or deletes calendar events.
- ``google_oauth`` uses Hermes's official ``oauth:`` manifest grant via
  ``hermes_cli.plugin_provider_requests.credentialed_provider_request("google-calendar", "GET", ...)``.
  Hermes signs in (``hermes auth add hermes-lookout-comms:google-calendar``), stores and
  refreshes the grant, and attaches the bearer strictly to ``www.googleapis.com`` with the
  read-only ``calendar.readonly`` scope. This plugin NEVER reads token files or refreshes tokens.
- ICS feeds require ``https://`` (no plain HTTP) or local ``.ics`` files, resolving URLs
  through Hermes's profile-scoped ``agent.secret_scope.get_secret``.
- ``gog`` is invoked with ``--enable-commands=calendar.events`` and ``shell=False``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
from typing import Any, Callable, Mapping, Optional
import urllib.parse
import urllib.request

from .config import CalendarConfig, create_verified_ssl_context, resolve_env_value
from .mail_reader import find_binary, loads_json_tolerant

GOOGLE_OAUTH_PROVIDER_ID = "google-calendar"


@dataclass(frozen=True)
class CalendarEvent:
    event_id: str
    title: str
    start: datetime
    end: datetime
    all_day: bool
    location: str
    source_backend: str
    response_status: str = ""  # accepted | needsaction | tentative | declined | ""


def _google_calendar_get(
    url: str,
    *,
    request_fn: Optional[Callable[..., Any]] = None,
) -> tuple[Optional[str], Optional[str], bool]:
    """Perform a strictly read-only GET via Hermes's ``credentialed_provider_request``.

    Returns ``(response_text, error_message, not_signed_in)``.
    """
    not_signed_in_types: tuple[type[BaseException], ...] = ()
    caller = request_fn
    if caller is None:
        try:
            from hermes_cli.plugin_provider_requests import (
                ProviderNotSignedIn,
                credentialed_provider_request,
            )
            caller = credentialed_provider_request
            not_signed_in_types = (ProviderNotSignedIn,)
        except ImportError:
            return (
                None,
                "Hermes managed OAuth (credentialed_provider_request) requires Hermes Agent >= 0.23.0.",
                True,
            )

    try:
        resp = caller(
            GOOGLE_OAUTH_PROVIDER_ID,
            "GET",
            url,
            headers={"Accept": "application/json"},
            timeout=15.0,
        )
    except Exception as exc:
        if (not_signed_in_types and isinstance(exc, not_signed_in_types)) or type(exc).__name__ == "ProviderNotSignedIn":
            return (
                None,
                "Google Calendar OAuth is not signed in. Run: hermes auth add hermes-lookout-comms:google-calendar",
                True,
            )
        if isinstance(exc, PermissionError):
            return None, f"Google Calendar OAuth unavailable in this context ({exc})", True
        return None, f"Google Calendar GET failed: {str(exc)[:160]}", False

    raw_status = getattr(resp, "status", None)
    if raw_status is None:
        raw_status = getattr(resp, "status_code", 200)
    status = int(raw_status)
    raw_content = getattr(resp, "body", None)
    if raw_content is None:
        raw_content = getattr(resp, "content", b"")
    if isinstance(raw_content, (bytes, bytearray)):
        text = bytes(raw_content).decode("utf-8", errors="replace")
    else:
        text = str(raw_content or "")
    if not (200 <= status < 300):
        return None, f"Google Calendar API returned HTTP {status}", False
    return text, None, False


def read_upcoming_events(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
    request_fn: Optional[Callable[..., Any]] = None,
) -> tuple[list[CalendarEvent], str, Optional[str]]:
    """Read upcoming calendar events strictly read-only.

    Returns ``(events, backend_used, optional_error)``.
    """
    if not cfg.enabled:
        return [], "disabled", None
    now = now_dt or datetime.now().astimezone()

    has_ics = bool(cfg.ics_paths or resolve_env_value(env, cfg.ics_url_env))
    order: list[str]
    if cfg.backend != "auto":
        order = [cfg.backend]
    else:
        order = []
        if has_ics:
            order.append("ics")
        order.append("google_oauth")
        if find_binary("gog"):
            order.append("gog")

    if not order:
        return (
            [],
            "none",
            (
                f"No calendar backend configured ({cfg.ics_url_env}, ics_paths, "
                "hermes auth add hermes-lookout-comms:google-calendar, or gog)."
            ),
        )

    errors: list[str] = []
    for backend in order:
        if backend == "ics":
            events, err = read_calendar_ics(cfg, now_dt=now, env=env)
        elif backend == "google_oauth":
            events, err = read_calendar_google_oauth(cfg, now_dt=now, request_fn=request_fn)
        elif backend == "gog":
            events, err = read_calendar_gog(cfg, now_dt=now)
        else:
            continue
        if err is None:
            return events, backend, None
        errors.append(f"{backend}: {err}")

    return [], order[0], (" | ".join(errors) if errors else None)


def read_calendar_google_oauth(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    request_fn: Optional[Callable[..., Any]] = None,
) -> tuple[list[CalendarEvent], Optional[str]]:
    """Read Google Calendar v3 events strictly via HTTP GET using Hermes-managed OAuth."""
    now = now_dt or datetime.now().astimezone()
    time_min = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    time_max = (now + timedelta(hours=max(1, cfg.lookahead_hours))).astimezone(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    query = urllib.parse.urlencode({
        "timeMin": time_min,
        "timeMax": time_max,
        "singleEvents": "true",
        "orderBy": "startTime",
        "maxResults": "50",
    })

    events: list[CalendarEvent] = []
    seen_keys: set[tuple[str, str]] = set()
    errors: list[str] = []
    loaded_any = False

    for cal_id in (cfg.calendar_ids or ("primary",)):
        encoded_id = urllib.parse.quote(cal_id, safe="")
        url = f"https://www.googleapis.com/calendar/v3/calendars/{encoded_id}/events?{query}"
        raw, err, not_signed_in = _google_calendar_get(url, request_fn=request_fn)
        if not_signed_in:
            return [], err or "Google Calendar OAuth not signed in"
        if err or raw is None:
            errors.append(f"Calendar '{cal_id}': {err}")
            continue
        loaded_any = True
        for ev in parse_gog_events(
            raw,
            now_dt=now,
            lookahead_hours=cfg.lookahead_hours,
            source_backend="google_oauth",
        ):
            dedup_key = (ev.event_id or ev.title, ev.start.isoformat())
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                events.append(ev)

    if not loaded_any and errors:
        return [], "; ".join(errors)
    events.sort(key=lambda ev: ev.start)
    return events, None


def list_google_calendars(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    request_fn: Optional[Callable[..., Any]] = None,
) -> tuple[list[dict[str, str]], Optional[str]]:
    """List readable Google Calendars strictly via HTTP GET using Hermes-managed OAuth."""
    _ = cfg, now_dt
    url = "https://www.googleapis.com/calendar/v3/users/me/calendarList?minAccessRole=reader&maxResults=50"
    raw, err, _not_signed_in = _google_calendar_get(url, request_fn=request_fn)
    if err or raw is None:
        return [], err or "Google CalendarList GET failed"

    data = loads_json_tolerant(raw, default={})
    items = data.get("items") if isinstance(data, dict) else []
    if not isinstance(items, list):
        return [], None

    out: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("id") or "").strip()
        if not cid:
            continue
        out.append({
            "id": cid,
            "summary": str(item.get("summaryOverride") or item.get("summary") or cid).strip(),
            "access_role": str(item.get("accessRole") or "").strip(),
            "primary": "true" if item.get("primary") else "false",
        })
    out.sort(key=lambda c: (0 if c["primary"] == "true" else 1, c["summary"].lower()))
    return out, None


class _SameHostHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTP redirects ONLY to https:// on the exact initial host and port."""

    def __init__(self, allowed_host: str, allowed_port: int) -> None:
        super().__init__()
        self._allowed_host = allowed_host.lower()
        self._allowed_port = int(allowed_port)

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parts = urllib.parse.urlsplit(resolved)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if scheme == "https" else 80)
        if scheme != "https":
            raise ValueError(f"refused non-HTTPS redirect to {scheme or 'unknown'}://")
        if host != self._allowed_host or port != self._allowed_port:
            raise ValueError(f"refused cross-host redirect to {host}:{port}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _fetch_ics_https_strict(url: str, *, timeout: float = 15.0) -> bytes:
    """Fetch an HTTPS ICS feed with strict TLS verification and same-host HTTPS-only redirects."""
    parts = urllib.parse.urlsplit(url)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme != "https" or not host:
        raise ValueError("ICS feed URL must use https:// with a valid host")
    port = parts.port or 443
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=create_verified_ssl_context()),
        _SameHostHttpsRedirectHandler(host, port),
    )
    req = urllib.request.Request(url, headers={"User-Agent": "hermes-lookout-comms/1.2"})
    with opener.open(req, timeout=timeout) as resp:
        return resp.read(2 * 1024 * 1024)


def read_calendar_ics(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[list[CalendarEvent], Optional[str]]:
    now = now_dt or datetime.now().astimezone()
    events: list[CalendarEvent] = []
    errors: list[str] = []
    loaded_any = False

    for raw_path in cfg.ics_paths:
        p = Path(raw_path).expanduser()
        if not p.is_file():
            errors.append(f"ICS file not found: {p}")
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
            events.extend(parse_ics_text(text, now_dt=now, lookahead_hours=cfg.lookahead_hours))
            loaded_any = True
        except OSError as exc:
            errors.append(f"ICS read failed ({p.name}): {exc}")

    url = resolve_env_value(env, cfg.ics_url_env)
    if url:
        if not url.lower().startswith("https://"):
            errors.append(f"{cfg.ics_url_env} must use https://")
        else:
            try:
                raw = _fetch_ics_https_strict(url, timeout=15.0).decode("utf-8", errors="replace")
                events.extend(parse_ics_text(raw, now_dt=now, lookahead_hours=cfg.lookahead_hours))
                loaded_any = True
            except Exception as exc:
                errors.append(f"ICS fetch failed: {str(exc)[:180]}")

    if not loaded_any and not errors:
        return [], f"no ICS files or {cfg.ics_url_env} configured"
    if not loaded_any and errors:
        return [], "; ".join(errors)
    events.sort(key=lambda ev: ev.start)
    return events, None


def parse_ics_text(
    text: str,
    *,
    now_dt: Optional[datetime] = None,
    lookahead_hours: int = 48,
) -> list[CalendarEvent]:
    """Pure-stdlib RFC 5545 ``VEVENT`` parser filtering to ``[now, now + lookahead_hours]``."""
    now = now_dt or datetime.now().astimezone()
    tz = now.tzinfo or timezone.utc
    horizon = now + timedelta(hours=max(1, lookahead_hours))

    # RFC 5545 line unfolding (CRLF/LF followed by space or tab)
    unfolded: list[str] = []
    for raw_line in text.replace("\r\n", "\n").splitlines():
        if raw_line.startswith((" ", "\t")) and unfolded:
            unfolded[-1] += raw_line[1:]
        else:
            unfolded.append(raw_line)

    events: list[CalendarEvent] = []
    in_event = False
    fields: dict[str, str] = {}

    for line in unfolded:
        upper = line.strip().upper()
        if upper == "BEGIN:VEVENT":
            in_event = True
            fields = {}
            continue
        if upper == "END:VEVENT" and in_event:
            in_event = False
            ev = _build_ics_event(fields, default_tz=tz)
            if ev is not None and ev.end >= now and ev.start <= horizon:
                events.append(ev)
            fields = {}
            continue
        if in_event and ":" in line:
            left, val = line.split(":", 1)
            prop = left.split(";", 1)[0].strip().upper()
            fields[prop] = _unescape_ics(val.strip())

    events.sort(key=lambda ev: ev.start)
    return events


def read_calendar_gog(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
) -> tuple[list[CalendarEvent], Optional[str]]:
    binary = find_binary("gog")
    if not binary:
        return [], "gog binary not found"
    now = now_dt or datetime.now().astimezone()
    days = max(1, (cfg.lookahead_hours + 23) // 24)
    cmd = [
        binary,
        "calendar",
        "events",
        "--days",
        str(days),
        "--json",
        "--results-only",
        "--enable-commands=calendar.events",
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
        return [], str(exc)
    if proc.returncode != 0:
        err_text = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return [], err_text[:220]
    return parse_gog_events(proc.stdout, now_dt=now, lookahead_hours=cfg.lookahead_hours), None


def parse_gog_events(
    raw_json: str,
    *,
    now_dt: Optional[datetime] = None,
    lookahead_hours: int = 48,
    source_backend: str = "gog",
) -> list[CalendarEvent]:
    now = now_dt or datetime.now().astimezone()
    tz = now.tzinfo or timezone.utc
    horizon = now + timedelta(hours=max(1, lookahead_hours))
    data = loads_json_tolerant(raw_json, default=[])
    items = data if isinstance(data, list) else (data.get("items") or data.get("events") or [] if isinstance(data, dict) else [])
    events: list[CalendarEvent] = []
    for row in items:
        if not isinstance(row, dict):
            continue
        if str(row.get("status") or "").strip().lower() == "cancelled":
            continue
        start_obj = row.get("start")
        end_obj = row.get("end")
        start_dt, all_day = _parse_google_dt(start_obj, default_tz=tz)
        if start_dt is None:
            continue
        end_dt, _ = _parse_google_dt(end_obj, default_tz=tz)
        if end_dt is None:
            end_dt = start_dt + (timedelta(days=1) if all_day else timedelta(hours=1))
        if end_dt < now or start_dt > horizon:
            continue
        resp_status = _extract_self_response_status(row)
        events.append(CalendarEvent(
            event_id=str(row.get("id") or ""),
            title=str(row.get("summary") or row.get("title") or "(Untitled)").strip(),
            start=start_dt,
            end=end_dt,
            all_day=all_day,
            location=str(row.get("location") or "").strip(),
            source_backend=source_backend,
            response_status=resp_status,
        ))
    events.sort(key=lambda ev: ev.start)
    return events


def _extract_self_response_status(row: Mapping[str, Any]) -> str:
    """Return lowercased self responseStatus (accepted/needsaction/tentative/declined) if known."""
    attendees = row.get("attendees")
    if isinstance(attendees, list):
        for att in attendees:
            if isinstance(att, dict) and att.get("self"):
                return str(att.get("responseStatus") or "").strip().lower()
    organizer = row.get("organizer")
    if isinstance(organizer, dict) and organizer.get("self"):
        status = str(row.get("status") or "").strip().lower()
        return "tentative" if status == "tentative" else "accepted"
    return ""


def _build_ics_event(fields: dict[str, str], *, default_tz: Any) -> Optional[CalendarEvent]:
    if fields.get("STATUS", "").upper() == "CANCELLED":
        return None
    start_dt, all_day = _parse_ics_dt(fields.get("DTSTART", ""), default_tz=default_tz)
    if start_dt is None:
        return None
    end_dt, _ = _parse_ics_dt(fields.get("DTEND", ""), default_tz=default_tz)
    if end_dt is None:
        end_dt = start_dt + (timedelta(days=1) if all_day else timedelta(hours=1))
    return CalendarEvent(
        event_id=fields.get("UID", ""),
        title=fields.get("SUMMARY", "(Untitled)") or "(Untitled)",
        start=start_dt,
        end=end_dt,
        all_day=all_day,
        location=fields.get("LOCATION", ""),
        source_backend="ics",
    )


def _parse_ics_dt(raw: str, *, default_tz: Any) -> tuple[Optional[datetime], bool]:
    text = (raw or "").strip()
    if not text:
        return None, False
    if len(text) == 8 and text.isdigit():
        try:
            dt = datetime(int(text[0:4]), int(text[4:6]), int(text[6:8]), 0, 0, tzinfo=default_tz)
            return dt, True
        except ValueError:
            return None, False
    is_utc = text.endswith("Z")
    core = text[:-1] if is_utc else text
    if len(core) == 15 and core[8] == "T":
        try:
            dt = datetime(
                int(core[0:4]), int(core[4:6]), int(core[6:8]),
                int(core[9:11]), int(core[11:13]), int(core[13:15]),
                tzinfo=timezone.utc if is_utc else default_tz,
            )
            return dt.astimezone(default_tz), False
        except ValueError:
            return None, False
    return None, False


def _parse_google_dt(obj: Any, *, default_tz: Any) -> tuple[Optional[datetime], bool]:
    if isinstance(obj, dict):
        if obj.get("dateTime"):
            raw = str(obj["dateTime"]).strip()
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            try:
                dt = datetime.fromisoformat(iso)
                return (dt if dt.tzinfo else dt.replace(tzinfo=default_tz)).astimezone(default_tz), False
            except ValueError:
                return None, False
        if obj.get("date"):
            raw = str(obj["date"]).strip()
            try:
                d = datetime.fromisoformat(raw)
                return d.replace(tzinfo=default_tz), True
            except ValueError:
                return None, False
    elif isinstance(obj, str) and obj.strip():
        iso = obj.strip()
        if iso.endswith("Z"):
            iso = iso[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(iso)
            return (dt if dt.tzinfo else dt.replace(tzinfo=default_tz)).astimezone(default_tz), len(iso) == 10
        except ValueError:
            return None, False
    return None, False


def _unescape_ics(val: str) -> str:
    return val.replace("\\n", " ").replace("\\,", ",").replace("\\;", ";").replace("\\\\", "\\")
