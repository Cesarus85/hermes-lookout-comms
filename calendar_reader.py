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

import calendar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Mapping, Optional
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

from .config import CalendarConfig, create_verified_ssl_context, resolve_env_value, sanitize_error_message
from .mail_reader import find_binary, loads_json_tolerant

GOOGLE_OAUTH_PROVIDER_ID = "google-calendar"
MAX_ICS_BYTES = 10 * 1024 * 1024
_MAX_GOOGLE_PAGES = 10

_WINDOWS_TZ_ALIASES: dict[str, str] = {
    "w. europe standard time": "Europe/Berlin",
    "central europe standard time": "Europe/Berlin",
    "central european standard time": "Europe/Berlin",
    "romance standard time": "Europe/Paris",
    "gmt standard time": "Europe/London",
    "greenwich standard time": "UTC",
    "utc": "UTC",
    "gmt": "UTC",
    "eastern standard time": "America/New_York",
    "central standard time": "America/Chicago",
    "mountain standard time": "America/Denver",
    "pacific standard time": "America/Los_Angeles",
}
_ICS_UNESCAPE_RE = re.compile(r"\\([nN,;\\])")
_ICS_DURATION_RE = re.compile(
    r"^(?P<sign>[+-])?P(?:(?P<weeks>\d+)W)?(?:(?P<days>\d+)D)?"
    r"(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?$",
    re.IGNORECASE,
)
_WEEKDAY_MAP = {"MO": 0, "TU": 1, "WE": 2, "TH": 3, "FR": 4, "SA": 5, "SU": 6}
_BYDAY_TOKEN_RE = re.compile(r"^([+-]?\d+)?(MO|TU|WE|TH|FR|SA|SU)$", re.IGNORECASE)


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
            safe_exc = sanitize_error_message(exc, max_len=140)
            return None, f"Google Calendar OAuth unavailable in this context ({safe_exc})", True
        return None, f"Google Calendar GET failed: {sanitize_error_message(exc, max_len=160)}", False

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
        if events:
            # Partial success (e.g. 1 of 2 calendars failed): keep loaded events AND surface error!
            return events, backend, f"{backend}: {err}"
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
    base_params = {
        "timeMin": time_min,
        "timeMax": time_max,
        "singleEvents": "true",
        "orderBy": "startTime",
        "maxResults": "250",
    }

    events: list[CalendarEvent] = []
    seen_keys: set[tuple[str, str]] = set()
    errors: list[str] = []
    loaded_any = False

    for cal_id in (cfg.calendar_ids or ("primary",)):
        encoded_id = urllib.parse.quote(cal_id, safe="")
        page_token: Optional[str] = None
        for _page in range(_MAX_GOOGLE_PAGES):
            params = dict(base_params)
            if page_token:
                params["pageToken"] = page_token
            query = urllib.parse.urlencode(params)
            url = f"https://www.googleapis.com/calendar/v3/calendars/{encoded_id}/events?{query}"
            raw, err, not_signed_in = _google_calendar_get(url, request_fn=request_fn)
            if not_signed_in:
                return [], err or "Google Calendar OAuth not signed in"
            if err or raw is None:
                errors.append(f"Calendar '{cal_id}': {err}")
                break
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
            parsed_page = loads_json_tolerant(raw, default={})
            next_tok = parsed_page.get("nextPageToken") if isinstance(parsed_page, dict) else None
            if isinstance(next_tok, str) and next_tok.strip() and next_tok.strip() != page_token:
                page_token = next_tok.strip()
            else:
                break

    if not loaded_any and errors:
        return [], "; ".join(errors)
    events.sort(key=lambda ev: ev.start)
    return events, ("; ".join(errors) if errors else None)


def list_google_calendars(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    request_fn: Optional[Callable[..., Any]] = None,
) -> tuple[list[dict[str, str]], Optional[str]]:
    """List readable Google Calendars strictly via HTTP GET using Hermes-managed OAuth."""
    _ = cfg, now_dt
    out: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    page_token: Optional[str] = None
    for _page in range(_MAX_GOOGLE_PAGES):
        params = {"minAccessRole": "reader", "maxResults": "250"}
        if page_token:
            params["pageToken"] = page_token
        url = "https://www.googleapis.com/calendar/v3/users/me/calendarList?" + urllib.parse.urlencode(params)
        raw, err, _not_signed_in = _google_calendar_get(url, request_fn=request_fn)
        if err or raw is None:
            if out:
                break
            return [], err or "Google CalendarList GET failed"

        data = loads_json_tolerant(raw, default={})
        items = data.get("items") if isinstance(data, dict) else []
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                cid = str(item.get("id") or "").strip()
                if not cid or cid in seen_ids:
                    continue
                seen_ids.add(cid)
                out.append({
                    "id": cid,
                    "summary": str(item.get("summaryOverride") or item.get("summary") or cid).strip(),
                    "access_role": str(item.get("accessRole") or "").strip(),
                    "primary": "true" if item.get("primary") else "false",
                })
        next_tok = data.get("nextPageToken") if isinstance(data, dict) else None
        if isinstance(next_tok, str) and next_tok.strip() and next_tok.strip() != page_token:
            page_token = next_tok.strip()
        else:
            break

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
        data = resp.read(MAX_ICS_BYTES + 1)
    if len(data) > MAX_ICS_BYTES:
        raise ValueError(f"ICS feed exceeds {MAX_ICS_BYTES // (1024 * 1024)} MB safety limit")
    return data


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
            parsed_evs, rrule_warns = parse_ics_text_with_warnings(
                text,
                now_dt=now,
                lookahead_hours=cfg.lookahead_hours,
            )
            events.extend(parsed_evs)
            if rrule_warns:
                errors.append(
                    f"incomplete calendar coverage ({p.name}): {len(rrule_warns)} recurring series "
                    f"use unsupported RRULE ({rrule_warns[0]})"
                )
            loaded_any = True
        except OSError as exc:
            errors.append(f"ICS read failed ({p.name}): {sanitize_error_message(exc, max_len=140)}")

    url = resolve_env_value(env, cfg.ics_url_env)
    if url:
        if not url.lower().startswith("https://"):
            errors.append(f"{cfg.ics_url_env} must use https://")
        else:
            try:
                raw = _fetch_ics_https_strict(url, timeout=15.0).decode("utf-8", errors="replace")
                parsed_evs, rrule_warns = parse_ics_text_with_warnings(
                    raw,
                    now_dt=now,
                    lookahead_hours=cfg.lookahead_hours,
                )
                events.extend(parsed_evs)
                if rrule_warns:
                    errors.append(
                        f"incomplete calendar coverage (remote ICS): {len(rrule_warns)} recurring series "
                        f"use unsupported RRULE ({rrule_warns[0]})"
                    )
                loaded_any = True
            except Exception as exc:
                errors.append(f"ICS fetch failed: {sanitize_error_message(exc, secrets=(url,), max_len=160)}")

    if not loaded_any and not errors:
        return [], f"no ICS files or {cfg.ics_url_env} configured"
    if not loaded_any and errors:
        return [], "; ".join(errors)
    events.sort(key=lambda ev: ev.start)
    return events, ("; ".join(errors) if errors else None)


def parse_ics_text_with_warnings(
    text: str,
    *,
    now_dt: Optional[datetime] = None,
    lookahead_hours: int = 48,
) -> tuple[list[CalendarEvent], list[str]]:
    """Parse RFC 5545 ``VEVENT``s and return ``(events, unsupported_rrule_warnings)`` (A17)."""
    now = now_dt or datetime.now().astimezone()
    tz = now.tzinfo or timezone.utc
    horizon = now + timedelta(hours=max(1, lookahead_hours))

    # RFC 5545 line unfolding (CRLF / CR / LF followed by space or tab)
    unfolded: list[str] = []
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw_line.startswith((" ", "\t")) and unfolded:
            unfolded[-1] += raw_line[1:]
        else:
            unfolded.append(raw_line)

    raw_vevents: list[dict[str, Any]] = []
    in_event = False
    alarm_depth = 0
    fields: dict[str, tuple[dict[str, str], str]] = {}
    exdates: list[tuple[dict[str, str], str]] = []

    for line in unfolded:
        upper = line.strip().upper()
        if upper == "BEGIN:VEVENT":
            in_event = True
            alarm_depth = 0
            fields = {}
            exdates = []
            continue
        if in_event and upper == "BEGIN:VALARM":
            alarm_depth += 1
            continue
        if in_event and upper == "END:VALARM":
            alarm_depth = max(0, alarm_depth - 1)
            continue
        if upper == "END:VEVENT" and in_event:
            in_event = False
            alarm_depth = 0
            raw_vevents.append({"fields": fields, "exdates": exdates})
            fields = {}
            exdates = []
            continue
        if in_event and alarm_depth == 0 and ":" in line:
            left, val = line.split(":", 1)
            prop, params = _parse_ics_prop_and_params(left)
            if prop == "EXDATE":
                exdates.append((params, val.strip()))
            else:
                fields[prop] = (params, val.strip())

    # Track RECURRENCE-ID overrides so modified recurring instances suppress generated base occurrences
    overrides_by_uid: dict[str, set[int]] = {}
    override_dates_by_uid: dict[str, set[tuple[int, int, int]]] = {}
    for item in raw_vevents:
        f = item["fields"]
        uid = _unescape_ics(f["UID"][1]) if "UID" in f else ""
        if uid and "RECURRENCE-ID" in f:
            r_params, r_val = f["RECURRENCE-ID"]
            rec_dt, rec_all_day = _parse_ics_dt(r_val, default_tz=tz, params=r_params)
            if rec_dt is not None:
                overrides_by_uid.setdefault(uid, set()).add(int(rec_dt.timestamp()))
                if rec_all_day:
                    override_dates_by_uid.setdefault(uid, set()).add((rec_dt.year, rec_dt.month, rec_dt.day))

    events: list[CalendarEvent] = []
    warnings: list[str] = []
    for item in raw_vevents:
        expanded = _expand_ics_vevent(
            item["fields"],
            exdates=item["exdates"],
            default_tz=tz,
            now=now,
            horizon=horizon,
            overrides_by_uid=overrides_by_uid,
            override_dates_by_uid=override_dates_by_uid,
            warnings_out=warnings,
        )
        events.extend(expanded)

    events.sort(key=lambda ev: ev.start)
    return events, warnings


def parse_ics_text(
    text: str,
    *,
    now_dt: Optional[datetime] = None,
    lookahead_hours: int = 48,
) -> list[CalendarEvent]:
    """Pure-stdlib RFC 5545 ``VEVENT`` parser filtering to ``[now, now + lookahead_hours]``.

    Supports nested ``VALARM`` isolation, ``TZID=`` timezones via stdlib ``zoneinfo``,
    ``DURATION``, ``EXDATE``, ``RECURRENCE-ID`` overrides, and ``RRULE`` expansion
    (``DAILY`` / ``WEEKLY`` / ``MONTHLY`` / ``YEARLY`` with ``INTERVAL``, ``BYDAY``,
    ``BYMONTH``, ``BYMONTHDAY``, ``UNTIL``, and ``COUNT``).
    """
    events, _warnings = parse_ics_text_with_warnings(
        text,
        now_dt=now_dt,
        lookahead_hours=lookahead_hours,
    )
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
        return [], sanitize_error_message(exc, max_len=200)
    if proc.returncode != 0:
        err_text = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return [], sanitize_error_message(err_text, max_len=220)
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


def _parse_ics_prop_and_params(left: str) -> tuple[str, dict[str, str]]:
    parts = left.split(";")
    prop = parts[0].strip().upper()
    params: dict[str, str] = {}
    for seg in parts[1:]:
        if "=" in seg:
            k, v = seg.split("=", 1)
            params[k.strip().upper()] = v.strip().strip('"')
    return prop, params


def _resolve_ics_tz(tzid: str, default_tz: Any) -> Any:
    name = (tzid or "").strip().strip('"')
    if not name:
        return default_tz
    mapped = _WINDOWS_TZ_ALIASES.get(name.lower(), name)
    if mapped == "UTC":
        return timezone.utc
    try:
        return ZoneInfo(mapped)
    except Exception:
        return default_tz


def _parse_ics_duration(raw: str) -> Optional[timedelta]:
    text = (raw or "").strip()
    if not text:
        return None
    m = _ICS_DURATION_RE.match(text)
    if not m:
        return None
    weeks = int(m.group("weeks") or 0)
    days = int(m.group("days") or 0)
    hours = int(m.group("hours") or 0)
    minutes = int(m.group("minutes") or 0)
    seconds = int(m.group("seconds") or 0)
    delta = timedelta(weeks=weeks, days=days, hours=hours, minutes=minutes, seconds=seconds)
    if m.group("sign") == "-":
        return -delta
    return delta


def _parse_ics_dt_native(
    raw: str,
    *,
    default_tz: Any,
    params: Optional[Mapping[str, str]] = None,
) -> tuple[Optional[datetime], bool, Any]:
    """Parse an ICS date/datetime keeping its native ``TZID`` tzinfo (for DST-safe RRULE)."""
    text = (raw or "").strip()
    if not text:
        return None, False, default_tz
    tzid = (params or {}).get("TZID", "")
    native_tz = _resolve_ics_tz(tzid, default_tz)
    if len(text) == 8 and text.isdigit():
        try:
            dt = datetime(int(text[0:4]), int(text[4:6]), int(text[6:8]), 0, 0, tzinfo=native_tz)
            return dt, True, native_tz
        except ValueError:
            return None, False, default_tz
    is_utc = text.endswith("Z")
    core = text[:-1] if is_utc else text
    if len(core) == 15 and core[8] == "T":
        try:
            use_tz = timezone.utc if is_utc else native_tz
            dt = datetime(
                int(core[0:4]), int(core[4:6]), int(core[6:8]),
                int(core[9:11]), int(core[11:13]), int(core[13:15]),
                tzinfo=use_tz,
            )
            return dt, False, use_tz
        except ValueError:
            return None, False, default_tz
    return None, False, default_tz


def _parse_ics_dt(
    raw: str,
    *,
    default_tz: Any,
    params: Optional[Mapping[str, str]] = None,
) -> tuple[Optional[datetime], bool]:
    dt, all_day, _native_tz = _parse_ics_dt_native(raw, default_tz=default_tz, params=params)
    if dt is None:
        return None, False
    if all_day:
        return dt.astimezone(default_tz) if dt.tzinfo != default_tz else dt, True
    return dt.astimezone(default_tz), False


def _advance_months(year: int, month: int, delta_months: int) -> tuple[int, int]:
    total = (year * 12 + (month - 1)) + delta_months
    return total // 12, (total % 12) + 1


def _nth_weekday_of_month(year: int, month: int, weekday: int, nth: int) -> Optional[int]:
    days_in_month = calendar.monthrange(year, month)[1]
    matches = [d for d in range(1, days_in_month + 1) if datetime(year, month, d).weekday() == weekday]
    if not matches:
        return None
    if nth > 0:
        return matches[nth - 1] if nth <= len(matches) else None
    if nth < 0:
        idx = len(matches) + nth
        return matches[idx] if 0 <= idx < len(matches) else None
    return None


def _generate_rrule_starts_checked(
    start_native: datetime,
    rrule_raw: str,
    *,
    horizon: datetime,
    default_tz: Any,
    all_day: bool,
) -> tuple[list[datetime], Optional[str]]:
    """Expand common RFC 5545 ``RRULE`` occurrences and report unsupported combinations (A17)."""
    parts: dict[str, str] = {}
    for seg in (rrule_raw or "").split(";"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip().upper()] = v.strip()

    rule_preview = str(rrule_raw or "").strip()[:64]
    freq = parts.get("FREQ", "").upper()
    if freq not in {"DAILY", "WEEKLY", "MONTHLY", "YEARLY"}:
        return [start_native], f"unsupported FREQ in {rule_preview!r}"

    try:
        interval = max(1, int(parts.get("INTERVAL", "1")))
    except ValueError:
        interval = 1

    max_count: Optional[int] = None
    if "COUNT" in parts:
        try:
            max_count = max(1, int(parts["COUNT"]))
        except ValueError:
            max_count = None

    until_dt: Optional[datetime] = None
    if "UNTIL" in parts:
        parsed_until, until_all_day = _parse_ics_dt(parts["UNTIL"], default_tz=default_tz)
        if parsed_until is not None:
            if until_all_day:
                parsed_until = parsed_until + timedelta(days=1) - timedelta(seconds=1)
            until_dt = parsed_until

    unsupported_clauses = {"BYYEARDAY", "BYWEEKNO", "BYSETPOS", "BYHOUR", "BYMINUTE", "BYSECOND"}
    if any(k in parts for k in unsupported_clauses):
        return [start_native], rule_preview

    byday_specs: list[tuple[Optional[int], int]] = []
    if parts.get("BYDAY"):
        for tok in parts["BYDAY"].split(","):
            m = _BYDAY_TOKEN_RE.match(tok.strip())
            if not m:
                return [start_native], rule_preview
            nth = int(m.group(1)) if m.group(1) else None
            byday_specs.append((nth, _WEEKDAY_MAP[m.group(2).upper()]))

    bymonths: list[int] = []
    if parts.get("BYMONTH"):
        for tok in parts["BYMONTH"].split(","):
            try:
                mv = int(tok.strip())
            except ValueError:
                return [start_native], rule_preview
            if not (1 <= mv <= 12):
                return [start_native], rule_preview
            bymonths.append(mv)
        bymonths = sorted(set(bymonths))

    bymonthdays: list[int] = []
    if parts.get("BYMONTHDAY"):
        for tok in parts["BYMONTHDAY"].split(","):
            try:
                dv = int(tok.strip())
            except ValueError:
                return [start_native], rule_preview
            if dv == 0 or not (-31 <= dv <= 31):
                return [start_native], rule_preview
            bymonthdays.append(dv)
        bymonthdays = sorted(set(bymonthdays))

    def _resolve_monthdays(days_in_m: int, specs: list[int]) -> list[int]:
        resolved: list[int] = []
        for dv in specs:
            d = dv if dv > 0 else (days_in_m + 1 + dv)
            if 1 <= d <= days_in_m:
                resolved.append(d)
        return sorted(set(resolved))

    tz = start_native.tzinfo or default_tz
    base_time = (start_native.hour, start_native.minute, start_native.second)
    results: list[datetime] = []
    seen_ts: set[int] = set()
    emitted_count = 0
    max_iters = 2500

    def _make_dt(y: int, mo: int, d: int) -> datetime:
        if all_day:
            return datetime(y, mo, d, 0, 0, tzinfo=tz)
        return datetime(y, mo, d, base_time[0], base_time[1], base_time[2], tzinfo=tz)

    def _accept(cand: datetime) -> bool:
        nonlocal emitted_count
        if cand < start_native:
            return True
        if until_dt is not None and cand > until_dt:
            return False
        if cand > horizon:
            return False
        ts = int(cand.timestamp())
        if ts not in seen_ts:
            seen_ts.add(ts)
            results.append(cand)
            emitted_count += 1
            if max_count is not None and emitted_count >= max_count:
                return False
        return True

    if freq == "DAILY":
        if bymonths or bymonthdays or any(nth is not None for nth, _wd in byday_specs):
            return [start_native], rule_preview
        allowed_wds = {wd for _nth, wd in byday_specs} if byday_specs else None
        cur_date = start_native.date()
        if max_count is None:
            min_date = (horizon - timedelta(days=366)).date()
            if cur_date < min_date:
                steps = ((min_date - cur_date).days // interval) * interval
                cur_date = cur_date + timedelta(days=max(0, steps))
        for _ in range(max_iters):
            if allowed_wds is not None and cur_date.weekday() not in allowed_wds:
                cand_check = _make_dt(cur_date.year, cur_date.month, cur_date.day)
                if cand_check > horizon or (until_dt is not None and cand_check > until_dt):
                    break
                cur_date = cur_date + timedelta(days=interval)
                continue
            cand = _make_dt(cur_date.year, cur_date.month, cur_date.day)
            if not _accept(cand):
                break
            cur_date = cur_date + timedelta(days=interval)

    elif freq == "WEEKLY":
        if bymonths or bymonthdays or any(nth is not None for nth, _wd in byday_specs):
            return [start_native], rule_preview
        weekdays = sorted({wd for _nth, wd in byday_specs}) if byday_specs else [start_native.weekday()]
        week_monday = start_native.date() - timedelta(days=start_native.weekday())
        if max_count is None:
            min_week = (horizon - timedelta(days=400)).date()
            if week_monday < min_week:
                weeks_skip = ((min_week - week_monday).days // (7 * interval)) * interval
                week_monday = week_monday + timedelta(weeks=max(0, weeks_skip))
        stop = False
        for _ in range(max_iters):
            for wd in weekdays:
                d = week_monday + timedelta(days=wd)
                cand = _make_dt(d.year, d.month, d.day)
                if not _accept(cand):
                    stop = True
                    break
            if stop:
                break
            week_monday = week_monday + timedelta(weeks=interval)

    elif freq == "MONTHLY":
        if bymonths or (bymonthdays and byday_specs):
            return [start_native], rule_preview
        y, mo = start_native.year, start_native.month
        stop = False
        for _ in range(max_iters):
            cands_days: list[int] = []
            days_in_m = calendar.monthrange(y, mo)[1]
            if byday_specs:
                for nth, wd in byday_specs:
                    if nth is not None:
                        day = _nth_weekday_of_month(y, mo, wd, nth)
                        if day is not None:
                            cands_days.append(day)
                    else:
                        cands_days.extend(d for d in range(1, days_in_m + 1) if datetime(y, mo, d).weekday() == wd)
                cands_days = sorted(set(cands_days))
            elif bymonthdays:
                cands_days = _resolve_monthdays(days_in_m, bymonthdays)
            else:
                if start_native.day <= days_in_m:
                    cands_days = [start_native.day]
            for d in cands_days:
                cand = _make_dt(y, mo, d)
                if not _accept(cand):
                    stop = True
                    break
            if stop or _make_dt(y, mo, 1) > horizon or (until_dt is not None and _make_dt(y, mo, 1) > until_dt):
                break
            y, mo = _advance_months(y, mo, interval)

    elif freq == "YEARLY":
        if (byday_specs and not bymonths) or (bymonthdays and byday_specs):
            return [start_native], rule_preview
        target_months = bymonths if bymonths else [start_native.month]
        y = start_native.year
        stop = False
        for _ in range(max_iters):
            for mo in target_months:
                days_in_m = calendar.monthrange(y, mo)[1]
                cands_days_y: list[int] = []
                if byday_specs:
                    for nth, wd in byday_specs:
                        if nth is not None:
                            day = _nth_weekday_of_month(y, mo, wd, nth)
                            if day is not None:
                                cands_days_y.append(day)
                        else:
                            cands_days_y.extend(
                                d for d in range(1, days_in_m + 1) if datetime(y, mo, d).weekday() == wd
                            )
                    cands_days_y = sorted(set(cands_days_y))
                elif bymonthdays:
                    cands_days_y = _resolve_monthdays(days_in_m, bymonthdays)
                elif start_native.day <= days_in_m:
                    cands_days_y = [start_native.day]
                for d in cands_days_y:
                    cand = _make_dt(y, mo, d)
                    if not _accept(cand):
                        stop = True
                        break
                if stop:
                    break
            if stop or y > horizon.year + 1 or (until_dt is not None and y > until_dt.year + 1):
                break
            y += interval

    return results, None


def _generate_rrule_starts(
    start_native: datetime,
    rrule_raw: str,
    *,
    horizon: datetime,
    default_tz: Any,
    all_day: bool,
) -> list[datetime]:
    """Expand common RFC 5545 ``RRULE`` occurrences up to *horizon* (DST-safe wall clock)."""
    starts, _warn = _generate_rrule_starts_checked(
        start_native,
        rrule_raw,
        horizon=horizon,
        default_tz=default_tz,
        all_day=all_day,
    )
    return starts


def _expand_ics_vevent(
    fields: Mapping[str, tuple[dict[str, str], str]],
    *,
    exdates: list[tuple[dict[str, str], str]],
    default_tz: Any,
    now: datetime,
    horizon: datetime,
    overrides_by_uid: Mapping[str, set[int]],
    override_dates_by_uid: Mapping[str, set[tuple[int, int, int]]],
    warnings_out: Optional[list[str]] = None,
) -> list[CalendarEvent]:
    status_val = _unescape_ics(fields["STATUS"][1]).upper() if "STATUS" in fields else ""
    if status_val == "CANCELLED":
        return []
    if "DTSTART" not in fields:
        return []

    start_params, start_raw = fields["DTSTART"]
    start_native, all_day, _native_tz = _parse_ics_dt_native(start_raw, default_tz=default_tz, params=start_params)
    if start_native is None:
        return []

    duration: Optional[timedelta] = None
    if "DTEND" in fields:
        end_params, end_raw = fields["DTEND"]
        end_native, _end_all_day, _ = _parse_ics_dt_native(end_raw, default_tz=default_tz, params=end_params)
        if end_native is not None:
            duration = end_native - start_native
    if duration is None and "DURATION" in fields:
        duration = _parse_ics_duration(fields["DURATION"][1])
    if duration is None or duration <= timedelta(0):
        duration = timedelta(days=1) if all_day else timedelta(hours=1)

    uid = _unescape_ics(fields["UID"][1]) if "UID" in fields else ""
    summary = (_unescape_ics(fields["SUMMARY"][1]) if "SUMMARY" in fields else "") or "(Untitled)"
    location = _unescape_ics(fields["LOCATION"][1]) if "LOCATION" in fields else ""
    is_override = "RECURRENCE-ID" in fields
    rrule_raw = fields["RRULE"][1] if ("RRULE" in fields and not is_override) else ""

    if not rrule_raw:
        s_local = start_native.astimezone(default_tz)
        e_local = (start_native + duration).astimezone(default_tz)
        if e_local < now or s_local > horizon:
            return []
        return [CalendarEvent(
            event_id=uid,
            title=summary,
            start=s_local,
            end=e_local,
            all_day=all_day,
            location=location,
            source_backend="ics",
        )]

    excluded_ts: set[int] = set()
    excluded_dates: set[tuple[int, int, int]] = set()
    for ex_params, ex_val in exdates:
        for tok in ex_val.split(","):
            ex_dt, ex_all_day = _parse_ics_dt(tok.strip(), default_tz=default_tz, params=ex_params)
            if ex_dt is not None:
                excluded_ts.add(int(ex_dt.timestamp()))
                if ex_all_day or all_day:
                    excluded_dates.add((ex_dt.year, ex_dt.month, ex_dt.day))
    if uid:
        excluded_ts.update(overrides_by_uid.get(uid, ()))
        if all_day:
            excluded_dates.update(override_dates_by_uid.get(uid, ()))

    starts, rrule_warn = _generate_rrule_starts_checked(
        start_native,
        rrule_raw,
        horizon=horizon,
        default_tz=default_tz,
        all_day=all_day,
    )
    if rrule_warn and warnings_out is not None:
        warnings_out.append(rrule_warn)
    out: list[CalendarEvent] = []
    for idx, occ_native in enumerate(starts):
        s_local = occ_native.astimezone(default_tz)
        e_local = (occ_native + duration).astimezone(default_tz)
        if e_local < now or s_local > horizon:
            continue
        if int(s_local.timestamp()) in excluded_ts:
            continue
        if all_day and (s_local.year, s_local.month, s_local.day) in excluded_dates:
            continue
        ev_id = f"{uid}_{s_local.strftime('%Y%m%dT%H%M%S')}" if (uid and idx > 0) else uid
        out.append(CalendarEvent(
            event_id=ev_id,
            title=summary,
            start=s_local,
            end=e_local,
            all_day=all_day,
            location=location,
            source_backend="ics",
        ))
    return out


def _build_ics_event(fields: dict[str, str], *, default_tz: Any) -> Optional[CalendarEvent]:
    wrapped = {k: ({}, v) for k, v in fields.items()}
    now_min = datetime(1970, 1, 1, tzinfo=timezone.utc).astimezone(default_tz)
    horizon_max = datetime(9999, 1, 1, tzinfo=timezone.utc).astimezone(default_tz)
    items = _expand_ics_vevent(
        wrapped,
        exdates=[],
        default_tz=default_tz,
        now=now_min,
        horizon=horizon_max,
        overrides_by_uid={},
        override_dates_by_uid={},
    )
    return items[0] if items else None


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
    return _ICS_UNESCAPE_RE.sub(lambda m: " " if m.group(1) in ("n", "N") else m.group(1), val)
