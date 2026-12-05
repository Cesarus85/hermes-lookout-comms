"""Strictly read-only calendar readers (Google OAuth Calendar v3 GET, stdlib ICS, gog).

Invariants:
- NEVER creates, modifies, or deletes calendar events.
- ``google_oauth`` reads ``<HERMES_HOME>/google_token.json`` read-only (NEVER rewrites it),
  refreshes the access token strictly in memory when needed, and performs ONLY HTTP ``GET``
  requests against Google Calendar API v3.
- ICS feeds require ``https://`` (no plain HTTP) or local ``.ics`` files.
- ``gog`` is invoked with ``--enable-commands=calendar.events`` and ``shell=False``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Callable, Mapping, Optional
import urllib.parse
import urllib.request

from .config import CalendarConfig
from .mail_reader import find_binary, loads_json_tolerant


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


def resolve_google_token_path(
    cfg: CalendarConfig,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[Path]:
    """Return a readable Google OAuth token JSON with calendar scope, or None."""
    environ = env if env is not None else os.environ
    if cfg.google_token_path:
        candidate = Path(cfg.google_token_path).expanduser()
    else:
        hermes_home = Path(environ.get("HERMES_HOME") or (Path.home() / ".hermes")).expanduser()
        candidate = hermes_home / "google_token.json"
    if not candidate.is_file():
        return None
    try:
        data = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if not (data.get("token") or data.get("refresh_token")):
        return None
    scopes = data.get("scopes")
    if isinstance(scopes, list) and scopes:
        if not any("calendar" in str(s).lower() for s in scopes):
            return None
    return candidate


def read_upcoming_events(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[list[CalendarEvent], str, Optional[str]]:
    """Read upcoming calendar events strictly read-only.

    Returns ``(events, backend_used, optional_error)``.
    """
    if not cfg.enabled:
        return [], "disabled", None
    now = now_dt or datetime.now().astimezone()
    environ = env if env is not None else os.environ

    has_ics = bool(cfg.ics_paths or (environ.get(cfg.ics_url_env) or "").strip())
    has_google_oauth = resolve_google_token_path(cfg, env=environ) is not None
    order: list[str]
    if cfg.backend != "auto":
        order = [cfg.backend]
    else:
        order = []
        if has_ics:
            order.append("ics")
        if has_google_oauth:
            order.append("google_oauth")
        if find_binary("gog"):
            order.append("gog")

    if not order:
        return (
            [],
            "none",
            f"Kein Kalender-Backend konfiguriert (google_token.json, {cfg.ics_url_env}, ics_paths oder gog).",
        )

    last_err: Optional[str] = None
    for backend in order:
        if backend == "ics":
            events, err = read_calendar_ics(cfg, now_dt=now, env=environ)
        elif backend == "google_oauth":
            events, err = read_calendar_google_oauth(cfg, now_dt=now, env=environ)
        elif backend == "gog":
            events, err = read_calendar_gog(cfg, now_dt=now)
        else:
            continue
        if err is None:
            return events, backend, None
        last_err = f"{backend}: {err}"

    return [], order[0], last_err


def read_calendar_google_oauth(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[Mapping[str, str]] = None,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> tuple[list[CalendarEvent], Optional[str]]:
    """Read Google Calendar v3 events strictly via HTTP GET using ``google_token.json``.

    Never mutates ``google_token.json`` on disk; any token refresh lives solely in memory.
    """
    token_path = resolve_google_token_path(cfg, env=env)
    if token_path is None:
        return [], "google_token.json mit Calendar-Scope nicht gefunden"
    try:
        token_data = json.loads(token_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], f"google_token.json nicht lesbar: {exc}"

    now = now_dt or datetime.now().astimezone()
    access_token, err = _ensure_google_access_token(token_data, now_dt=now, opener=opener)
    if err or not access_token:
        return [], err or "kein gültiges OAuth-Access-Token"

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
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
                "User-Agent": "hermes-proactive-comms/0.1",
            },
        )
        try:
            with opener(req, timeout=15) as resp:
                raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        except Exception as exc:
            errors.append(f"Calendar '{cal_id}' GET failed: {str(exc)[:160]}")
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
    env: Optional[Mapping[str, str]] = None,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> tuple[list[dict[str, str]], Optional[str]]:
    """List readable Google Calendars strictly via HTTP GET (never mutates ``google_token.json``)."""
    token_path = resolve_google_token_path(cfg, env=env)
    if token_path is None:
        return [], "google_token.json mit Calendar-Scope nicht gefunden"
    try:
        token_data = json.loads(token_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], f"google_token.json nicht lesbar: {exc}"

    now = now_dt or datetime.now().astimezone()
    access_token, err = _ensure_google_access_token(token_data, now_dt=now, opener=opener)
    if err or not access_token:
        return [], err or "kein gültiges OAuth-Access-Token"

    url = "https://www.googleapis.com/calendar/v3/users/me/calendarList?minAccessRole=reader&maxResults=50"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "User-Agent": "hermes-proactive-comms/0.3",
        },
    )
    try:
        with opener(req, timeout=15) as resp:
            raw = resp.read(1024 * 1024).decode("utf-8", errors="replace")
    except Exception as exc:
        return [], f"Google CalendarList GET fehlgeschlagen: {str(exc)[:160]}"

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


def _ensure_google_access_token(
    token_data: Mapping[str, Any],
    *,
    now_dt: datetime,
    opener: Callable[..., Any],
) -> tuple[Optional[str], Optional[str]]:
    token = str(token_data.get("token") or "").strip()
    expiry_raw = str(token_data.get("expiry") or "").strip()
    needs_refresh = not token
    if expiry_raw:
        iso = expiry_raw[:-1] + "+00:00" if expiry_raw.endswith("Z") else expiry_raw
        try:
            exp_dt = datetime.fromisoformat(iso)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if exp_dt <= now_dt.astimezone(timezone.utc) + timedelta(seconds=60):
                needs_refresh = True
        except ValueError:
            needs_refresh = True
    if not needs_refresh and token:
        return token, None

    refresh_token = str(token_data.get("refresh_token") or "").strip()
    client_id = str(token_data.get("client_id") or "").strip()
    client_secret = str(token_data.get("client_secret") or "").strip()
    token_uri = str(token_data.get("token_uri") or "https://oauth2.googleapis.com/token").strip()
    if not (refresh_token and client_id and client_secret):
        return (token, None) if token else (None, "OAuth-Token abgelaufen und kein refresh_token vorhanden")
    if not token_uri.lower().startswith("https://"):
        return None, "ungültige token_uri (nur https:// erlaubt)"

    body = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }).encode("utf-8")
    req = urllib.request.Request(
        token_uri,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "hermes-proactive-comms/0.1",
        },
    )
    try:
        with opener(req, timeout=15) as resp:
            payload = json.loads(resp.read(128 * 1024).decode("utf-8", errors="replace"))
    except Exception as exc:
        return None, f"OAuth-Token-Refresh fehlgeschlagen: {str(exc)[:160]}"
    refreshed = str((payload or {}).get("access_token") or "").strip()
    if not refreshed:
        return None, "OAuth-Token-Refresh lieferte kein access_token"
    return refreshed, None


def read_calendar_ics(
    cfg: CalendarConfig,
    *,
    now_dt: Optional[datetime] = None,
    env: Optional[dict[str, str]] = None,
) -> tuple[list[CalendarEvent], Optional[str]]:
    now = now_dt or datetime.now().astimezone()
    environ = env if env is not None else os.environ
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

    url = str(environ.get(cfg.ics_url_env) or "").strip()
    if url:
        if not url.lower().startswith("https://"):
            errors.append(f"{cfg.ics_url_env} must use https://")
        else:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "hermes-proactive-comms/0.1"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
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
            title=str(row.get("summary") or row.get("title") or "(Ohne Titel)").strip(),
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
        title=fields.get("SUMMARY", "(Ohne Titel)") or "(Ohne Titel)",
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
    # All-day YYYYMMDD
    if len(text) == 8 and text.isdigit():
        try:
            dt = datetime(int(text[0:4]), int(text[4:6]), int(text[6:8]), 0, 0, tzinfo=default_tz)
            return dt, True
        except ValueError:
            return None, False
    # Date-time YYYYMMDDTHHMMSS[Z]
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
