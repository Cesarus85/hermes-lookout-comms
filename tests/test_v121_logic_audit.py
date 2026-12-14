"""Comprehensive v1.2.1 regression tests covering the full hermes-lookout-comms logic audit."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from _loader import load_plugin_package

load_plugin_package()

from hermes_lookout_comms_pkg.analyzer import (  # noqa: E402
    analyze_comms,
    analyze_comms_with_stats,
    suggest_vip_candidates,
)
from hermes_lookout_comms_pkg.calendar_reader import (  # noqa: E402
    CalendarEvent,
    list_google_calendars,
    parse_ics_text,
    read_calendar_google_oauth,
    read_upcoming_events,
)
from hermes_lookout_comms_pkg.commands import (  # noqa: E402
    CommsController,
    _is_unconfigured_source_error,
)
from hermes_lookout_comms_pkg.config import (  # noqa: E402
    CalendarConfig,
    MailConfig,
    load_comms_config,
    resolve_imap_account_secrets,
)
from hermes_lookout_comms_pkg.imap_idle import _drain_until_tag  # noqa: E402
from hermes_lookout_comms_pkg.llm_triage import (  # noqa: E402
    _extract_json_dict,
    run_stage2_llm_triage,
)
from hermes_lookout_comms_pkg.mail_reader import (  # noqa: E402
    MailEnvelope,
    _decode_mime_header,
    _parse_mail_date,
    parse_gog_gmail,
    read_mail_imap,
)
from hermes_lookout_comms_pkg.store import CommsStore  # noqa: E402
from hermes_lookout_comms_pkg.tools import build_comms_rules_handler  # noqa: E402


class _FakeUidImapConn:
    """Fake IMAP connection verifying UID-based search/fetch, UIDVALIDITY, and error isolation."""

    def __init__(self, headers_by_uid: dict[bytes, bytes], *, uidvalidity: str = "424242") -> None:
        self._headers = headers_by_uid
        self._uidvalidity = uidvalidity
        self.uid_calls: list[tuple] = []
        self.untagged_responses = {"UIDVALIDITY": [uidvalidity.encode("ascii")]}

    def login(self, _u: str, _p: str):
        return "OK", [b"ok"]

    def select(self, _folder: str, readonly: bool = True):
        assert readonly is True
        return "OK", [str(len(self._headers)).encode("ascii")]

    def response(self, code: str):
        if code == "UIDVALIDITY":
            return code, [self._uidvalidity.encode("ascii")]
        return code, [None]

    def uid(self, command: str, *args):
        self.uid_calls.append((command, args))
        if command == "search":
            return "OK", [b" ".join(self._headers.keys())]
        if command == "fetch":
            uid = args[0]
            if uid == b"999":
                raise RuntimeError("corrupt message envelope")
            return "OK", [(b"1 (BODY[HEADER] {10})", self._headers[uid])]
        raise AssertionError(f"Unexpected uid command: {command}")

    def logout(self):
        return "BYE", [b"bye"]


class TestV121CommsLogicAudit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.store = CommsStore(data_dir=self.tmp / "comms")
        self.now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ── 1. IMAP UIDs + UIDVALIDITY + unknown charset + per-message error isolation ──

    def test_imap_uses_stable_uids_and_isolates_unknown_charset_and_bad_message(self) -> None:
        fake_conn = _FakeUidImapConn(
            {
                b"101": (
                    b"From: =?unknown-8bit?Q?Alice_M=FCller?= <alice@example.org>\r\n"
                    b"Subject: =?bogus-charset?Q?Rechnung_123?=\r\n"
                    b"Date: Thu, 10 Dec 2026 11:00:00 +0000\r\n\r\n"
                ),
                b"999": b"",  # raises RuntimeError in fetch -> MUST NOT abort scan!
                b"102": (
                    b"From: Bob <bob@example.org>\r\n"
                    b"Subject: Termin morgen\r\n"
                    b"Date: Thu, 10 Dec 2026 11:30:00 +0000\r\n\r\n"
                ),
            },
            uidvalidity="777",
        )
        env = {
            "LOOKOUT_IMAP_HOST": "imap.example.org",
            "LOOKOUT_IMAP_USER": "me@example.org",
            "LOOKOUT_IMAP_PASSWORD": "pw",
        }
        with mock.patch("hermes_lookout_comms_pkg.mail_reader.imaplib.IMAP4_SSL", return_value=fake_conn):
            items, err = read_mail_imap(MailConfig(backend="imap"), now_dt=self.now, env=env)

        # H04 fix: corrupt UID 999 is isolated so valid messages survive, AND an explicit
        # incomplete-fetch error is propagated so auto-resolve will NOT treat the scan as complete.
        self.assertIsNotNone(err)
        self.assertIn("incomplete IMAP fetch", err or "")
        self.assertEqual([m.msg_id for m in items], ["777:102", "777:101"])
        self.assertTrue(any(c[0] == "search" for c in fake_conn.uid_calls))
        self.assertIn("Rechnung_123", items[1].subject.replace(" ", "_"))

        # Direct unit check for unknown RFC 2047 charset
        decoded = _decode_mime_header("=?unknown-8bit?Q?Hello_World?=")
        self.assertEqual(decoded, "Hello World")

    def test_multi_account_secret_isolation_never_leaks_base_password(self) -> None:
        env = {
            "LOOKOUT_IMAP_HOST": "imap.personal.example",
            "LOOKOUT_IMAP_USER": "me@personal.example",
            "LOOKOUT_IMAP_PASSWORD": "personal-secret-password",
            "LOOKOUT_IMAP_HOST_WORK": "imap.work.example",
            "LOOKOUT_IMAP_USER_WORK": "me@work.example",
            # Deliberately missing LOOKOUT_IMAP_PASSWORD_WORK!
        }
        cfg = MailConfig(account="work")
        host, user, pw, port = resolve_imap_account_secrets(cfg, "work", environ=env, multi_account=False)
        self.assertEqual(host, "imap.work.example")
        self.assertEqual(user, "me@work.example")
        self.assertEqual(pw, "", "Must NEVER fall back to personal base password when _WORK host/user exist!")
        self.assertEqual(port, 993)

        # In multi-account mode, an unconfigured named account ("work2") must NOT silently scan personal!
        h2, u2, p2, _ = resolve_imap_account_secrets(
            MailConfig(accounts=("personal", "work2")),
            "work2",
            environ=env,
            multi_account=True,
        )
        self.assertEqual((h2, u2, p2), ("", "", ""))

    # ── 2. ICS parser: VALARM isolation, TZID, DURATION, RRULE, EXDATE, RECURRENCE-ID ──

    def test_ics_parser_valarm_tzid_duration_rrule_exdate_and_unescape(self) -> None:
        ics = "\r\n".join([
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            # 1. Nested VALARM must NOT overwrite VEVENT SUMMARY; TZID + DURATION + escaped \\n
            "BEGIN:VEVENT",
            "UID:ev-valarm",
            "DTSTART;TZID=Europe/Berlin:20261210T150000",
            "DURATION:PT1H30M",
            r"SUMMARY:Doctor Visit\\not-alarm\, Room 3",
            "LOCATION:Clinic Main St",
            "BEGIN:VALARM",
            "ACTION:DISPLAY",
            "SUMMARY:ALARM REMINDER",
            "DESCRIPTION:Wake up",
            "END:VALARM",
            "END:VEVENT",
            # 2. Weekly recurring event started 3 weeks ago with EXDATE on 2026-12-10
            "BEGIN:VEVENT",
            "UID:ev-weekly",
            "DTSTART:20261119T140000Z",
            "DTEND:20261119T150000Z",
            "RRULE:FREQ=WEEKLY;BYDAY=TH,FR;COUNT=10",
            "EXDATE:20261210T140000Z",
            "SUMMARY:Weekly Standup",
            "END:VEVENT",
            # 3. RECURRENCE-ID override for Friday 2026-12-11
            "BEGIN:VEVENT",
            "UID:ev-weekly",
            "RECURRENCE-ID:20261211T140000Z",
            "DTSTART:20261211T160000Z",
            "DTEND:20261211T170000Z",
            "SUMMARY:Weekly Standup (Moved)",
            "END:VEVENT",
            "END:VCALENDAR",
        ])
        events = parse_ics_text(ics, now_dt=self.now, lookahead_hours=48)
        by_title = {e.title: e for e in events}

        # VALARM did not overwrite SUMMARY; \\n preserved literal backslash + n
        self.assertIn(r"Doctor Visit\not-alarm, Room 3", by_title)
        doc = by_title[r"Doctor Visit\not-alarm, Room 3"]
        # 15:00 Europe/Berlin in December (CET, UTC+1) == 14:00 UTC, duration 90m -> 15:30 UTC
        self.assertEqual(doc.start.astimezone(timezone.utc), datetime(2026, 12, 10, 14, 0, tzinfo=timezone.utc))
        self.assertEqual(doc.end.astimezone(timezone.utc), datetime(2026, 12, 10, 15, 30, tzinfo=timezone.utc))

        # Dec 10 excluded by EXDATE; Dec 11 original replaced by RECURRENCE-ID override!
        self.assertNotIn("Weekly Standup", by_title)
        self.assertIn("Weekly Standup (Moved)", by_title)
        self.assertEqual(
            by_title["Weekly Standup (Moved)"].start.astimezone(timezone.utc),
            datetime(2026, 12, 11, 16, 0, tzinfo=timezone.utc),
        )

    def test_google_calendar_pagination_partial_error_and_unconfigured_segments(self) -> None:
        calls: list[str] = []

        def _fake_get(_provider: str, _method: str, url: str, **_kw):
            calls.append(url)
            if "/calendarList" in url:
                if "pageToken=p2" not in url:
                    body = {"items": [{"id": "primary", "summary": "Primary", "primary": True}], "nextPageToken": "p2"}
                else:
                    body = {"items": [{"id": "team@group", "summary": "Team"}]}
                return SimpleNamespace(status=200, body=json.dumps(body))
            if "broken-cal" in url:
                return SimpleNamespace(status=403, body="forbidden")
            if "pageToken=ev2" not in url:
                body = {
                    "items": [{
                        "id": "e1", "summary": "Event Page 1",
                        "start": {"dateTime": "2026-12-10T14:00:00Z"},
                        "end": {"dateTime": "2026-12-10T15:00:00Z"},
                    }],
                    "nextPageToken": "ev2",
                }
            else:
                body = {
                    "items": [{
                        "id": "e2", "summary": "Event Page 2",
                        "start": {"dateTime": "2026-12-10T16:00:00Z"},
                        "end": {"dateTime": "2026-12-10T17:00:00Z"},
                    }]
                }
            return SimpleNamespace(status=200, body=json.dumps(body))

        cfg = CalendarConfig(backend="google_oauth", calendar_ids=("primary", "broken-cal"))
        events, backend, err = read_upcoming_events(cfg, now_dt=self.now, request_fn=_fake_get)
        self.assertEqual(backend, "google_oauth")
        self.assertEqual([e.event_id for e in events], ["e1", "e2"])
        self.assertIsNotNone(err)
        self.assertIn("broken-cal", err or "")

        cals, cerr = list_google_calendars(cfg, now_dt=self.now, request_fn=_fake_get)
        self.assertIsNone(cerr)
        self.assertEqual([c["id"] for c in cals], ["primary", "team@group"])

        # Partial real error + fallback unconfigured MUST NOT be hidden as unconfigured!
        self.assertFalse(
            _is_unconfigured_source_error(
                "ics",
                "ics: TLS handshake failed | google_oauth: not signed in",
                ever_succeeded=False,
            )
        )
        self.assertTrue(
            _is_unconfigured_source_error(
                "google_oauth",
                "google_oauth: Google Calendar OAuth unavailable in this context | gog: gog binary not found",
                ever_succeeded=False,
            )
        )

    # ── 3. Analyzer: declined events, nested/midnight overlaps, URL clash, promo, updated invite ──

    def test_analyzer_declined_nested_midnight_url_promo_english_and_updated_invite(self) -> None:
        events = [
            # Declined event MUST NOT cause overlaps or upcoming alerts
            CalendarEvent(
                "e-decl", "Dentist Appointment",
                datetime(2026, 12, 10, 14, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc),
                False, "Clinic St 1", "google_oauth", response_status="declined",
            ),
            # Nested 3-event overlap: A(15-18), B(15:30-16), C(16:30-17) -> A overlaps B AND A overlaps C!
            CalendarEvent(
                "e-a", "Workshop Block",
                datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 10, 18, 0, tzinfo=timezone.utc),
                False, "https://zoom.us/j/99999", "google_oauth", response_status="accepted",
            ),
            CalendarEvent(
                "e-b", "Quick Sync",
                datetime(2026, 12, 10, 15, 30, tzinfo=timezone.utc),
                datetime(2026, 12, 10, 16, 0, tzinfo=timezone.utc),
                False, "Google Meet", "google_oauth", response_status="accepted",
            ),
            CalendarEvent(
                "e-c", "Design Check",
                datetime(2026, 12, 10, 16, 30, tzinfo=timezone.utc),
                datetime(2026, 12, 10, 17, 0, tzinfo=timezone.utc),
                False, "", "google_oauth", response_status="accepted",
            ),
            # Midnight-crossing overlap: 23:30-00:30 overlaps 00:15-01:00
            CalendarEvent(
                "e-late", "Release Cut",
                datetime(2026, 12, 10, 23, 30, tzinfo=timezone.utc),
                datetime(2026, 12, 11, 0, 30, tzinfo=timezone.utc),
                False, "", "google_oauth", response_status="accepted",
            ),
            CalendarEvent(
                "e-mid", "Post-Release Check",
                datetime(2026, 12, 11, 0, 15, tzinfo=timezone.utc),
                datetime(2026, 12, 11, 1, 0, tzinfo=timezone.utc),
                False, "", "google_oauth", response_status="accepted",
            ),
        ]
        mails = [
            # Zoom URL in mail & calendar MUST NOT trigger false Mail<->Calendar clash
            MailEnvelope("m-url", "Bob <bob@zoom.us>", "Session moved to https://zoom.us/j/123", self.now, True, "imap"),
            # Promo with "Angebot" + "Rabatt" MUST be blocked!
            MailEnvelope("m-promo", "Store <deals@shop.example>", "Angebot: 50% Rabatt auf alles!", self.now, True, "imap"),
            # Human at @marketing-agentur.de MUST NOT be dropped as bulk!
            MailEnvelope("m-human", "Anna <anna@marketing-agentur.de>", "Bitte um Rückmeldung zur Frist", self.now, True, "imap"),
            # English "terminal" / "determine" MUST NOT falsely match German "termin"!
            MailEnvelope("m-eng", "Dev <dev@example.org>", "How to determine terminal output", self.now, True, "imap"),
            # Updated invitation MUST NOT be suppressed even when event is accepted!
            MailEnvelope("m-upd", "Org <org@example.org>", "Updated invitation: Quick Sync @ Thu Dec 10", self.now, True, "imap"),
        ]
        findings, stats = analyze_comms_with_stats(mails=mails, events=events, now_dt=self.now)
        titles = [f.title for f in findings]

        # Declined Dentist event produced ZERO alerts
        self.assertFalse(any("Dentist" in t for t in titles), titles)
        # Nested overlap A & C AND midnight overlap both caught!
        self.assertTrue(any("Workshop Block" in t and "Design Check" in t for t in titles), titles)
        self.assertTrue(any("Release Cut" in t and "Post-Release Check" in t for t in titles), titles)
        # Virtual Zoom / Google Meet links did NOT trigger Upcoming Event Soon
        self.assertFalse(any(t.startswith("Upcoming Event Soon:") for t in titles), titles)
        # No false Mail <-> Calendar clash from zoom.us URL
        self.assertFalse(any(f.source == "mail_calendar" for f in findings), titles)
        # Promo blocked, human @marketing-agentur.de kept, English "determine terminal" NOT flagged
        self.assertFalse(any("Rabatt" in t for t in titles), titles)
        self.assertTrue(any("Rückmeldung zur Frist" in t for t in titles), titles)
        self.assertFalse(any("determine terminal" in t for t in titles), titles)
        # Updated invitation kept with update-specific action
        upd = [f for f in findings if "Updated invitation: Quick Sync" in f.title]
        self.assertEqual(len(upd), 1, titles)
        self.assertIn("updated", upd[0].suggested_action.lower())
        # English no-signal human mail goes to ambiguous_human_mails for optional Stage 2 triage
        self.assertTrue(any(m.msg_id == "m-eng" for m in stats.ambiguous_human_mails))

    def test_suggest_vip_handles_unquoted_comma_names_and_human_domains(self) -> None:
        headers = [
            ("Müller, Anna <anna@marketing-agentur.de>", self.now),
            ("Müller, Anna <anna@marketing-agentur.de>", self.now),
            ("Newsletter <newsletter@shop.example>", self.now),
            ("Newsletter <newsletter@shop.example>", self.now),
        ]
        cands = suggest_vip_candidates(headers, min_count=2)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["email"], "anna@marketing-agentur.de")
        self.assertEqual(cands[0]["name"], "Müller, Anna")

    # ── 4. Priority cap, honest emitted flag, safe auto-resolve, Stage 2 triage ──

    def test_priority_sorting_before_cap_and_honest_emitted_tracking(self) -> None:
        events = [
            CalendarEvent(
                f"ev-{i}", f"Meeting {i}",
                self.now + timedelta(hours=2 + i),
                self.now + timedelta(hours=3 + i),
                False, f"Office Building {i}", "google_oauth", response_status="accepted",
            )
            for i in range(6)
        ]
        mails = [
            MailEnvelope("vip-1", "Boss <boss@vip.example>", "Quick ping", self.now, True, "imap", "default"),
        ]
        cfg_state = {
            "mode": "active",
            "max_findings_per_scan": 3,
            "mail": {"enabled": True, "vip_senders": ["boss@vip.example"]},
            "calendar": {"enabled": True},
        }
        emitted: list[dict] = []
        # First scan: emit_finding returns 0 (no subscriber) -> emitted_count MUST be 0 and DB emitted=0
        ctrl_no_sub = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_state),
            set_config=lambda k, v: cfg_state.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            emit_finding=lambda _p: 0,
            has_proactive_core=lambda: False,
            mail_reader=lambda _c, **_kw: (mails, "imap", None),
            calendar_reader=lambda _c, **_kw: (events, "google_oauth", None),
            now_provider=lambda: self.now,
        )
        r0 = ctrl_no_sub.run_scan(force=True)
        self.assertEqual(len(r0.new_findings), 3)
        # High-priority VIP Mail MUST be first despite 6 calendar findings!
        self.assertEqual(r0.new_findings[0].priority, "high")
        self.assertIn("VIP Mail", r0.new_findings[0].title)
        self.assertEqual(r0.emitted_count, 0)
        self.assertTrue(all(row["emitted"] == 0 for row in self.store.list_findings()))

        # Clear & re-scan with subscriber returning 1 -> emitted=1 in DB
        self.store.clear_findings()
        ctrl_sub = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_state),
            set_config=lambda k, v: cfg_state.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (emitted.append(p) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: (mails, "imap", None),
            calendar_reader=lambda _c, **_kw: (events, "google_oauth", None),
            now_provider=lambda: self.now,
        )
        r1 = ctrl_sub.run_scan(force=True)
        self.assertEqual(r1.emitted_count, 3)
        self.assertTrue(all(row["emitted"] == 1 for row in self.store.list_findings()))

    def test_auto_resolve_never_resolves_on_lookback_expiry_or_truncated_page(self) -> None:
        clock = [self.now]
        mail_list = [MailEnvelope("u1", "Alice <a@example.org>", "Rechnung #1", self.now, True, "imap", "default")]
        truncated_set: list[set[str]] = [set()]
        resolves: list[dict] = []
        cfg_state = {"mode": "active", "mail": {"enabled": True, "lookback_hours": 48, "max_messages": 25}}

        ctrl = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_state),
            set_config=lambda k, v: cfg_state.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            emit_finding=lambda _p: 1,
            emit_resolve=lambda p: (resolves.append(p) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: (list(mail_list), "imap", None, set(truncated_set[0])),
            calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
            now_provider=lambda: clock[0],
        )
        r1 = ctrl.run_scan(force=True)
        self.assertEqual(r1.emitted_count, 1)

        # Truncated mailbox missing u1 -> MUST NOT auto-resolve!
        mail_list.clear()
        truncated_set[0] = {"default"}
        clock[0] = self.now + timedelta(hours=2)
        r_trunc = ctrl.run_scan(force=True)
        self.assertEqual(r_trunc.resolved_count, 0)
        self.assertEqual(len(resolves), 0)

        # Aged past lookback (50h) -> MUST NOT assume read just because lookback window dropped it!
        truncated_set[0] = set()
        clock[0] = self.now + timedelta(hours=50)
        r_old = ctrl.run_scan(force=True)
        self.assertEqual(r_old.resolved_count, 0)
        self.assertEqual(len(resolves), 0)

        # Inside lookback window + NOT truncated + absent -> legitimately read -> auto-resolves!
        clock[0] = self.now + timedelta(hours=4)
        r_read = ctrl.run_scan(force=True)
        self.assertEqual(r_read.resolved_count, 1)
        self.assertEqual(len(resolves), 1)

    def test_stage2_triage_circuit_breaker_newest_first_and_json_scanner(self) -> None:
        # _extract_json_dict skips leading non-JSON braces in prose
        parsed = _extract_json_dict(
            'Note {context}: here is the result {"actionable": true, "priority": "high", "reason": "Urgent"}'
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertTrue(parsed["actionable"])

        # Circuit breaker stops after 2 consecutive provider exceptions instead of hammering 5x
        mails = [
            MailEnvelope(f"m{i}", f"u{i}@example.org", f"Subject {i}", self.now - timedelta(hours=10 - i), True, "imap")
            for i in range(5)
        ]
        calls: list[str] = []

        def _failing_llm(_s: str, subj: str):
            calls.append(subj)
            raise TimeoutError("provider unreachable")

        res = run_stage2_llm_triage(
            mails,
            store=self.store,
            llm_caller=_failing_llm,
            max_calls=5,
            now_ts=int(self.now.timestamp()),
        )
        self.assertEqual(res.llm_calls, 2)
        self.assertEqual(res.provider_errors, 2)
        self.assertEqual(res.skipped_cap, 3)
        # Newest-first ordering verified: Subject 4 then Subject 3
        self.assertEqual(calls, ["Subject 4", "Subject 3"])

    def test_scalar_config_epoch_dates_tools_and_imap_drain_desync(self) -> None:
        cfg = load_comms_config({"calendar": {"calendar_ids": "primary", "ics_paths": "/tmp/a.ics"}})
        self.assertEqual(cfg.calendar.calendar_ids, ("primary",))
        self.assertEqual(cfg.calendar.ics_paths, ("/tmp/a.ics",))

        # Epoch ms date parsing (Gmail internalDate) + tolerant gog JSON with warning prefix
        dt_ms = _parse_mail_date("1765368000000", default_tz=timezone.utc)
        self.assertIsNotNone(dt_ms)
        gog_items = parse_gog_gmail('WARNING: cache refresh\n[{"id": "g1", "from": "a@b.de", "subject": "Hi", "internalDate": "1765368000000"}]')
        self.assertEqual(len(gog_items), 1)
        self.assertIsNotNone(gog_items[0].received_at)

        # tools.py rejects newline in sender pattern and returns ok=False when mail disabled on warmup
        cfg_state = {"mode": "active", "mail": {"enabled": False}}
        ctrl = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_state),
            set_config=lambda k, v: cfg_state.__setitem__(k, v),
            profile_name_provider=lambda: "test",
        )
        handler = build_comms_rules_handler(ctrl)
        bad_val = json.loads(handler({"action": "vip_add", "value": "a@b.de\nEvil"}))
        self.assertFalse(bad_val["ok"])
        disabled_warm = json.loads(handler({"action": "warmup"}))
        self.assertFalse(disabled_warm["ok"])

        # _drain_until_tag raises ConnectionError if tag never arrives (prevents stream desync)
        class _EndlessConn:
            def readline(self) -> bytes:
                return b"* 1 EXISTS\r\n"

        with self.assertRaises(ConnectionError):
            _drain_until_tag(_EndlessConn(), b"A001", last_exists=0, max_lines=5)


if __name__ == "__main__":
    unittest.main()
