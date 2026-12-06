"""Unit tests for mail/calendar parsers, low-noise analyzer, and event-bus emission."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from tests._loader import load_plugin_package

pkg = load_plugin_package()
from hermes_lookout_comms_pkg.analyzer import analyze_comms, analyze_comms_with_stats, suggest_vip_candidates
from hermes_lookout_comms_pkg.calendar_reader import (
    CalendarEvent,
    list_google_calendars,
    parse_gog_events,
    parse_ics_text,
    read_calendar_google_oauth,
    resolve_google_token_path,
)
from hermes_lookout_comms_pkg.commands import CommsController
from hermes_lookout_comms_pkg.config import CalendarConfig, MailConfig, load_comms_config, resolve_env_value
from hermes_lookout_comms_pkg.imap_idle import (
    ImapCredentials,
    ImapIdleWatcher,
    MultiImapIdleManager,
    enable_tcp_keepalive,
    is_expunge_line,
    parse_exists_count,
    resolve_imap_credentials,
)
from hermes_lookout_comms_pkg.llm_triage import (
    build_triage_prompt_input,
    parse_triage_response,
    triage_cache_key,
)
from hermes_lookout_comms_pkg.mail_reader import (
    MailEnvelope,
    parse_himalaya_envelopes,
    parse_himalaya_warmup_headers,
)
from hermes_lookout_comms_pkg.store import CommsStore
from hermes_lookout_comms_pkg.tools import build_comms_rules_handler


SAMPLE_ICS = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:ev-1
SUMMARY:Zahnarzt Dr. Müller
LOCATION:Hauptstraße 12
DTSTART:20261203T140000Z
DTEND:20261203T150000Z
END:VEVENT
BEGIN:VEVENT
UID:ev-2
SUMMARY:Projekt Review
DTSTART:20261203T144500Z
DTEND:20261203T153000Z
END:VEVENT
BEGIN:VEVENT
UID:ev-cancelled
STATUS:CANCELLED
SUMMARY:Abgesagtes Meeting
DTSTART:20261203T160000Z
DTEND:20261203T170000Z
END:VEVENT
END:VCALENDAR
"""


class TestCommsParsersAndAnalyzer(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 3, 9, 0, tzinfo=timezone.utc)

    def test_ics_parser_skips_cancelled_and_parses_events(self):
        events = parse_ics_text(SAMPLE_ICS, now_dt=self.now, lookahead_hours=48)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].title, "Zahnarzt Dr. Müller")
        self.assertEqual(events[0].location, "Hauptstraße 12")
        self.assertEqual(events[1].title, "Projekt Review")

    def test_gog_calendar_parser(self):
        raw = json.dumps([
            {
                "id": "g1",
                "summary": "Flug LH400",
                "location": "FRA Terminal 1",
                "start": {"dateTime": "2026-12-03T18:00:00Z"},
                "end": {"dateTime": "2026-12-03T20:00:00Z"},
            }
        ])
        events = parse_gog_events(raw, now_dt=self.now, lookahead_hours=48)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].title, "Flug LH400")

    def test_himalaya_parser_only_keeps_unread_recent(self):
        raw = json.dumps([
            {
                "id": "10",
                "from": {"name": "Max", "addr": "max@example.org"},
                "subject": "Dringend: Rückmeldung Angebot",
                "date": "2026-12-03T08:00:00+00:00",
                "flags": [],
            },
            {
                "id": "11",
                "from": {"name": "Old", "addr": "old@example.org"},
                "subject": "Schon gelesen",
                "date": "2026-12-03T07:00:00+00:00",
                "flags": ["Seen"],
            },
        ])
        mails = parse_himalaya_envelopes(raw, lookback_hours=48, now_dt=self.now)
        self.assertEqual(len(mails), 1)
        self.assertEqual(mails[0].msg_id, "10")
        # Leading warning line before JSON array is tolerated cleanly
        noisy = "WARN rust_tls: minor notice\n" + raw
        self.assertEqual(len(parse_himalaya_envelopes(noisy, lookback_hours=48, now_dt=self.now)), 1)

    def test_analyzer_wired_clash_and_newsletter_filtering(self):
        events = parse_ics_text(SAMPLE_ICS, now_dt=self.now, lookahead_hours=48)
        mails = [
            # Newsletter bulk -> MUST be dropped
            MailEnvelope("m1", "Shop <newsletter@shop.example>", "50% Rabatt heute!", self.now, True, "himalaya"),
            # NoReply transactional flight -> MUST be kept
            MailEnvelope("m2", "Lufthansa <noreply@lufthansa.com>", "Check-in für Ihren Flug geöffnet", self.now, True, "himalaya"),
            # Reschedule mail matching Zahnarzt calendar event -> Mail <-> Calendar clash!
            MailEnvelope("m3", "Praxis <praxis@mueller.de>", "Zahnarzt Termin verschoben auf 16:00", self.now, True, "himalaya"),
            # Human actionable mail
            MailEnvelope("m4", "Steuerberater <sb@kanzlei.de>", "Bitte um Rückmeldung zur Frist", self.now, True, "himalaya"),
            # Appointment mail -> MUST recommend Calendar first!
            MailEnvelope("m5", "Praxis <info@hautarzt.de>", "Termin Hautarzt am Donnerstag", self.now, True, "himalaya"),
        ]
        findings = analyze_comms(mails=mails, events=events, min_buffer_minutes=15, now_dt=self.now)
        sources = [f.source for f in findings]
        titles = [f.title for f in findings]

        self.assertIn("mail_calendar", sources)
        self.assertTrue(any("Schedule Overlap" in t for t in titles))
        self.assertTrue(any("Check-in für Ihren Flug" in t for t in titles))
        self.assertTrue(any("Rückmeldung zur Frist" in t for t in titles))
        appt_findings = [f for f in findings if "Termin Hautarzt" in f.title]
        self.assertEqual(len(appt_findings), 1)
        self.assertIn("Calendar first", appt_findings[0].suggested_action)
        # Newsletter completely filtered out!
        self.assertFalse(any("Rabatt" in t for t in titles))

    def test_controller_shadow_vs_active_event_emission_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = CommsStore(data_dir=Path(tmp) / "comms")
            cfg_state = {"mode": "shadow"}
            emitted: list[dict] = []
            sample_events = parse_ics_text(SAMPLE_ICS, now_dt=self.now, lookahead_hours=48)

            ctrl = CommsController(
                store=store,
                get_config=lambda: load_comms_config(cfg_state),
                set_config=lambda k, v: cfg_state.__setitem__(k, v),
                profile_name_provider=lambda: "personal",
                emit_finding=lambda payload: (emitted.append(payload) or 1),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: ([], "himalaya", None),
                calendar_reader=lambda _c, **_kw: (sample_events, "ics", None),
                now_provider=lambda: self.now,
            )

            # In shadow mode: findings saved locally, ZERO emitted!
            res1 = ctrl.run_scan(force=True)
            self.assertGreater(len(res1.new_findings), 0)
            self.assertEqual(res1.emitted_count, 0)
            self.assertEqual(len(emitted), 0)

            # Switch to active + clear local dedup -> emits to hermes-lookout!
            ctrl.handle_slash("inbox clear")
            self.assertIn("active", ctrl.handle_slash("mode active"))
            res2 = ctrl.run_scan(force=True)
            self.assertGreater(res2.emitted_count, 0)
            self.assertEqual(len(emitted), res2.emitted_count)

            # Second scan -> 0 new, all deduplicated
            res3 = ctrl.run_scan(force=True)
            self.assertEqual(len(res3.new_findings), 0)
            self.assertGreater(res3.skipped_duplicates, 0)

            # Interval default is 0.5h and /comms interval accepts decimal comma
            self.assertEqual(load_comms_config({}).interval_hours, 0.5)
            out_iv = ctrl.handle_slash("interval 0,5")
            self.assertIn("30 min", out_iv)
            self.assertEqual(cfg_state["interval_hours"], 0.5)
            store.close()

    def test_google_oauth_calendar_refresh_in_memory_and_strict_get(self):
        with tempfile.TemporaryDirectory() as tmp:
            hermes_home = Path(tmp)
            token_file = hermes_home / "google_token.json"
            original_payload = json.dumps({
                "token": "expired-token",
                "refresh_token": "r-tok",
                "client_id": "cid",
                "client_secret": "csec",
                "token_uri": "https://oauth2.googleapis.com/token",
                "expiry": "2026-12-01T00:00:00Z",
                "scopes": ["https://www.googleapis.com/auth/calendar"],
            })
            token_file.write_text(original_payload, encoding="utf-8")

            seen_requests: list[tuple[str, str, str]] = []

            class _FakeResp:
                def __init__(self, body: str) -> None:
                    self._body = body.encode("utf-8")

                def read(self, _n: int = -1) -> bytes:
                    return self._body

                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

            def _fake_opener(req, timeout=15):
                url = req.full_url
                method = req.get_method()
                auth = req.get_header("Authorization") or ""
                seen_requests.append((method, url, auth))
                if "oauth2.googleapis.com/token" in url:
                    return _FakeResp(json.dumps({"access_token": "fresh-tok", "expires_in": 3600}))
                return _FakeResp(json.dumps({
                    "items": [
                        {
                            "id": "g-ev-1",
                            "summary": "Kinder Training",
                            "location": "Sportplatz",
                            "start": {"dateTime": "2026-12-03T17:15:00Z"},
                            "end": {"dateTime": "2026-12-03T18:30:00Z"},
                        }
                    ]
                }))

            cfg = CalendarConfig(backend="google_oauth", lookahead_hours=48)
            env = {"HERMES_HOME": str(hermes_home)}
            self.assertEqual(resolve_google_token_path(cfg, env=env), token_file)

            events, err = read_calendar_google_oauth(cfg, now_dt=self.now, env=env, opener=_fake_opener)
            self.assertIsNone(err)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].title, "Kinder Training")
            self.assertEqual(events[0].source_backend, "google_oauth")
            # Token refresh POST + strictly GET for calendar events
            self.assertEqual(len(seen_requests), 2)
            self.assertEqual(seen_requests[0][0], "POST")
            self.assertEqual(seen_requests[1][0], "GET")
            self.assertEqual(seen_requests[1][2], "Bearer fresh-tok")
            # Zero-residue: google_token.json on disk is byte-identical!
            self.assertEqual(token_file.read_text(encoding="utf-8"), original_payload)

    def test_v020_imap_idle_credentials_and_readonly_examine_push(self):
        import socket
        import threading

        # 1. Credential resolution from Himalaya TOML (via auth.cmd mock)
        with tempfile.TemporaryDirectory() as tmp:
            hcfg = Path(tmp) / "config.toml"
            hcfg.write_text(
                '[accounts.gmail]\nemail = "user@gmail.com"\n'
                '[accounts.gmail.backend]\ntype = "imap"\nhost = "imap.gmail.com"\nport = 993\n'
                'login = "user@gmail.com"\n[accounts.gmail.backend.auth]\ntype = "password"\ncmd = "echo secret-pw"\n',
                encoding="utf-8",
            )
            creds, err = resolve_imap_credentials(
                MailConfig(account="gmail", realtime_idle=True),
                env={},
                himalaya_config_path=hcfg,
                command_runner=lambda argv: (0, "mock-app-pw\n", ""),
            )
            self.assertIsNone(err)
            assert creds is not None
            self.assertEqual(creds.host, "imap.gmail.com")
            self.assertEqual(creds.user, "user@gmail.com")
            self.assertEqual(creds.password, "mock-app-pw")
            self.assertEqual(creds.source, "himalaya:gmail")

        # 2. Live RFC 2177 IDLE loop over real socketpair
        self.assertEqual(parse_exists_count(b"* 42 EXISTS\r\n"), 42)
        self.assertIsNone(parse_exists_count(b"* 42 EXPUNGE\r\n"))

        client_sock, server_sock = socket.socketpair()
        select_calls: list[tuple[str, bool]] = []
        sent_cmds: list[bytes] = []
        triggered = threading.Event()
        trigger_count = [0]

        class _FakeImap:
            def __init__(self, _h: str, _p: int) -> None:
                self._rfile = client_sock.makefile("rb")
                self._tag_n = 0

            def login(self, _u: str, _pw: str):
                return ("OK", [b"logged in"])

            def select(self, mailbox: str = "INBOX", readonly: bool = False):
                select_calls.append((mailbox, readonly))
                return ("OK", [b"10"])

            def _new_tag(self) -> bytes:
                self._tag_n += 1
                return f"A{self._tag_n:03d}".encode("ascii")

            def socket(self):
                return client_sock

            def send(self, data: bytes) -> None:
                sent_cmds.append(data)
                if b" ID (" in data:
                    tag = data.split(b" ", 1)[0]
                    server_sock.sendall(tag + b" OK ID completed\r\n")
                elif b"IDLE" in data:
                    # Server acknowledges IDLE, sends shrink (ignored), then new mail (* 11 EXISTS)
                    server_sock.sendall(b"+ idling\r\n* 9 EXISTS\r\n* 11 EXISTS\r\n")
                elif b"DONE" in data:
                    tag = sent_cmds[-2].split(b" ", 1)[0]
                    server_sock.sendall(tag + b" OK IDLE terminated\r\n")

            def readline(self) -> bytes:
                return self._rfile.readline()

            def noop(self):
                return ("OK", [b"NOOP"])

            def logout(self):
                try:
                    self._rfile.close()
                except Exception:
                    pass
                return ("BYE", [b"bye"])

        def _on_mail() -> None:
            trigger_count[0] += 1
            triggered.set()

        watcher = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, folder="INBOX"),
            on_new_mail=_on_mail,
            cred_resolver=lambda _c: (ImapCredentials("imap.gmail.com", 993, "u", "p", "env"), None),
            imap_factory=_FakeImap,
            debounce_seconds=0.0,
            poll_slice_seconds=0.1,
        )
        try:
            self.assertTrue(watcher.start())
            self.assertTrue(triggered.wait(timeout=3.0), "IMAP IDLE did not wake on * 11 EXISTS")
            watcher.stop()
            # Give thread a moment to exit cleanly
            if watcher._thread is not None:
                watcher._thread.join(timeout=2.0)
        finally:
            try:
                client_sock.close()
            except Exception:
                pass
            try:
                server_sock.close()
            except Exception:
                pass

        self.assertEqual(select_calls[0], ("INBOX", True))  # MUST be EXAMINE readonly=True!
        self.assertGreaterEqual(trigger_count[0], 1)
        self.assertTrue(any(b'ID ("name" "hermes-lookout-comms"' in c for c in sent_cmds))
        self.assertTrue(any(b"IDLE" in c for c in sent_cmds))
        self.assertTrue(any(b"DONE" in c for c in sent_cmds))

    def test_v030_vip_and_ignore_senders_rules_and_slash_commands(self):
        events = parse_ics_text(SAMPLE_ICS, now_dt=self.now, lookahead_hours=48)
        mails = [
            # Plain subject from VIP sender -> MUST pass even without keywords!
            MailEnvelope("v1", "School <office@school.example>", "Quick note about tomorrow", self.now, True, "himalaya", "personal"),
            # Urgent/reschedule mail from ignored sender -> MUST be dropped everywhere!
            MailEnvelope("i1", "Promo Clinic <spam@ignore-me.example>", "Dentist appointment rescheduled to 16:00", self.now, True, "himalaya", "personal"),
            MailEnvelope("i2", "Noisy Shop <offers@ignore-me.example>", "Urgent invoice payment due", self.now, True, "himalaya", "personal"),
        ]
        findings = analyze_comms(
            mails=mails,
            events=events,
            vip_senders=("@school.example",),
            ignore_senders=("@ignore-me.example",),
            now_dt=self.now,
        )
        titles = [f.title for f in findings]
        self.assertTrue(any(t.startswith("VIP Mail: Quick note about tomorrow") for t in titles), titles)
        self.assertFalse(any("ignore-me" in f.reason.lower() or "Promo Clinic" in f.reason for f in findings))
        self.assertFalse(any(f.source == "mail_calendar" for f in findings))

        # Test slash commands /comms vip and /comms ignore
        with tempfile.TemporaryDirectory() as tmp:
            store = CommsStore(data_dir=Path(tmp) / "comms")
            cfg_state: dict = {"mode": "active", "mail": {}}

            def _set_nested(key: str, val):
                parts = key.split(".")
                cur = cfg_state
                for p in parts[:-1]:
                    cur = cur.setdefault(p, {})
                cur[parts[-1]] = val

            ctrl = CommsController(
                store=store,
                get_config=lambda: load_comms_config(cfg_state),
                set_config=_set_nested,
                profile_name_provider=lambda: "personal",
            )
            self.assertIn("Added", ctrl.handle_slash("vip add @school.example"))
            self.assertIn("@school.example", ctrl.handle_slash("vip list"))
            self.assertEqual(load_comms_config(cfg_state).mail.vip_senders, ("@school.example",))
            self.assertIn("Removed", ctrl.handle_slash("vip remove @school.example"))
            self.assertEqual(load_comms_config(cfg_state).mail.vip_senders, ())

            self.assertIn("Added", ctrl.handle_slash("ignore add spam@shop.example"))
            self.assertIn("spam@shop.example", ctrl.handle_slash("ignore list"))
            self.assertIn("Cleared", ctrl.handle_slash("ignore clear"))
            self.assertEqual(load_comms_config(cfg_state).mail.ignore_senders, ())
            store.close()

    def test_v030_smart_calendar_invite_crosscheck_and_wider_title(self):
        raw_cal = json.dumps({
            "items": [
                {
                    "id": "ev-gathering",
                    "summary": "Team Gathering",
                    "start": {"dateTime": "2026-12-04T10:00:00Z"},
                    "end": {"dateTime": "2026-12-04T11:00:00Z"},
                    "attendees": [{"email": "me@example.com", "self": True, "responseStatus": "accepted"}],
                },
                {
                    "id": "ev-practice",
                    "summary": "Club Practice Extra",
                    "start": {"dateTime": "2026-12-04T16:00:00Z"},
                    "end": {"dateTime": "2026-12-04T18:00:00Z"},
                    "attendees": [{"email": "me@example.com", "self": True, "responseStatus": "needsAction"}],
                },
            ]
        })
        events = parse_gog_events(raw_cal, now_dt=self.now, lookahead_hours=72, source_backend="google_oauth")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].response_status, "accepted")
        self.assertEqual(events[1].response_status, "needsaction")

        mails = [
            # Already accepted in Google Calendar -> MUST be skipped (zero duplicate noise)!
            MailEnvelope("inv1", "Club <info@club.example>", "Invitation: Team Gathering - Fri 4. Dec. 2026 10:00 - 11:00", self.now, True, "himalaya", "personal"),
            # Present in calendar but needsAction -> kept with smarter suggested_action + full 95-char subject!
            MailEnvelope("inv2", "Club <info@club.example>", "Invitation: Club Practice Extra - Fri 4. Dec. 2026 16:00 - 18:00 (North Hall)", self.now, True, "himalaya", "personal"),
            # Different date (7. Jan. 2027) -> NOT matched against Dec 4 event, keeps "Calendar first"!
            MailEnvelope("inv3", "Club <info@club.example>", "Invitation: Club Practice Extra - Thu 7. Jan. 2027 16:00 - 18:00", self.now, True, "himalaya", "personal"),
        ]
        findings = analyze_comms(mails=mails, events=events, now_dt=self.now)
        mail_findings = [f for f in findings if f.source == "mail"]
        self.assertEqual(len(mail_findings), 2, [f.title for f in mail_findings])
        self.assertFalse(any("Team Gathering" in f.title for f in mail_findings))

        dec4 = next(f for f in mail_findings if "4. Dec." in f.title)
        self.assertIn("Already on your calendar", dec4.suggested_action)
        self.assertIn("(North Hall)", dec4.title)  # Wider [:95] slice preserves full context!

        jan7 = next(f for f in mail_findings if "7. Jan." in f.title)
        self.assertIn("Calendar first", jan7.suggested_action)

    def test_v030_auto_resolve_read_mails_and_past_events_failsafe_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = CommsStore(data_dir=Path(tmp) / "comms")
            cfg_state = {"mode": "active", "mail": {"account": "personal"}}
            emitted_findings: list[dict] = []
            emitted_resolves: list[dict] = []
            clock = [self.now]

            mail_fixture = [[
                MailEnvelope("42", "Clinic <clinic@example.org>", "Dentist checkup appointment", self.now, True, "himalaya", "personal"),
            ], None]
            ev_end = self.now + timedelta(hours=3)
            ev_fixture = [[
                CalendarEvent("ev-flight", "Flight LH400", self.now + timedelta(hours=2), ev_end, False, "FRA", "google_oauth"),
            ]]

            ctrl = CommsController(
                store=store,
                get_config=lambda: load_comms_config(cfg_state),
                set_config=lambda _k, _v: None,
                profile_name_provider=lambda: "personal",
                emit_finding=lambda p: (emitted_findings.append(p) or 1),
                emit_resolve=lambda p: (emitted_resolves.append(p) or 1),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: (list(mail_fixture[0]), "himalaya", mail_fixture[1]),
                calendar_reader=lambda _c, **_kw: (list(ev_fixture[0]), "google_oauth", None),
                now_provider=lambda: clock[0],
            )

            # Scan 1: emits mail + calendar finding
            res1 = ctrl.run_scan(force=True)
            self.assertEqual(res1.emitted_count, 2)
            self.assertEqual(res1.resolved_count, 0)
            self.assertEqual(len(emitted_resolves), 0)

            # Scan 2: transient mail error returns 0 mails -> MUST NOT falsely auto-resolve!
            mail_fixture[0] = []
            mail_fixture[1] = "IMAP timeout"
            res2 = ctrl.run_scan(force=True)
            self.assertEqual(res2.resolved_count, 0)
            self.assertEqual(len(emitted_resolves), 0)

            # Scan 3: mail read (clean scan with 0 unread) + clock passed flight end -> auto-resolves BOTH!
            mail_fixture[1] = None
            ev_fixture[0] = []
            clock[0] = ev_end + timedelta(minutes=10)
            res3 = ctrl.run_scan(force=True)
            self.assertEqual(res3.resolved_count, 2)
            self.assertEqual(len(emitted_resolves), 1)
            self.assertEqual(len(emitted_resolves[0]["fingerprints"]), 2)
            self.assertIn("resolved", ctrl.format_inbox())

            # Scan 4: already resolved -> does not emit duplicate resolve
            res4 = ctrl.run_scan(force=True)
            self.assertEqual(res4.resolved_count, 0)
            self.assertEqual(len(emitted_resolves), 1)
            store.close()

    def test_v030_multi_account_tagging_and_google_calendar_discover(self):
        # 1. Multi-account tagging & distinct fingerprints even with colliding msg_ids
        mails = [
            MailEnvelope("42", "Lead <lead@company.example>", "Urgent: please confirm", self.now, True, "himalaya", "personal"),
            MailEnvelope("42", "Member <m@club.example>", "Urgent: please confirm", self.now, True, "himalaya", "work"),
        ]
        findings = analyze_comms(mails=mails, events=[], multi_account=True, now_dt=self.now)
        self.assertEqual(len(findings), 2)
        self.assertNotEqual(findings[0].fingerprint, findings[1].fingerprint)
        self.assertTrue(findings[0].title.startswith("[personal] Important Mail:"))
        self.assertTrue(findings[1].title.startswith("[work] Important Mail:"))

        # 2. /comms mail accounts & /comms calendar discover/add/remove + read-only GET check
        with tempfile.TemporaryDirectory() as tmp:
            hermes_home = Path(tmp)
            token_file = hermes_home / "google_token.json"
            token_payload = json.dumps({
                "token": "valid-tok",
                "expiry": "2026-12-10T00:00:00Z",
                "scopes": ["https://www.googleapis.com/auth/calendar"],
            })
            token_file.write_text(token_payload, encoding="utf-8")

            seen_methods: list[tuple[str, str]] = []

            class _FakeResp:
                def __init__(self, body: str) -> None:
                    self._body = body.encode("utf-8")
                def read(self, _n: int = -1) -> bytes:
                    return self._body
                def __enter__(self):
                    return self
                def __exit__(self, *_a):
                    return False

            def _fake_opener(req, timeout=15):
                seen_methods.append((req.get_method(), req.full_url))
                return _FakeResp(json.dumps({
                    "items": [
                        {"id": "alice@example.org", "summary": "Alice", "primary": True, "accessRole": "owner"},
                        {"id": "family123@group.calendar.google.com", "summary": "Family Calendar", "accessRole": "writer"},
                    ]
                }))

            cals, err = list_google_calendars(
                CalendarConfig(backend="google_oauth"),
                now_dt=self.now,
                env={"HERMES_HOME": str(hermes_home)},
                opener=_fake_opener,
            )
            self.assertIsNone(err)
            self.assertEqual(len(cals), 2)
            self.assertEqual(cals[0]["primary"], "true")
            self.assertEqual(cals[1]["summary"], "Family Calendar")
            self.assertEqual(seen_methods[0][0], "GET")
            self.assertIn("/users/me/calendarList", seen_methods[0][1])
            self.assertEqual(token_file.read_text(encoding="utf-8"), token_payload)

            store = CommsStore(data_dir=hermes_home / "comms")
            cfg_state: dict = {"mode": "active", "mail": {"account": "personal"}, "calendar": {"calendar_ids": ["primary"]}}

            def _set_nested(key: str, val):
                parts = key.split(".")
                cur = cfg_state
                for p in parts[:-1]:
                    cur = cur.setdefault(p, {})
                cur[parts[-1]] = val

            ctrl = CommsController(
                store=store,
                get_config=lambda: load_comms_config(cfg_state),
                set_config=_set_nested,
                profile_name_provider=lambda: "personal",
                calendar_lister=lambda cfg, **kw: list_google_calendars(cfg, env={"HERMES_HOME": str(hermes_home)}, opener=_fake_opener, **kw),
                now_provider=lambda: self.now,
            )
            # Adding a second account carries over existing "personal"!
            out_add = ctrl.handle_slash("mail accounts add work")
            self.assertIn("personal, work", out_add)
            self.assertEqual(load_comms_config(cfg_state).mail.effective_accounts(), ("personal", "work"))
            out_rem = ctrl.handle_slash("mail accounts remove work")
            self.assertIn("Removed", out_rem)
            self.assertEqual(load_comms_config(cfg_state).mail.effective_accounts(), ("personal",))

            # Calendar discover + add + remove
            out_disc = ctrl.handle_slash("calendar discover")
            self.assertIn("Family Calendar", out_disc)
            self.assertIn("family123@group.calendar.google.com", out_disc)
            self.assertIn("Added", ctrl.handle_slash("calendar add family123@group.calendar.google.com"))
            self.assertEqual(
                load_comms_config(cfg_state).calendar.calendar_ids,
                ("primary", "family123@group.calendar.google.com"),
            )
            self.assertIn("Removed", ctrl.handle_slash("calendar remove family123@group.calendar.google.com"))
            self.assertEqual(load_comms_config(cfg_state).calendar.calendar_ids, ("primary",))
            store.close()

        # 3. MultiImapIdleManager cleanly manages per-account watchers & stops all
        mgr = MultiImapIdleManager(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, accounts=("personal", "work")),
            on_new_mail=lambda: None,
            cred_resolver=lambda _c: (None, "no creds in unit test"),
        )
        try:
            mgr.sync(load_comms_config({"mode": "active", "mail": {"realtime_idle": True, "accounts": ["personal", "work"]}}), runtime_allowed=True)
            snaps = mgr.snapshots()
            self.assertEqual(set(snaps.keys()), {"personal", "work"})
        finally:
            mgr.stop()
            self.assertEqual(mgr.snapshots(), {})

    def test_v030_read_unread_mail_multi_account_aggregation_and_partial_error(self):
        from unittest import mock
        from hermes_lookout_comms_pkg import mail_reader as mr

        def _fake_single(cfg: MailConfig, *, now, environ):
            if cfg.account == "personal":
                return [MailEnvelope("1", "a@b.example", "Invoice", now, True, "himalaya", "personal")], "himalaya", None
            if cfg.account == "work":
                return [MailEnvelope("2", "c@d.example", "Meeting", now, True, "himalaya", "work")], "himalaya", None
            return [], "himalaya", "auth error"

        with mock.patch.object(mr, "_read_single_account_mail", side_effect=_fake_single):
            items, backend, err = mr.read_unread_mail(
                MailConfig(accounts=("personal", "work")), now_dt=self.now, env={}
            )
            self.assertIsNone(err)
            self.assertEqual(backend, "himalaya")
            self.assertEqual([m.account_label for m in items], ["personal", "work"])

            # Partial error preserves successful account items while reporting error (so auto-resolve stays fail-safe)
            items2, _b2, err2 = mr.read_unread_mail(
                MailConfig(accounts=("personal", "broken")), now_dt=self.now, env={}
            )
            self.assertEqual(len(items2), 1)
            self.assertEqual(items2[0].account_label, "personal")
            self.assertIsNotNone(err2)
            assert err2 is not None
            self.assertIn("[broken]", err2)

    def test_v040_env_fallback_priority_and_rfc2971_imap_id_fail_open(self):
        import socket
        import threading

        # 1. LOOKOUT_* takes precedence, PROACTIVE_* acts as seamless legacy fallback
        legacy_env = {
            "PROACTIVE_IMAP_HOST": "imap.legacy.example",
            "PROACTIVE_IMAP_USER": "legacy@example.org",
            "PROACTIVE_IMAP_PASSWORD": "legacy-pw",
            "PROACTIVE_IMAP_PORT": "1993",
            "PROACTIVE_CALENDAR_ICS_URL": "https://legacy.example/cal.ics",
        }
        creds_legacy, err = resolve_imap_credentials(MailConfig(), env=legacy_env)
        self.assertIsNone(err)
        assert creds_legacy is not None
        self.assertEqual(creds_legacy.host, "imap.legacy.example")
        self.assertEqual(creds_legacy.port, 1993)
        self.assertEqual(
            resolve_env_value(legacy_env, "LOOKOUT_CALENDAR_ICS_URL"),
            "https://legacy.example/cal.ics",
        )

        new_env = dict(legacy_env, LOOKOUT_IMAP_HOST="imap.lookout.example", LOOKOUT_IMAP_PORT="993")
        creds_new, err2 = resolve_imap_credentials(MailConfig(), env=new_env)
        self.assertIsNone(err2)
        assert creds_new is not None
        self.assertEqual(creds_new.host, "imap.lookout.example")
        self.assertEqual(creds_new.port, 993)

        # 2. RFC 2971 IMAP ID is fail-open: server returning BAD still enters EXAMINE + IDLE!
        client_sock, server_sock = socket.socketpair()
        triggered = threading.Event()
        sent_cmds: list[bytes] = []

        class _NoIdImap:
            def __init__(self, _h: str, _p: int) -> None:
                self._rfile = client_sock.makefile("rb")
                self._n = 0

            def login(self, _u: str, _pw: str):
                return ("OK", [b"ok"])

            def select(self, _mb: str = "INBOX", readonly: bool = False):
                assert readonly is True
                return ("OK", [b"5"])

            def _new_tag(self) -> bytes:
                self._n += 1
                return f"T{self._n:03d}".encode("ascii")

            def socket(self):
                return client_sock

            def send(self, data: bytes) -> None:
                sent_cmds.append(data)
                if b" ID (" in data:
                    tag = data.split(b" ", 1)[0]
                    server_sock.sendall(tag + b" BAD Command unrecognized\r\n")
                elif b"IDLE" in data:
                    server_sock.sendall(b"+ idling\r\n* 6 EXISTS\r\n")
                elif b"DONE" in data:
                    tag = sent_cmds[-2].split(b" ", 1)[0]
                    server_sock.sendall(tag + b" OK DONE\r\n")

            def readline(self) -> bytes:
                return self._rfile.readline()

            def noop(self):
                return ("OK", [b"ok"])

            def logout(self):
                try:
                    self._rfile.close()
                except Exception:
                    pass
                return ("BYE", [b"bye"])

        watcher = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, folder="INBOX"),
            on_new_mail=triggered.set,
            cred_resolver=lambda _c: (ImapCredentials("imap.example.org", 993, "u", "p", "env"), None),
            imap_factory=_NoIdImap,
            debounce_seconds=0.0,
            poll_slice_seconds=0.1,
        )
        try:
            watcher.start()
            self.assertTrue(triggered.wait(timeout=3.0), "IMAP IDLE should continue even when ID returns BAD")
            watcher.stop()
            if watcher._thread is not None:
                watcher._thread.join(timeout=2.0)
        finally:
            for s in (client_sock, server_sock):
                try:
                    s.close()
                except Exception:
                    pass

        self.assertTrue(any(b" ID (" in c for c in sent_cmds))
        self.assertTrue(any(b"IDLE" in c for c in sent_cmds))

    def test_v051_imap_idle_delayed_select_uidnext_reconnect_and_slow_scan_catchup(self):
        import socket
        import threading
        import time

        # 1. TCP keepalive works cleanly on real TCP socket
        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.assertTrue(enable_tcp_keepalive(tcp_sock))
        finally:
            tcp_sock.close()

        # 2. Delayed wake after multiple poll slices (proves zero SocketIO timeout poisoning on Py 3.11-3.13!)
        #    PLUS: during scan #1, a second email arrives (UIDNEXT 101 -> 102) -> caught immediately by post-scan EXAMINE!
        client_sock, server_sock = socket.socketpair()
        wakes: list[float] = []
        second_wake = threading.Event()
        uidnext_box = [100]

        class _DelayedUidnextImap:
            def __init__(self, _h: str, _p: int) -> None:
                self._rfile = client_sock.makefile("rb")
                self._n = 0
                self._idle_round = 0

            def login(self, _u: str, _pw: str):
                return ("OK", [b"ok"])

            def select(self, _mb: str = "INBOX", readonly: bool = False):
                assert readonly is True
                return ("OK", [b"10"])

            def response(self, code: str):
                if code == "UIDNEXT":
                    return ("UIDNEXT", [str(uidnext_box[0]).encode("ascii")])
                if code == "UIDVALIDITY":
                    return ("UIDVALIDITY", [b"1"])
                return (code, [None])

            def _new_tag(self) -> bytes:
                self._n += 1
                return f"D{self._n:03d}".encode("ascii")

            def socket(self):
                return client_sock

            def send(self, data: bytes) -> None:
                if b" ID (" in data:
                    tag = data.split(b" ", 1)[0]
                    server_sock.sendall(tag + b" OK ID\r\n")
                elif b"IDLE" in data:
                    self._idle_round += 1
                    server_sock.sendall(b"+ idling\r\n")
                    if self._idle_round == 1:
                        def _delayed_push():
                            # Sleep across 4x 0.06s select slices before pushing Mail #1
                            time.sleep(0.28)
                            uidnext_box[0] = 101
                            try:
                                server_sock.sendall(b"* 11 EXISTS\r\n")
                            except OSError:
                                pass
                        threading.Thread(target=_delayed_push, daemon=True).start()
                elif b"DONE" in data:
                    tag = f"D{self._n:03d}".encode("ascii")
                    try:
                        server_sock.sendall(tag + b" OK DONE\r\n")
                    except OSError:
                        pass

            def readline(self) -> bytes:
                return self._rfile.readline()

            def logout(self):
                try:
                    self._rfile.close()
                except Exception:
                    pass
                return ("BYE", [b"bye"])

        def _on_mail_delayed():
            wakes.append(time.monotonic())
            if len(wakes) == 1:
                # Simulate Mail #2 arriving while scan #1 is running!
                uidnext_box[0] = 102
            else:
                second_wake.set()

        watcher = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, folder="INBOX"),
            on_new_mail=_on_mail_delayed,
            cred_resolver=lambda _c: (ImapCredentials("imap.example.org", 993, "u", "p", "env"), None),
            imap_factory=_DelayedUidnextImap,
            debounce_seconds=0.0,
            poll_slice_seconds=0.06,
        )
        try:
            watcher.start()
            self.assertTrue(
                second_wake.wait(timeout=3.0),
                f"Expected delayed wake + arrived_during_scan catch-up (got {len(wakes)} wake(s))",
            )
            self.assertEqual(watcher.snapshot().reconnects, 0)
            self.assertEqual(watcher.snapshot().last_uidnext, 102)
            watcher.stop()
            if watcher._thread is not None:
                watcher._thread.join(timeout=2.0)
        finally:
            for s in (client_sock, server_sock):
                try:
                    s.close()
                except Exception:
                    pass

        # 3. Reconnect catch-up when mail arrives during a server BYE/drop (same EXISTS=10, UIDNEXT 200 -> 201!)
        #    Note: session 1 disconnects immediately via BYE, watcher reconnects with UIDNEXT=201 -> MUST fire!
        session_num = [0]
        reconnect_wake = threading.Event()
        open_socks: list[socket.socket] = []

        class _ReconnectImap:
            def __init__(self, _h: str, _p: int) -> None:
                session_num[0] += 1
                self._s = session_num[0]
                cs, ss = socket.socketpair()
                open_socks.extend([cs, ss])
                self._cs, self._ss = cs, ss
                self._rfile = cs.makefile("rb")
                self._n = 0

            def login(self, _u: str, _pw: str):
                return ("OK", [b"ok"])

            def select(self, _mb: str = "INBOX", readonly: bool = False):
                assert readonly is True
                # Same EXISTS=10 across both sessions (e.g. 1 deleted + 1 received during drop),
                # ONLY UIDNEXT reveals the missed mail!
                return ("OK", [b"10"])

            def response(self, code: str):
                if code == "UIDNEXT":
                    return ("UIDNEXT", [b"200" if self._s == 1 else b"201"])
                if code == "UIDVALIDITY":
                    return ("UIDVALIDITY", [b"1"])
                return (code, [None])

            def _new_tag(self) -> bytes:
                self._n += 1
                return f"R{self._n:03d}".encode("ascii")

            def socket(self):
                return self._cs

            def send(self, data: bytes) -> None:
                if b" ID (" in data:
                    tag = data.split(b" ", 1)[0]
                    self._ss.sendall(tag + b" OK ID\r\n")
                elif b"IDLE" in data:
                    if self._s == 1:
                        self._ss.sendall(b"+ idling\r\n* BYE server rotating\r\n")
                    else:
                        self._ss.sendall(b"+ idling\r\n")
                elif b"DONE" in data:
                    tag = f"R{self._n:03d}".encode("ascii")
                    try:
                        self._ss.sendall(tag + b" OK DONE\r\n")
                    except OSError:
                        pass

            def readline(self) -> bytes:
                return self._rfile.readline()

            def logout(self):
                try:
                    self._rfile.close()
                except Exception:
                    pass
                return ("BYE", [b"bye"])

        watcher2 = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, folder="INBOX"),
            on_new_mail=reconnect_wake.set,
            cred_resolver=lambda _c: (ImapCredentials("imap.example.org", 993, "u", "p", "env"), None),
            imap_factory=_ReconnectImap,
            debounce_seconds=0.0,
            poll_slice_seconds=0.06,
            initial_backoff_seconds=0.05,
        )
        try:
            watcher2.start()
            self.assertTrue(
                reconnect_wake.wait(timeout=3.0),
                "Expected UIDNEXT reconnect catch-up to fire even when EXISTS stayed 10",
            )
            self.assertGreaterEqual(watcher2.snapshot().reconnects, 1)
            self.assertEqual(watcher2.snapshot().last_uidnext, 201)
            watcher2.stop()
            if watcher2._thread is not None:
                watcher2._thread.join(timeout=2.0)
        finally:
            for s in open_socks:
                try:
                    s.close()
                except Exception:
                    pass

    def test_v050_stage2_opt_in_ai_header_triage_cache_cap_and_fail_open(self):
        from types import SimpleNamespace

        # 1. Default config keeps llm_triage OFF (0 LLM tokens out of the box)
        default_cfg = load_comms_config({})
        self.assertFalse(default_cfg.mail.llm_triage)
        self.assertEqual(default_cfg.mail.max_llm_triage_per_scan, 5)

        # 2. Parser handles structured .parsed, reasoning <think> blocks, fenced JSON, and invalid output
        d1 = parse_triage_response(SimpleNamespace(
            parsed={"actionable": True, "priority": "high", "reason": "Urgent family errand", "suggested_action": "Reply soon"},
            text="",
            model="qwen4-35b-a3b",
        ))
        assert d1 is not None
        self.assertTrue(d1.actionable)
        self.assertEqual(d1.priority, "high")
        self.assertEqual(d1.model, "qwen4-35b-a3b")

        d2 = parse_triage_response(SimpleNamespace(
            parsed=None,
            text='<think>Checking if hedge trimming is a task...</think>\n```json\n{"actionable": true, "priority": "normal", "reason": "Personal garden task request", "suggested_action": "Plan time for it"}\n```',
            model="local-qwen",
        ))
        assert d2 is not None
        self.assertTrue(d2.actionable)
        self.assertEqual(d2.priority, "normal")
        self.assertIn("garden task", d2.reason)
        self.assertIsNone(parse_triage_response("not valid json at all"))

        # Header sanitization collapses newlines so headers cannot inject prompt breaks
        prompt_in = build_triage_prompt_input("Alice\n<alice@example.org>", "Hecke\r\nschneiden?")
        self.assertEqual(prompt_in, "From: Alice <alice@example.org>\nSubject: Hecke schneiden?")

        # 3. Full controller flow: Stage 1 + Stage 2 opt-in, headers-only, cache, cap, auto-resolve, fail-open
        with tempfile.TemporaryDirectory() as tmp:
            store = CommsStore(data_dir=Path(tmp) / "comms")
            cfg_state: dict = {
                "mode": "active",
                "mail": {"account": "gmail", "llm_triage": False, "max_llm_triage_per_scan": 2},
            }

            def _set_nested(key: str, val):
                parts = key.split(".")
                cur = cfg_state
                for p in parts[:-1]:
                    cur = cur.setdefault(p, {})
                cur[parts[-1]] = val

            emitted: list[dict] = []
            resolved: list[dict] = []
            llm_calls: list[tuple[str, str]] = []
            fail_next = [False]

            def _fake_llm(sender: str, subject: str):
                llm_calls.append((sender, subject))
                if fail_next[0]:
                    raise TimeoutError("simulated LLM timeout")
                if "hecke" in subject.lower():
                    return SimpleNamespace(
                        parsed={
                            "actionable": True,
                            "priority": "normal",
                            "reason": "Personal chore request from partner",
                            "suggested_action": "Reply or schedule time to trim the hedge.",
                        },
                        text="",
                        model="test-model",
                    )
                return SimpleNamespace(
                    parsed={
                        "actionable": False,
                        "priority": "normal",
                        "reason": "Casual social greeting",
                        "suggested_action": "",
                    },
                    text="",
                    model="test-model",
                )

            mails_fixture = [
                # Stage 1 hit (human time cue) -> MUST NOT hit LLM
                MailEnvelope("1", "Partner <partner@example.org>", "Morgen Rasenmähen", self.now, True, "himalaya", "gmail"),
                # Bulk newsletter -> MUST NOT hit LLM
                MailEnvelope("2", "Shop <newsletter@shop.example>", "Wochenangebote", self.now, True, "himalaya", "gmail"),
                # Promo subject -> MUST NOT hit LLM
                MailEnvelope("3", "Deals <deals@store.example>", "30% Rabatt auf alles", self.now, True, "himalaya", "gmail"),
                # Ambiguous human #1 (actionable task without keywords/dates) -> Stage 2 promotes!
                MailEnvelope("4", "Partner <partner@example.org>", "Kannst du dich um die Hecke kümmern?", self.now, True, "himalaya", "gmail"),
                # Ambiguous human #2 (casual greeting) -> Stage 2 marks actionable=False and caches!
                MailEnvelope("5", "Friend <friend@example.org>", "Einfach mal Hallo sagen", self.now, True, "himalaya", "gmail"),
                # Ambiguous human #3 -> deferred on Scan #2 due to max_llm_triage_per_scan=2!
                MailEnvelope("6", "Neighbor <n@example.org>", "Wegen dem Zaun", self.now, True, "himalaya", "gmail"),
            ]
            active_mails = [list(mails_fixture)]

            ctrl = CommsController(
                store=store,
                get_config=lambda: load_comms_config(cfg_state),
                set_config=_set_nested,
                profile_name_provider=lambda: "default",
                emit_finding=lambda p: (emitted.append(p) or 1),
                emit_resolve=lambda p: (resolved.append(p) or 1),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: (list(active_mails[0]), "himalaya", None),
                calendar_reader=lambda _c, **_kw: ([], "ics", None),
                now_provider=lambda: self.now,
                llm_triage_caller=_fake_llm,
            )

            # Scan 1: llm_triage=False -> 0 LLM calls, only Stage 1 ("Morgen Rasenmähen") emitted
            res1 = ctrl.run_scan(force=True)
            self.assertEqual(len(llm_calls), 0)
            self.assertEqual(res1.triage_calls, 0)
            self.assertEqual(len(res1.new_findings), 1)
            self.assertIn("Morgen Rasenmähen", res1.new_findings[0].title)

            # Enable via slash command /comms triage on
            out_on = ctrl.handle_slash("triage on")
            self.assertIn("on", out_on.lower())
            self.assertTrue(load_comms_config(cfg_state).mail.llm_triage)

            # Scan 2: Stage 2 runs ONLY on ambiguous human mails up to cap=2 (id 4 & id 5; id 6 deferred!)
            res2 = ctrl.run_scan(force=True)
            self.assertEqual(res2.triage_calls, 2)
            self.assertEqual(res2.triage_cache_hits, 0)
            self.assertEqual(res2.triage_promoted, 1)
            self.assertEqual(res2.triage_skipped_cap, 1)
            self.assertEqual([subj for _s, subj in llm_calls], [
                "Kannst du dich um die Hecke kümmern?",
                "Einfach mal Hallo sagen",
            ])
            self.assertEqual(len(res2.new_findings), 1)
            self.assertTrue(res2.new_findings[0].title.startswith("AI Triage Mail: Kannst du dich um die Hecke"))
            self.assertEqual(res2.new_findings[0].source_key, "gmail:4")
            self.assertEqual(store.count_triage_cache(), 2)
            self.assertIn("AI triage:", ctrl.format_scan(res2))

            # Scan 3: id 4 & id 5 come straight from cache (0 LLM calls for them!), id 6 is now evaluated once
            res3 = ctrl.run_scan(force=True)
            self.assertEqual(res3.triage_cache_hits, 2)
            self.assertEqual(res3.triage_calls, 1)
            self.assertEqual(llm_calls[-1][1], "Wegen dem Zaun")
            self.assertEqual(store.count_triage_cache(), 3)

            # Scan 4: all 3 ambiguous mails cached -> ZERO LLM calls!
            calls_before = len(llm_calls)
            res4 = ctrl.run_scan(force=True)
            self.assertEqual(len(llm_calls), calls_before)
            self.assertEqual(res4.triage_calls, 0)
            self.assertEqual(res4.triage_cache_hits, 3)

            # Auto-resolve works for Stage 2 AI Triage Mail once read!
            active_mails[0] = []
            res_auto = ctrl.run_scan(force=True)
            self.assertEqual(res_auto.resolved_count, 2)  # both Stage 1 (id 1) and Stage 2 (id 4) resolved!
            self.assertEqual(len(resolved), 1)

            # Fail-open check: transient LLM error on new uncached mail does NOT fail scan and is NOT cached
            active_mails[0] = [
                MailEnvelope("7", "Mom <mom@example.org>", "Rufst du kurz durch?", self.now, True, "himalaya", "gmail"),
            ]
            fail_next[0] = True
            res_fail = ctrl.run_scan(force=True)
            self.assertEqual(res_fail.triage_calls, 1)
            self.assertTrue(any("TimeoutError" in e for e in res_fail.errors))
            self.assertIsNone(store.get_triage_cache(triage_cache_key(active_mails[0][0])))

            # Slash & comms_rules tool controls: limit, clear-cache, triage_off / triage_on
            self.assertIn("8", ctrl.handle_slash("triage limit 8"))
            self.assertEqual(load_comms_config(cfg_state).mail.max_llm_triage_per_scan, 8)
            self.assertIn("Cleared `3`", ctrl.handle_slash("triage clear-cache"))
            self.assertEqual(store.count_triage_cache(), 0)

            handler = build_comms_rules_handler(ctrl)
            self.assertTrue(json.loads(handler({"action": "triage_off"}))["ok"])
            self.assertFalse(load_comms_config(cfg_state).mail.llm_triage)
            self.assertTrue(json.loads(handler({"action": "triage_status"}))["ok"])
            self.assertTrue(json.loads(handler({"action": "triage_on"}))["ok"])
            self.assertTrue(load_comms_config(cfg_state).mail.llm_triage)
            self.assertIn("Stage 2 AI header triage", ctrl.format_status())
            self.assertIn("ai_header_triage", ctrl.format_doctor())
            store.close()

    def test_v040_contact_warmup_and_comms_rules_natural_language_tool_and_priority(self):
        # 1. Warmup parser reads BOTH read and unread envelopes (only From + Date)
        raw_him = json.dumps([
            {"id": "1", "from": {"name": "Dr. Alice Clinic", "addr": "office@clinic.example"}, "date": "2026-12-01T09:00:00Z", "flags": ["Seen"]},
            {"id": "2", "from": {"name": "Dr. Alice Clinic", "addr": "office@clinic.example"}, "date": "2026-12-02T09:00:00Z", "flags": []},
            {"id": "3", "from": {"name": "Dr. Alice Clinic", "addr": "office@clinic.example"}, "date": "2026-12-03T09:00:00Z", "flags": ["Seen"]},
            {"id": "4", "from": {"name": "School Office", "addr": "info@school.example"}, "date": "2026-12-01T10:00:00Z", "flags": ["Seen"]},
            {"id": "5", "from": {"name": "School Office", "addr": "info@school.example"}, "date": "2026-12-02T10:00:00Z", "flags": ["Seen"]},
            {"id": "6", "from": {"name": "Shop Newsletter", "addr": "noreply@shop.example"}, "date": "2026-12-02T11:00:00Z", "flags": ["Seen"]},
            {"id": "7", "from": {"name": "Shop Newsletter", "addr": "noreply@shop.example"}, "date": "2026-12-03T11:00:00Z", "flags": ["Seen"]},
            {"id": "8", "from": {"name": "One-Off", "addr": "once@example.org"}, "date": "2026-12-03T12:00:00Z", "flags": []},
            {"id": "9", "from": {"name": "Already VIP", "addr": "vip@already.example"}, "date": "2026-12-01T12:00:00Z", "flags": ["Seen"]},
            {"id": "10", "from": {"name": "Already VIP", "addr": "vip@already.example"}, "date": "2026-12-02T12:00:00Z", "flags": ["Seen"]},
        ])
        headers = parse_himalaya_warmup_headers(raw_him, now_dt=self.now)
        self.assertEqual(len(headers), 10)

        cands = suggest_vip_candidates(
            headers,
            existing_vips=("@already.example",),
            existing_ignores=(),
            min_count=2,
            limit=5,
        )
        self.assertEqual([c["email"] for c in cands], ["office@clinic.example", "info@school.example"])
        self.assertEqual(cands[0]["count"], 3)

        # 2. Priority tagging in CommsFinding payloads
        ev_findings = analyze_comms(
            mails=[
                MailEnvelope("v1", "Clinic <office@clinic.example>", "Hello", self.now, True, "himalaya"),
                MailEnvelope("n1", "Billing <billing@utility.example>", "Invoice #42 due", self.now, True, "himalaya"),
            ],
            events=parse_ics_text(SAMPLE_ICS, now_dt=self.now, lookahead_hours=48),
            vip_senders=("office@clinic.example",),
            now_dt=self.now,
        )
        vip_f = next(f for f in ev_findings if "VIP Mail" in f.title)
        norm_f = next(f for f in ev_findings if "Invoice #42" in f.title)
        overlap_f = next(f for f in ev_findings if "Schedule Overlap" in f.title)
        self.assertEqual(vip_f.to_event_payload()["priority"], "high")
        self.assertEqual(overlap_f.to_event_payload()["priority"], "high")
        self.assertEqual(norm_f.to_event_payload()["priority"], "normal")

        # 3. Natural-language comms_rules tool + /comms warmup never auto-adds anything
        with tempfile.TemporaryDirectory() as tmp:
            store = CommsStore(data_dir=Path(tmp) / "comms")
            cfg_state: dict = {"mode": "active", "mail": {"vip_senders": ["@already.example"]}}

            def _set_nested(key: str, val):
                parts = key.split(".")
                cur = cfg_state
                for p in parts[:-1]:
                    cur = cur.setdefault(p, {})
                cur[parts[-1]] = val

            ctrl = CommsController(
                store=store,
                get_config=lambda: load_comms_config(cfg_state),
                set_config=_set_nested,
                profile_name_provider=lambda: "personal",
                warmup_reader=lambda _cfg, **_kw: (headers, "himalaya", None),
                calendar_lister=lambda _cfg, **_kw: ([{"id": "primary", "summary": "Primary", "primary": "true"}], None),
                now_provider=lambda: self.now,
            )
            handler = build_comms_rules_handler(ctrl)

            res_warm = json.loads(handler({"action": "warmup"}))
            self.assertTrue(res_warm["ok"])
            self.assertIn("office@clinic.example", res_warm["message"])
            self.assertIn("nothing auto-added", res_warm["message"])
            # Confirm warmup did NOT mutate vip_senders
            self.assertEqual(load_comms_config(cfg_state).mail.vip_senders, ("@already.example",))

            res_add = json.loads(handler({"action": "vip_add", "value": "office@clinic.example"}))
            self.assertTrue(res_add["ok"])
            self.assertIn("office@clinic.example", load_comms_config(cfg_state).mail.vip_senders)

            res_ign = json.loads(handler({"action": "ignore_add", "value": "@promo.example"}))
            self.assertTrue(res_ign["ok"])
            self.assertIn("@promo.example", load_comms_config(cfg_state).mail.ignore_senders)

            res_cal = json.loads(handler({"action": "calendar_discover"}))
            self.assertTrue(res_cal["ok"])
            self.assertIn("Primary", res_cal["message"])

            res_bad = json.loads(handler({"action": "vip_add"}))
            self.assertFalse(res_bad["ok"])
            self.assertIn("value", res_bad["error"])
            store.close()

    def test_v041_german_compounds_human_time_cues_promo_guard_and_filter_stats(self):
        mails = [
            # Human time/day cues -> MUST pass!
            MailEnvelope("h1", "Alice <alice@example.org>", "Morgen Rasenmähen", self.now, True, "himalaya"),
            MailEnvelope("h2", "Bob <bob@example.org>", "Freitag 16 Uhr Schlüssel abholen", self.now, True, "himalaya"),
            # German compounds -> MUST pass!
            MailEnvelope("c1", "Praxis <praxis@clinic.example>", "Arzttermin nächste Woche", self.now, True, "himalaya"),
            MailEnvelope("c2", "Delphi <info@delphi.example>", "Tischreservierung für 4 Personen", self.now, True, "himalaya"),
            MailEnvelope("c3", "Stadtwerke <noreply@stadtwerke.example>", "Zahlungserinnerung Stromrechnung", self.now, True, "himalaya"),
            MailEnvelope("c4", "Kanzlei <team@kanzlei.example>", "Kündigungsfrist läuft ab", self.now, True, "himalaya"),
            # Bulk & Promo with time words -> MUST STAY BLOCKED!
            MailEnvelope("b1", "Shop <newsletter@shop.example>", "Nur morgen 50% Rabatt!", self.now, True, "himalaya"),
            MailEnvelope("p1", "Deals <deals@store.example>", "Morgen startet unser Sale - 30% Rabatt!", self.now, True, "himalaya"),
            # Casual human mail without time/action cue (non-VIP) -> filtered as no-signal
            MailEnvelope("n1", "Friend <friend@example.org>", "Einfach mal Hallo sagen", self.now, True, "himalaya"),
        ]
        findings, stats = analyze_comms_with_stats(mails=mails, events=[], now_dt=self.now)
        titles = [f.title for f in findings]
        self.assertEqual(len(findings), 6, titles)
        self.assertTrue(any("Morgen Rasenmähen" in t for t in titles))
        self.assertTrue(any("Schlüssel abholen" in t for t in titles))
        self.assertTrue(any("Arzttermin" in t for t in titles))
        self.assertTrue(any("Tischreservierung" in t for t in titles))
        self.assertTrue(any("Zahlungserinnerung" in t for t in titles))
        self.assertTrue(any("Kündigungsfrist" in t for t in titles))
        self.assertFalse(any("Rabatt" in t or "Sale" in t or "Hallo" in t for t in titles))
        self.assertEqual(stats.filtered_bulk, 1)
        self.assertEqual(stats.filtered_no_signal, 2)
        self.assertIn("2 no-signal", stats.format_summary())
        self.assertIn("1 bulk/newsletter", stats.format_summary())

    def test_v041_imap_idle_expunge_decrements_baseline_so_followup_mail_wakes(self):
        import socket
        import threading

        self.assertTrue(is_expunge_line(b"* 10 EXPUNGE\r\n"))
        self.assertFalse(is_expunge_line(b"* 10 EXISTS\r\n"))

        client_sock, server_sock = socket.socketpair()
        triggered = threading.Event()
        sent_cmds: list[bytes] = []

        class _ExpungeImap:
            def __init__(self, _h: str, _p: int) -> None:
                self._rfile = client_sock.makefile("rb")
                self._n = 0

            def login(self, _u: str, _pw: str):
                return ("OK", [b"ok"])

            def select(self, _mb: str = "INBOX", readonly: bool = False):
                assert readonly is True
                return ("OK", [b"10"])  # baseline starts at 10

            def _new_tag(self) -> bytes:
                self._n += 1
                return f"E{self._n:03d}".encode("ascii")

            def socket(self):
                return client_sock

            def send(self, data: bytes) -> None:
                sent_cmds.append(data)
                if b" ID (" in data:
                    tag = data.split(b" ", 1)[0]
                    server_sock.sendall(tag + b" OK ID\r\n")
                elif b"IDLE" in data:
                    # Untagged OK before + idling, then delete 1 mail (* 10 EXPUNGE -> 9),
                    # then new mail arrives (* 10 EXISTS -> 10 > 9 MUST wake!)
                    server_sock.sendall(b"* OK still here\r\n+ idling\r\n* 10 EXPUNGE\r\n* 10 EXISTS\r\n")
                elif b"DONE" in data:
                    tag = sent_cmds[-2].split(b" ", 1)[0]
                    server_sock.sendall(tag + b" OK IDLE done\r\n")

            def readline(self) -> bytes:
                return self._rfile.readline()

            def noop(self):
                return ("OK", [b"ok"])

            def logout(self):
                try:
                    self._rfile.close()
                except Exception:
                    pass
                return ("BYE", [b"bye"])

        watcher = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, folder="INBOX"),
            on_new_mail=triggered.set,
            cred_resolver=lambda _c: (ImapCredentials("imap.example.org", 993, "u", "p", "env"), None),
            imap_factory=_ExpungeImap,
            debounce_seconds=0.0,
            poll_slice_seconds=0.1,
        )
        try:
            watcher.start()
            self.assertTrue(
                triggered.wait(timeout=3.0),
                "IMAP IDLE failed to wake when * 10 EXPUNGE was followed by * 10 EXISTS",
            )
            watcher.stop()
            if watcher._thread is not None:
                watcher._thread.join(timeout=2.0)
        finally:
            for s in (client_sock, server_sock):
                try:
                    s.close()
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()
