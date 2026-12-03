"""Unit tests for mail/calendar parsers, low-noise analyzer, and event-bus emission."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from tests._loader import load_plugin_package

pkg = load_plugin_package()
from hermes_proactive_comms_pkg.analyzer import analyze_comms
from hermes_proactive_comms_pkg.calendar_reader import (
    CalendarEvent,
    parse_gog_events,
    parse_ics_text,
    read_calendar_google_oauth,
    resolve_google_token_path,
)
from hermes_proactive_comms_pkg.commands import CommsController
from hermes_proactive_comms_pkg.config import CalendarConfig, load_comms_config
from hermes_proactive_comms_pkg.mail_reader import MailEnvelope, parse_himalaya_envelopes
from hermes_proactive_comms_pkg.store import CommsStore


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
        self.assertTrue(any("Termin-Überschneidung" in t for t in titles))
        self.assertTrue(any("Check-in für Ihren Flug" in t for t in titles))
        self.assertTrue(any("Rückmeldung zur Frist" in t for t in titles))
        appt_findings = [f for f in findings if "Termin Hautarzt" in f.title]
        self.assertEqual(len(appt_findings), 1)
        self.assertIn("Zuerst im Kalender", appt_findings[0].suggested_action)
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
                profile_name_provider=lambda: "ares",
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

            # Switch to active + clear local dedup -> emits to hermes-proactive!
            ctrl.handle_slash("inbox clear")
            self.assertIn("active", ctrl.handle_slash("mode active"))
            res2 = ctrl.run_scan(force=True)
            self.assertGreater(res2.emitted_count, 0)
            self.assertEqual(len(emitted), res2.emitted_count)

            # Second scan -> 0 new, all deduplicated
            res3 = ctrl.run_scan(force=True)
            self.assertEqual(len(res3.new_findings), 0)
            self.assertGreater(res3.skipped_duplicates, 0)

            # Interval default is 0.5h and /comms interval accepts German comma
            self.assertEqual(load_comms_config({}).interval_hours, 0.5)
            out_iv = ctrl.handle_slash("interval 0,5")
            self.assertIn("30 Min.", out_iv)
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


if __name__ == "__main__":
    unittest.main()
