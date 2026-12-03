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
from hermes_proactive_comms_pkg.calendar_reader import CalendarEvent, parse_gog_events, parse_ics_text
from hermes_proactive_comms_pkg.commands import CommsController
from hermes_proactive_comms_pkg.config import load_comms_config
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
        ]
        findings = analyze_comms(mails=mails, events=events, min_buffer_minutes=15, now_dt=self.now)
        sources = [f.source for f in findings]
        titles = [f.title for f in findings]

        self.assertIn("mail_calendar", sources)
        self.assertTrue(any("Termin-Überschneidung" in t for t in titles))
        self.assertTrue(any("Check-in für Ihren Flug" in t for t in titles))
        self.assertTrue(any("Rückmeldung zur Frist" in t for t in titles))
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
            store.close()


if __name__ == "__main__":
    unittest.main()
