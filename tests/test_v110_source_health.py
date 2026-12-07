"""Deep v1.1.0 tests for per-source degraded health tracking & auto-heal."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT.parent) not in sys.path:
    sys.path.insert(0, str(_ROOT.parent))

import importlib.util

def _load_pkg():
    pkg_name = "hermes_lookout_comms_v110_test"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        _ROOT / "__init__.py",
        submodule_search_locations=[str(_ROOT)],
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = mod
    spec.loader.exec_module(mod)
    return mod

_pkg = _load_pkg()
from hermes_lookout_comms_v110_test.commands import CommsController
from hermes_lookout_comms_v110_test.config import load_comms_config
from hermes_lookout_comms_v110_test.mail_reader import MailEnvelope
from hermes_lookout_comms_v110_test.store import CommsStore


class TestV110SourceHealth(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.store = CommsStore(data_dir=self.tmp_dir / "comms-data")
        self.cfg_dict: dict = {
            "mode": "active",
            "degraded_alert_threshold": 3,
            "mail": {"enabled": True, "backend": "imap", "llm_triage": False},
            "calendar": {"enabled": True, "backend": "google_oauth"},
        }
        self.emitted: list[dict] = []
        self.resolved: list[dict] = []
        self.clock = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _set_cfg(self, key: str, value) -> None:
        if "." in key:
            top, sub = key.split(".", 1)
            self.cfg_dict.setdefault(top, {})[sub] = value
        else:
            self.cfg_dict[key] = value

    def _make_controller(self, *, mail_fn, cal_fn, llm_fn=None) -> CommsController:
        return CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(self.cfg_dict),
            set_config=self._set_cfg,
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (self.emitted.append(p) or 1),
            emit_resolve=lambda p: (self.resolved.append(p) or 1),
            has_proactive_core=lambda: True,
            mail_reader=mail_fn,
            calendar_reader=cal_fn,
            now_provider=lambda: self.clock,
            llm_triage_caller=llm_fn,
            has_llm_provider=lambda: llm_fn is not None,
        )

    def test_degraded_threshold_no_crying_wolf_and_auto_heal_and_re_alert(self) -> None:
        mail_fail = {"err": "IMAP timeout"}
        ctrl = self._make_controller(
            mail_fn=lambda cfg, now_dt=None: ([], "imap", mail_fail["err"]),
            cal_fn=lambda cfg, now_dt=None: ([], "google_oauth", None),
        )

        # Failures 1 & 2: degraded only, ZERO alerts emitted!
        r1 = ctrl.run_scan(force=True)
        self.assertEqual(r1.degraded_sources, ("mail (1/3)",))
        self.assertEqual(len(self.emitted), 0)
        self.assertIn("mail=degraded (1/3)", ctrl.format_status())
        self.assertIn("mail=degraded (1/3)", ctrl.format_doctor())

        self.clock += timedelta(minutes=30)
        r2 = ctrl.run_scan(force=True)
        self.assertEqual(r2.degraded_sources, ("mail (2/3)",))
        self.assertEqual(len(self.emitted), 0)

        # Failure 3: hits threshold -> emits EXACTLY ONE high-priority source_health finding
        self.clock += timedelta(minutes=30)
        r3 = ctrl.run_scan(force=True)
        self.assertEqual(r3.degraded_sources, ("mail (3/3, alerted)",))
        self.assertEqual(len(self.emitted), 1)
        alert1 = self.emitted[0]
        self.assertEqual(alert1["source"], "source_health")
        self.assertEqual(alert1["priority"], "high")
        self.assertIn("Email", alert1["title"])
        self.assertIn("IMAP timeout", alert1["reason"])

        # Failures 4 & 5: NO duplicate alerts
        for _ in range(2):
            self.clock += timedelta(minutes=30)
            ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 1)

        # Recovery on scan #6 -> counter resets & auto-resolve fires with exact alert fingerprint!
        mail_fail["err"] = None
        self.clock += timedelta(minutes=30)
        r6 = ctrl.run_scan(force=True)
        self.assertEqual(r6.degraded_sources, ())
        self.assertEqual(r6.resolved_count, 1)
        self.assertEqual(len(self.resolved), 1)
        self.assertEqual(self.resolved[0]["fingerprints"], [alert1["fingerprint"]])
        self.assertEqual(self.resolved[0]["reason"], "source_recovered:mail")
        self.assertIn("all ok", ctrl.format_status())

        # New outage later -> fresh unique fingerprint emits cleanly (NOT swallowed by prior resolved alert!)
        mail_fail["err"] = "AUTH failed"
        for _ in range(3):
            self.clock += timedelta(hours=2)
            ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 2)
        self.assertNotEqual(self.emitted[1]["fingerprint"], alert1["fingerprint"])
        self.assertIn("AUTH failed", self.emitted[1]["reason"])

    def test_transient_blip_resets_counter_without_alerting(self) -> None:
        cal_err = {"err": "HTTP 429 rate limit"}
        ctrl = self._make_controller(
            mail_fn=lambda cfg, now_dt=None: ([], "imap", None),
            cal_fn=lambda cfg, now_dt=None: ([], "google_oauth", cal_err["err"]),
        )
        ctrl.run_scan(force=True)
        ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 0)

        # Clean scan resets streak
        cal_err["err"] = None
        ctrl.run_scan(force=True)

        # Two more failures still below threshold 3
        cal_err["err"] = "HTTP 503"
        ctrl.run_scan(force=True)
        ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 0)
        self.assertEqual(self.store.get_source_health("calendar")["consecutive_failures"], 2)

    def test_unconfigured_source_never_false_alerts_but_revoked_working_oauth_does(self) -> None:
        cal_err = {"err": "google_oauth: Google Calendar OAuth not signed in"}
        ctrl = self._make_controller(
            mail_fn=lambda cfg, now_dt=None: ([], "imap", None),
            cal_fn=lambda cfg, now_dt=None: ([], "google_oauth", cal_err["err"]),
        )
        # Never succeeded before + unconfigured message -> never false-alerts
        for _ in range(5):
            self.clock += timedelta(minutes=30)
            res = ctrl.run_scan(force=True)
            self.assertEqual(res.degraded_sources, ())
        self.assertEqual(len(self.emitted), 0)

        # Once Calendar succeeds once, a later "not signed in" (revoked token!) IS real degradation
        cal_err["err"] = None
        self.clock += timedelta(minutes=30)
        ctrl.run_scan(force=True)
        self.assertIsNotNone(self.store.get_source_health("calendar")["last_ok_at"])

        cal_err["err"] = "google_oauth: Google Calendar OAuth not signed in"
        for _ in range(3):
            self.clock += timedelta(minutes=30)
            ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 1)
        self.assertIn("Calendar", self.emitted[0]["title"])

    def test_shadow_to_active_transition_emits_once(self) -> None:
        self.cfg_dict["mode"] = "shadow"
        ctrl = self._make_controller(
            mail_fn=lambda cfg, now_dt=None: ([], "imap", "TLS handshake error"),
            cal_fn=lambda cfg, now_dt=None: ([], "google_oauth", None),
        )
        for _ in range(3):
            self.clock += timedelta(minutes=15)
            ctrl.run_scan(force=True)
        # Shadow mode records locally, never emits live
        self.assertEqual(len(self.emitted), 0)

        # Switch to active -> next failing scan emits once, further failures don't duplicate
        self.cfg_dict["mode"] = "active"
        self.clock += timedelta(minutes=15)
        ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 1)

        self.clock += timedelta(minutes=15)
        ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 1)

    def test_simultaneous_mail_and_calendar_outages_stay_independent(self) -> None:
        state = {"mail": "Connection refused", "cal": "HTTP 500"}
        ctrl = self._make_controller(
            mail_fn=lambda cfg, now_dt=None: ([], "imap", state["mail"]),
            cal_fn=lambda cfg, now_dt=None: ([], "google_oauth", state["cal"]),
        )
        for _ in range(3):
            self.clock += timedelta(minutes=20)
            ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 2)
        fps = {e["fingerprint"] for e in self.emitted}
        self.assertEqual(len(fps), 2)

        # Mail recovers while Calendar stays broken -> ONLY Mail resolves
        state["mail"] = None
        self.clock += timedelta(minutes=20)
        res = ctrl.run_scan(force=True)
        self.assertEqual(res.resolved_count, 1)
        self.assertEqual(len(self.resolved), 1)
        self.assertEqual(self.resolved[0]["reason"], "source_recovered:mail")
        self.assertEqual(self.store.get_source_health("mail")["consecutive_failures"], 0)
        self.assertEqual(self.store.get_source_health("calendar")["consecutive_failures"], 4)

    def test_ai_triage_health_tracks_failures_and_only_resets_on_real_call(self) -> None:
        self.cfg_dict["mail"]["llm_triage"] = True
        ambiguous_mail = MailEnvelope(
            msg_id="m1",
            sender="friend@example.org",
            subject="Kurze Frage wegen Wochenende",
            received_at=self.clock,
            unread=True,
            source_backend="imap",
            account_label="default",
        )
        mail_state = {"mails": [ambiguous_mail]}
        llm_state = {"fail": True}

        def _llm(sender: str, subject: str):
            if llm_state["fail"]:
                raise RuntimeError("upstream 502")
            return '{"actionable": false, "priority": "normal", "reason": "casual", "suggested_action": ""}'

        ctrl = self._make_controller(
            mail_fn=lambda cfg, now_dt=None: (list(mail_state["mails"]), "imap", None),
            cal_fn=lambda cfg, now_dt=None: ([], "google_oauth", None),
            llm_fn=_llm,
        )
        # 2 LLM failures
        ctrl.run_scan(force=True)
        ctrl.run_scan(force=True)
        self.assertEqual(self.store.get_source_health("ai_triage")["consecutive_failures"], 2)

        # Scan with 0 ambiguous mails does NOT falsely clear ai_triage failure streak!
        mail_state["mails"] = []
        ctrl.run_scan(force=True)
        self.assertEqual(self.store.get_source_health("ai_triage")["consecutive_failures"], 2)

        # 3rd failure emits alert
        mail_state["mails"] = [ambiguous_mail]
        ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 1)
        self.assertIn("AI Header Triage", self.emitted[0]["title"])

        # Real successful LLM call recovers & auto-heals
        llm_state["fail"] = False
        ctrl.run_scan(force=True)
        self.assertEqual(self.store.get_source_health("ai_triage")["consecutive_failures"], 0)
        self.assertEqual(len(self.resolved), 1)
        self.assertEqual(self.resolved[0]["reason"], "source_recovered:ai_triage")

    def test_health_slash_commands_and_legacy_db_migration(self) -> None:
        # Simulate pre-v1.1 DB without source_health table
        legacy_dir = self.tmp_dir / "legacy-db"
        legacy_dir.mkdir()
        conn = sqlite3.connect(str(legacy_dir / "comms.db"))
        conn.execute(
            "CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT NOT NULL UNIQUE, "
            "source TEXT NOT NULL, title TEXT NOT NULL, reason TEXT NOT NULL, suggested_action TEXT NOT NULL, "
            "emitted INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at) "
            "VALUES ('oldfp', 'mail', 'Old Mail', 'reason', 'act', 1, 1000)"
        )
        conn.commit()
        conn.close()

        migrated = CommsStore(data_dir=legacy_dir)
        try:
            self.assertEqual(migrated.count_findings(), 1)
            self.assertEqual(migrated.list_source_health(), [])
            migrated.record_source_failure("mail", "timeout", now_ts=2000)
            self.assertEqual(migrated.get_source_health("mail")["consecutive_failures"], 1)
        finally:
            migrated.close()

        ctrl = self._make_controller(
            mail_fn=lambda cfg, now_dt=None: ([], "imap", "timeout"),
            cal_fn=lambda cfg, now_dt=None: ([], "google_oauth", None),
        )
        ctrl.run_scan(force=True)
        self.assertIn("degraded", ctrl.handle_slash("health"))
        self.assertIn("5", ctrl.handle_slash("health threshold 5"))
        self.assertEqual(self.cfg_dict["degraded_alert_threshold"], 5)
        self.assertIn("disabled", ctrl.handle_slash("health threshold 0"))
        self.assertEqual(self.cfg_dict["degraded_alert_threshold"], 0)
        # With threshold 0, even 5 failures never alert
        for _ in range(5):
            ctrl.run_scan(force=True)
        self.assertEqual(len(self.emitted), 0)
        self.assertIn("Reset", ctrl.handle_slash("health reset"))
        self.assertEqual(self.store.list_source_health(), [])

    def test_v111_multiplex_secret_scope_binds_and_resets_cleanly(self) -> None:
        from types import ModuleType
        from hermes_lookout_comms_v110_test.config import run_in_profile_secret_scope

        events: list[tuple] = []
        state = {"multiplex": True, "bound": None}

        fake_agent = ModuleType("agent")
        fake_ss = ModuleType("agent.secret_scope")
        fake_ss.is_multiplex_active = lambda: state["multiplex"]
        fake_ss.current_secret_scope = lambda: state["bound"]
        fake_ss.build_profile_secret_scope = lambda home: {"LOOKOUT_GOOGLE_CLIENT_ID": f"cid:{home.name}"}

        def _set(mapping, *, profile_home=None):
            events.append(("set_secret", dict(mapping), profile_home))
            state["bound"] = mapping
            return "sec_tok"

        def _reset(tok):
            events.append(("reset_secret", tok))
            state["bound"] = None

        fake_ss.set_secret_scope = _set
        fake_ss.reset_secret_scope = _reset

        fake_hc = ModuleType("hermes_constants")
        fake_hc.get_hermes_home = lambda: self.tmp_dir / "ares"
        fake_hc.set_hermes_home_override = lambda h: (events.append(("set_home", str(h))) or "home_tok")
        fake_hc.reset_hermes_home_override = lambda tok: events.append(("reset_home", tok))

        saved = {k: sys.modules.get(k) for k in ("agent", "agent.secret_scope", "hermes_constants")}
        sys.modules["agent"] = fake_agent
        sys.modules["agent.secret_scope"] = fake_ss
        sys.modules["hermes_constants"] = fake_hc
        try:
            # 1. Unscoped under multiplex -> binds & resets cleanly
            got = run_in_profile_secret_scope(lambda: state["bound"]["LOOKOUT_GOOGLE_CLIENT_ID"], profile_home=self.tmp_dir / "ares")
            self.assertEqual(got, "cid:ares")
            self.assertIsNone(state["bound"])
            self.assertEqual([e[0] for e in events], ["set_home", "set_secret", "reset_secret", "reset_home"])

            # 2. Exception still resets scope & home cleanly
            events.clear()
            with self.assertRaises(RuntimeError):
                run_in_profile_secret_scope(lambda: (_ for _ in ()).throw(RuntimeError("boom")), profile_home=self.tmp_dir / "ares")
            self.assertIsNone(state["bound"])
            self.assertEqual([e[0] for e in events], ["set_home", "set_secret", "reset_secret", "reset_home"])

            # 3. Already scoped -> pass-through without rebinding
            events.clear()
            state["bound"] = {"EXISTING": "1"}
            res = run_in_profile_secret_scope(lambda: "already_ok", profile_home=self.tmp_dir / "ares")
            self.assertEqual(res, "already_ok")
            self.assertEqual(events, [])
        finally:
            for k, old in saved.items():
                if old is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = old

    def test_v111_calendar_preserves_google_oauth_error_when_gog_fallback_also_fails(self) -> None:
        from unittest.mock import patch
        from hermes_lookout_comms_v110_test import calendar_reader as cr
        from hermes_lookout_comms_v110_test.config import CalendarConfig

        cal_cfg = CalendarConfig(enabled=True, backend="auto", calendar_ids=("primary",))
        with patch.object(cr, "find_binary", return_value="/usr/local/bin/gog"), \
             patch.object(cr, "read_calendar_google_oauth", return_value=([], "OAuth refresh failed (HTTP 401)")), \
             patch.object(cr, "read_calendar_gog", return_value=([], "missing --account")):
            events, backend, err = cr.read_upcoming_events(cal_cfg, now_dt=self.clock, env={})

        self.assertEqual(events, [])
        self.assertEqual(backend, "google_oauth")
        self.assertIsNotNone(err)
        self.assertIn("google_oauth: OAuth refresh failed (HTTP 401)", err)
        self.assertIn("gog: missing --account", err)
        self.assertLess(err.index("google_oauth:"), err.index("gog:"))


if __name__ == "__main__":
    unittest.main()
