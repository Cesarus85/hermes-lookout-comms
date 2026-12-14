"""Regression tests for independent audit findings on hermes-lookout-comms (and cross-plugin bridge).

Covers:
- Priority Group 2 (H02, H03, M01, M02, M06): Sensitive headers never enter automatic LLM context;
  full unspaced DE IBAN, plural lab terms, login PINs, medical diagnoses; security incidents
  survive OTP & bulk filters; routine OTP variants stay 0 tokens; newly enabled privacy gate
  blocks previously cached sensitive positives.
- Priority Group 3 (H04, H05, M11, M12, M13): Auto-resolve requires complete source snapshot;
  failed IMAP SEARCH/FETCH never looks clean; message age (not discovery age) governs lookback;
  keyset pagination avoids starvation past 200 old rows; backend/folder changes never false-resolve;
  fingerprints remain stable across single <-> multi-account transitions without colliding.
- Priority Group 4 (H06, H07, H08): Shadow->active transition without clearing inbox; transient
  emit 0-subscriber / exception retry without storms; durable resolve retry across restart &
  source recovery; independent mail UIDs/accounts preserved across Comms -> Core bridge.
- Priority Group 5 (H10, H11, M08, M09, M10): Profile secret scope fail-closed & nested restore;
  unload during blocked scan/LLM never reopens DB or recreates purged dir; IDLE catch-up preserves
  UIDNEXT advances, dynamically refreshes multi-account credentials, and recovers from exceptions.
- H09: Default request_fn=None Google Calendar OAuth path tested with synthetic host module.
- M03, M04, M05: Batch duplicate/conflicting ID rejection, cost-cap accounting + next-scan progress,
  and partial parse failures never falsely clearing degraded ai_triage health.
- M07: Live interval changes above/below 1h honor new cadence without duplicates.
- M15, M16: DAILY/YEARLY RRULE BYDAY expansion + unsupported-clause safety; nested overlap duration.
- L01, L02, L03, L04: Watch --days validation (slash/CLI/tool), watch #101 matching, distinct
  message hit counting, and manual IMAP tag cleanup without unbounded dict growth.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import logging
import os
from pathlib import Path
import queue
import sqlite3
import sys
import tempfile
import threading
import types
from typing import Optional
import unittest
from unittest import mock

from tests._loader import load_plugin_package

pkg = load_plugin_package()

from hermes_lookout_comms_pkg.analyzer import (  # noqa: E402
    analyze_comms_with_stats,
    is_otp_mail_subject,
    is_sensitive_mail_header,
)
from hermes_lookout_comms_pkg.calendar_reader import (  # noqa: E402
    CalendarEvent,
    parse_ics_text,
    read_calendar_google_oauth,
    read_calendar_ics,
)
from hermes_lookout_comms_pkg.commands import CommsController  # noqa: E402
from hermes_lookout_comms_pkg.config import (  # noqa: E402
    CalendarConfig,
    MailConfig,
    get_profile_secret,
    load_comms_config,
    run_in_profile_secret_scope,
)
from hermes_lookout_comms_pkg.imap_idle import (  # noqa: E402
    ImapCredentials,
    ImapIdleWatcher,
    MultiImapIdleManager,
    _send_imap_id_safe,
)
from hermes_lookout_comms_pkg.llm_triage import (  # noqa: E402
    parse_triage_batch_response,
    run_stage2_llm_triage,
)
from hermes_lookout_comms_pkg.mail_reader import (  # noqa: E402
    MailAccountSnapshot,
    MailEnvelope,
    _read_mail_imap_detailed,
    _read_mail_imap_snapshot,
    _read_mail_imap_snapshot_epoch,
    read_recent_headers_for_warmup,
    read_unread_mail_detailed,
)
from hermes_lookout_comms_pkg.store import CommsStore  # noqa: E402
from hermes_lookout_comms_pkg.tools import build_comms_rules_handler  # noqa: E402


def _load_sibling_core_if_available():
    """Optionally load sibling hermes-lookout checkout for live cross-plugin integration tests."""
    sibling = Path(__file__).resolve().parents[2] / "hermes-lookout"
    if not (sibling / "__init__.py").is_file():
        return None
    mod_name = "hermes_lookout_sibling_pkg"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(
        mod_name,
        str(sibling / "__init__.py"),
        submodule_search_locations=[str(sibling)],
    )
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestCommsAuditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.store = CommsStore(data_dir=self.tmp / "comms")
        self.now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        self.now_ts = int(self.now.timestamp())

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ── Priority Group 2: H02, H03, M01, M02, M06 ──

    def test_sensitive_headers_never_enter_automatic_llm_context(self) -> None:
        # H03: Sensitive header formats that previously slipped through
        sensitive_cases = [
            ("bank@example.de", "Überweisung DE89370400440532013000"),
            ("lab@clinic.example", "Ihre Laborergebnisse liegen vor"),
            ("lab@clinic.example", "Neue Laborbefunde und Arztbefunde"),
            ("portal@bank.example", "Ihr Login-PIN für Online-Banking"),
            ("auth@service.example", "Your login PIN for portal"),
            ("dr@clinic.example", "Medical diagnosis & pathology report"),
            ("dr@clinic.example", "Ihre Diagnose und Krankschreibung"),
        ]
        for sender, subj in sensitive_cases:
            with self.subTest(sensitive=(sender, subj)):
                self.assertTrue(is_sensitive_mail_header(sender, subj))

        # Ordinary non-sensitive controls must NOT trigger false positives
        normal_controls = [
            ("alice@example.org", "Can you pick up the parcel?"),
            ("dentist@example.de", "Erinnerung: Zahnarzttermin morgen"),
            ("billing@shop.example", "Rechnung #1042 für Bestellung"),
            ("promo@shop.example", "Use promo code SAVE10 for 10% off"),
            ("dev@team.example", "Source code review for PR 42"),
        ]
        for sender, subj in normal_controls:
            with self.subTest(normal=(sender, subj)):
                self.assertFalse(is_sensitive_mail_header(sender, subj))

        # M02: Routine OTP variants stay 0 tokens; business codes are NOT treated as OTPs
        otp_variants = [
            "Your sign in code is 482910",
            "Sign in code: 991234",
            "Ihr Login-Code: 774411",
            "Anmelde-Code für Ihr Konto",
            "Verification passcode: 551122",
        ]
        for subj in otp_variants:
            with self.subTest(otp=subj):
                self.assertTrue(is_otp_mail_subject(subj))

        non_otp_codes = [
            "Source code review requested",
            "Order tracking code updated",
            "Discount code for next order",
            "Product code list for Q4",
        ]
        for subj in non_otp_codes:
            with self.subTest(non_otp=subj):
                self.assertFalse(is_otp_mail_subject(subj))

        # M01: Security incidents survive BOTH OTP and bulk/no-reply filtering, while explicit ignore wins
        incident_mails = [
            MailEnvelope("inc1", "no-reply@accounts.example", "Suspicious login detected on your account", self.now, True, "imap", "gmail"),
            MailEnvelope("inc2", "noreply@portal.example", "Your password was changed (verification code 482910)", self.now, True, "imap", "gmail"),
            MailEnvelope("inc3", "security@ignored.example", "Suspicious login detected", self.now, True, "imap", "gmail"),
            MailEnvelope("otp_v", "alice@example.org", "Your sign in code is 998877", self.now, True, "imap", "gmail"),
        ]
        inc_findings, inc_stats = analyze_comms_with_stats(
            mails=incident_mails,
            events=[],
            ignore_senders=("ignored.example",),
            now_dt=self.now,
        )
        inc_ids = {f.source_key for f in inc_findings}
        self.assertIn("gmail:inc1", inc_ids)
        self.assertIn("gmail:inc2", inc_ids)
        self.assertNotIn("gmail:inc3", inc_ids)
        self.assertEqual(inc_stats.filtered_otp, 1)
        self.assertEqual(inc_stats.ambiguous_human_mails, ())
        # Incident containing an inline verification code MUST be marked sensitive & redacted in event payload!
        inc2_f = next(f for f in inc_findings if f.source_key == "gmail:inc2")
        self.assertTrue(inc2_f.sensitive)
        inc2_payload = inc2_f.to_event_payload()
        self.assertTrue(inc2_payload.get("sensitive"))
        self.assertNotIn("482910", json.dumps(inc2_payload))

        # H02: Stage 1 VIP + Watch Match sensitive medical finding (with Stage 2 OFF!)
        wid, _ = self.store.add_watch_item("Laborergebnisse", expire_days=30, now_ts=self.now_ts)
        watches = self.store.list_watch_items(include_expired=False, now_ts=self.now_ts)
        lab_mail = MailEnvelope(
            "lab1",
            "Dr. Med <lab@clinic.example>",
            "Ihre Laborergebnisse und Diagnose liegen vor",
            self.now,
            True,
            "imap",
            "gmail",
        )
        vip_findings, _ = analyze_comms_with_stats(
            mails=[lab_mail],
            events=[],
            vip_senders=("clinic.example",),
            watch_items=watches,
            now_dt=self.now,
        )
        self.assertEqual(len(vip_findings), 1)
        self.assertTrue(vip_findings[0].sensitive)
        payload = vip_findings[0].to_event_payload()
        self.assertTrue(payload.get("sensitive"))
        for secret_tok in ("Laborergebnisse", "Diagnose", "lab@clinic.example"):
            self.assertNotIn(secret_tok, payload["title"])
            self.assertNotIn(secret_tok, payload["reason"])
            self.assertNotIn(secret_tok, payload["match_text"])

        # M06: Cache sensitive positive with privacy OFF -> enable privacy ON -> blocked & 0 LLM calls!
        iban_mail = MailEnvelope(
            "iban1",
            "advisor@bank.example",
            "Bitte prüfen: DE89370400440532013000",
            self.now,
            True,
            "imap",
            "gmail",
        )
        normal_mail = MailEnvelope(
            "norm1",
            "alice@example.org",
            "Can you bring the ladder tomorrow?",
            self.now,
            True,
            "imap",
            "gmail",
        )
        batch_seen: list[Any] = []
        single_seen: list[tuple[str, str]] = []

        def _batch_llm(items):
            batch_seen.append(items)
            return {"decisions": [
                {"id": eid, "actionable": True, "priority": "high", "reason": "Check item", "suggested_action": "Review"}
                for eid, _s, _sub in items
            ]}

        def _single_llm(s, sub):
            single_seen.append((s, sub))
            return {"actionable": True, "priority": "high", "reason": "Check item", "suggested_action": "Review"}

        # First scan with privacy OFF caches iban_mail
        res_off = run_stage2_llm_triage(
            [iban_mail, normal_mail],
            store=self.store,
            llm_caller=_single_llm,
            batch_llm_caller=_batch_llm,
            privacy_gate=False,
            now_ts=self.now_ts,
        )
        self.assertEqual(res_off.llm_calls, 1)
        self.assertEqual(len(res_off.findings), 2)
        iban_finding = next(f for f in res_off.findings if f.source_key == "gmail:iban1")
        self.assertTrue(iban_finding.sensitive)
        self.assertNotIn("DE89370400440532013000", json.dumps(iban_finding.to_event_payload()))

        # Second scan with privacy ON: cached iban_mail MUST NOT emit & 0 fresh LLM calls!
        batch_seen.clear()
        single_seen.clear()
        res_on = run_stage2_llm_triage(
            [iban_mail, normal_mail],
            store=self.store,
            llm_caller=_single_llm,
            batch_llm_caller=_batch_llm,
            privacy_gate=True,
            now_ts=self.now_ts + 60,
        )
        self.assertEqual(res_on.llm_calls, 0)
        self.assertEqual(res_on.skipped_privacy, 1)
        self.assertEqual(len(res_on.findings), 1)
        self.assertEqual(res_on.findings[0].source_key, "gmail:norm1")
        self.assertEqual(batch_seen, [])
        self.assertEqual(single_seen, [])

        # M06 deferred-by-cap variant: cap=1 caches sensitive positive while deferring norm2,
        # then enabling privacy ON drops cached sensitive item with 0 LLM calls on it while triaging norm2
        s_m06 = CommsStore(data_dir=self.tmp / "comms-m06")
        try:
            norm2 = MailEnvelope("norm2", "bob@example.org", "Kannst du morgen helfen?", self.now - timedelta(minutes=5), True, "imap", "gmail")
            r_cap1 = run_stage2_llm_triage(
                [iban_mail, norm2],
                store=s_m06,
                llm_caller=_single_llm,
                batch_llm_caller=_batch_llm,
                max_calls=1,
                privacy_gate=False,
                now_ts=self.now_ts,
            )
            self.assertEqual(len(r_cap1.findings), 1)
            self.assertEqual(r_cap1.skipped_cap, 1)
            seen_priv_on: list[Any] = []
            r_cap2 = run_stage2_llm_triage(
                [iban_mail, norm2],
                store=s_m06,
                llm_caller=lambda s, sub: (seen_priv_on.append((s, sub)) or {"actionable": True, "priority": "normal", "reason": "ok", "suggested_action": "reply"}),
                batch_llm_caller=_batch_llm,
                max_calls=2,
                privacy_gate=True,
                now_ts=self.now_ts + 60,
            )
            self.assertEqual(r_cap2.skipped_privacy, 1)
            self.assertEqual([f.source_key for f in r_cap2.findings], ["gmail:norm2"])
            self.assertTrue(all("DE89370400440532013000" not in sub for _s, sub in seen_priv_on))
        finally:
            s_m06.close()

        # Live cross-plugin check with real Core if sibling checkout exists
        core_pkg = _load_sibling_core_if_available()
        if core_pkg is not None:
            from hermes_lookout_sibling_pkg.background_radar import (
                BackgroundRadar,
                _format_desktop_context_nudge,
                _format_overnight_catchup,
                _format_proactive_brief,
            )
            from hermes_lookout_sibling_pkg.config import load_proactive_config
            from hermes_lookout_sibling_pkg.store import ProactiveStore

            cstore = ProactiveStore(data_dir=self.tmp / "core-h02")
            try:
                ccfg = load_proactive_config({"mode": "full"})
                radar = BackgroundRadar(store=cstore, get_config=lambda: ccfg, now_provider=lambda: self.now)
                radar.ingest_external_finding(payload, allow_push=False)
                props = cstore.list_proposals(state="open")
                self.assertEqual(len(props), 1)
                for txt in (
                    _format_desktop_context_nudge(props),
                    _format_overnight_catchup(finished_jobs=[], held_rows=[], waiting_open=props, tz=timezone.utc),
                    _format_proactive_brief(props),
                ):
                    for tok in ("Laborergebnisse", "Diagnose", "lab@clinic.example"):
                        self.assertNotIn(tok, txt)
            finally:
                cstore.close()

    # ── Priority Group 3: H04, H05, M11, M12, M13 ──

    def test_auto_resolve_requires_complete_source_snapshot(self) -> None:
        # 1. H04: IMAP SEARCH returning NO must return error + incomplete (NOT clean empty!)
        class _SearchNoImap:
            def __init__(self, *_a, **_kw):
                self.untagged_responses = {"UIDVALIDITY": [b"77"]}
            def login(self, _u, _p):
                return ("OK", [b"ok"])
            def select(self, _f, readonly=True):
                return ("OK", [b"1"])
            def uid(self, cmd, *_a):
                if cmd == "search":
                    return ("NO", [b"Search failed"])
                return ("OK", [])
            def logout(self):
                return ("BYE", [])

        orig_imap = pkg.mail_reader.imaplib.IMAP4_SSL
        pkg.mail_reader.imaplib.IMAP4_SSL = _SearchNoImap
        try:
            items, err, incomplete = _read_mail_imap_detailed(
                MailConfig(backend="imap", account="gmail"),
                now_dt=self.now,
                env={"LOOKOUT_IMAP_HOST": "imap.example", "LOOKOUT_IMAP_USER": "u", "LOOKOUT_IMAP_PASSWORD": "p"},
            )
            self.assertEqual(items, [])
            self.assertIsNotNone(err)
            self.assertTrue(incomplete)
        finally:
            pkg.mail_reader.imaplib.IMAP4_SSL = orig_imap

        # H04: Partial FETCH failure preserves valid items AND signals incomplete + error
        class _PartialFetchImap(_SearchNoImap):
            def uid(self, cmd, *args):
                if cmd == "search":
                    return ("OK", [b"10 11 12"])
                uid_b = args[0]
                if uid_b == b"11":
                    return ("NO", [])
                if uid_b == b"12":
                    raise RuntimeError("transient fetch error")
                return ("OK", [(b"10", b"From: Alice <a@example.org>\r\nSubject: Rechnung #10\r\nDate: Mon, 14 Dec 2026 11:00:00 +0000\r\n\r\n")])

        pkg.mail_reader.imaplib.IMAP4_SSL = _PartialFetchImap
        try:
            items, err, incomplete = _read_mail_imap_detailed(
                MailConfig(backend="imap", account="gmail"),
                now_dt=self.now,
                env={"LOOKOUT_IMAP_HOST": "imap.example", "LOOKOUT_IMAP_USER": "u", "LOOKOUT_IMAP_PASSWORD": "p"},
            )
            self.assertEqual([m.msg_id for m in items], ["77:10"])
            self.assertIsNotNone(err)
            self.assertTrue(incomplete)
        finally:
            pkg.mail_reader.imaplib.IMAP4_SSL = orig_imap

        # H04 contrast: genuinely successful empty IMAP SEARCH returns err=None, incomplete=False, auth=frozenset()
        class _CleanEmptyImap(_SearchNoImap):
            def uid(self, cmd, *_a):
                if cmd == "search":
                    return ("OK", [b""])
                return ("OK", [])

        pkg.mail_reader.imaplib.IMAP4_SSL = _CleanEmptyImap
        try:
            items_e, err_e, inc_e, auth_e = _read_mail_imap_snapshot(
                MailConfig(backend="imap", account="gmail"),
                now_dt=self.now,
                env={"LOOKOUT_IMAP_HOST": "imap.example", "LOOKOUT_IMAP_USER": "u", "LOOKOUT_IMAP_PASSWORD": "p"},
            )
            self.assertEqual(items_e, [])
            self.assertIsNone(err_e)
            self.assertFalse(inc_e)
            self.assertEqual(auth_e, frozenset())
        finally:
            pkg.mail_reader.imaplib.IMAP4_SSL = orig_imap

        # 2. H05: Unread mail aged 47h50m at first discovery must NOT auto-resolve 30 min later!
        clock = [self.now]
        old_msg_time = self.now - timedelta(hours=47, minutes=50)
        recent_msg_time = self.now - timedelta(hours=1)
        unknown_date_mail = MailEnvelope("u_unk", "Alice <a@example.org>", "Rechnung ohne Datum", None, True, "himalaya", "gmail")
        near_cutoff_mail = MailEnvelope("u_old", "Alice <a@example.org>", "Rechnung alt 47h50m", old_msg_time, True, "himalaya", "gmail")
        recent_mail = MailEnvelope("u_new", "Alice <a@example.org>", "Rechnung neu 1h", recent_msg_time, True, "himalaya", "gmail")
        cur_mails = [near_cutoff_mail, recent_mail, unknown_date_mail]
        cur_backend = ["himalaya"]
        resolves: list[dict] = []
        cfg_dict: dict = {"mode": "active", "mail": {"enabled": True, "account": "gmail", "folder": "INBOX", "lookback_hours": 48}}

        ctrl = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_dict),
            set_config=lambda k, v: cfg_dict.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            emit_finding=lambda _p: 1,
            emit_resolve=lambda p: (resolves.append(p) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: (list(cur_mails), cur_backend[0], None),
            calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
            now_provider=lambda: clock[0],
        )
        r1 = ctrl.run_scan(force=True)
        self.assertEqual(r1.emitted_count, 3)

        # 30 minutes later: all 3 disappear from lookback scan (u_old aged past 48h, u_new was read, u_unk has unknown date)
        cur_mails.clear()
        clock[0] = self.now + timedelta(minutes=30)
        r2 = ctrl.run_scan(force=True)
        # ONLY u_new (recent genuinely read) may resolve; u_old (48h20m old!) & u_unk (unknown date) MUST NOT resolve!
        self.assertEqual(r2.resolved_count, 1)
        self.assertEqual(len(resolves), 1)
        self.assertEqual(len(resolves[0]["fingerprints"]), 1)

        # H05 authoritative IMAP unseen IDs: 50h-old mail stays unresolved while in authoritative_unseen_ids,
        # and resolves cleanly the moment its UID disappears from authoritative_unseen_ids!
        s_auth = CommsStore(data_dir=self.tmp / "comms-auth")
        try:
            auth_set: list[frozenset[str]] = [frozenset({"77:501"})]
            auth_mails: list[MailEnvelope] = [
                MailEnvelope("77:501", "Alice <a@example.org>", "Rechnung #501", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
            ]
            auth_resolves: list[dict] = []
            auth_clock = [self.now]
            auth_cfg = {"mode": "active", "mail": {"enabled": True, "account": "gmail", "folder": "INBOX", "lookback_hours": 48}}
            ctrl_auth = CommsController(
                store=s_auth,
                get_config=lambda: load_comms_config(auth_cfg),
                set_config=lambda k, v: auth_cfg.__setitem__(k, v),
                profile_name_provider=lambda: "test",
                emit_finding=lambda _p: 1,
                emit_resolve=lambda p: (auth_resolves.append(p) or 1),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: (
                    list(auth_mails),
                    "imap",
                    None,
                    set(),
                    {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, auth_set[0], uidvalidity="77")},
                ),
                calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                now_provider=lambda: auth_clock[0],
            )
            self.assertEqual(ctrl_auth.run_scan(force=True).emitted_count, 1)
            # 55h later: aged out of lookback envelopes, STILL in authoritative_unseen_ids -> MUST NOT resolve!
            auth_mails.clear()
            auth_clock[0] = self.now + timedelta(hours=55)
            self.assertEqual(ctrl_auth.run_scan(force=True).resolved_count, 0)
            # Now user reads it -> removed from authoritative_unseen_ids -> resolves cleanly!
            auth_set[0] = frozenset()
            self.assertEqual(ctrl_auth.run_scan(force=True).resolved_count, 1)
            self.assertEqual(len(auth_resolves), 1)
        finally:
            s_auth.close()

        # 3. M12: Backend change (imap -> himalaya) OR folder change (INBOX -> Work) must NOT falsely resolve!
        m_imap = MailEnvelope("99:501", "Bob <b@example.org>", "Rechnung IMAP", clock[0], True, "imap", "gmail", "INBOX")
        cur_mails[:] = [m_imap]
        cur_backend[0] = "imap"
        r3 = ctrl.run_scan(force=True)
        self.assertEqual(r3.emitted_count, 1)

        # Fallback to himalaya with empty inbox -> MUST NOT resolve the imap finding!
        cur_mails.clear()
        cur_backend[0] = "himalaya"
        resolves.clear()
        r_fb = ctrl.run_scan(force=True)
        self.assertEqual(r_fb.resolved_count, 0)
        self.assertEqual(resolves, [])

        # Folder changed to Work on imap -> MUST NOT resolve the INBOX finding!
        cur_backend[0] = "imap"
        cfg_dict["mail"]["folder"] = "Work"
        r_fold = ctrl.run_scan(force=True)
        self.assertEqual(r_fold.resolved_count, 0)

        # Back to INBOX on imap (still missing -> genuinely read) -> resolves!
        cfg_dict["mail"]["folder"] = "INBOX"
        r_ok = ctrl.run_scan(force=True)
        self.assertEqual(r_ok.resolved_count, 1)

        # 4. M11: 200+ old unresolvable rows must NOT starve row #201 (newly read mail) or #202 (past event)
        for i in range(205):
            self.store.record_if_new(
                fingerprint=f"old-starve-{i}",
                source="mail",
                title=f"Old Mail {i}",
                reason="Old",
                suggested_action="Act",
                emitted=True,
                source_key=f"gmail:old-{i}",
                expires_at=None,
                now_ts=self.now_ts - 10 * 86400,
            )
        # Insert row #206 (past calendar event)
        self.store.record_if_new(
            fingerprint="past-cal-206",
            source="calendar",
            title="Past Event",
            reason="Ended",
            suggested_action="Done",
            emitted=True,
            source_key="",
            expires_at=int(clock[0].timestamp()) - 60,
            now_ts=int(clock[0].timestamp()) - 3600,
        )
        resolves.clear()
        r_page = ctrl.run_scan(force=True)
        self.assertGreaterEqual(r_page.resolved_count, 1)
        all_resolved_fps = {fp for ev in resolves for fp in ev["fingerprints"]}
        self.assertIn("past-cal-206", all_resolved_fps)

        # 5. M13: Fingerprint stays identical when adding a second account, and distinct accounts with
        #    identical local UID do NOT collide!
        m_p = MailEnvelope("42", "Alice <a@example.org>", "Rechnung #42", self.now, True, "himalaya", "personal")
        m_w = MailEnvelope("42", "Alice <a@example.org>", "Rechnung #42", self.now, True, "himalaya", "work")
        f_single, _ = analyze_comms_with_stats(mails=[m_p], events=[], multi_account=False, now_dt=self.now)
        f_multi, _ = analyze_comms_with_stats(mails=[m_p, m_w], events=[], multi_account=True, now_dt=self.now)
        self.assertEqual(f_single[0].fingerprint, f_multi[0].fingerprint)
        self.assertNotEqual(f_multi[0].fingerprint, f_multi[1].fingerprint)

    # ── Priority Group 4: H06, H07, H08 ──

    def test_event_bridge_retries_unacknowledged_findings_and_resolves(self) -> None:
        clock = [self.now]
        mail = MailEnvelope("101", "Alice <a@example.org>", "Rechnung #101", self.now, True, "imap", "gmail")
        cur_mails = [mail]
        cfg_dict: dict = {"mode": "shadow", "mail": {"enabled": True, "account": "gmail"}}
        emitted_findings: list[dict] = []
        emitted_resolves: list[dict] = []
        find_mode = ["ok"]     # "zero" | "exc" | "ok"
        res_mode = ["zero"]    # "zero" | "exc" | "ok"

        def _emit_f(p):
            if find_mode[0] == "zero":
                return 0
            if find_mode[0] == "exc":
                raise RuntimeError("bus temporary failure")
            emitted_findings.append(p)
            return 1

        def _emit_r(p):
            if res_mode[0] == "zero":
                return 0
            if res_mode[0] == "exc":
                raise RuntimeError("resolve bus failure")
            emitted_resolves.append(p)
            return 1

        def _make_ctrl(store_inst: CommsStore) -> CommsController:
            return CommsController(
                store=store_inst,
                get_config=lambda: load_comms_config(cfg_dict),
                set_config=lambda k, v: cfg_dict.__setitem__(k, v),
                profile_name_provider=lambda: "test",
                emit_finding=_emit_f,
                emit_resolve=_emit_r,
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: (list(cur_mails), "imap", None),
                calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                now_provider=lambda: clock[0],
            )

        ctrl = _make_ctrl(self.store)

        # H06: Scan in shadow -> switch to active WITHOUT clearing inbox!
        r_sh = ctrl.run_scan(force=True)
        self.assertEqual(len(r_sh.new_findings), 1)
        self.assertEqual(r_sh.emitted_count, 0)
        self.assertEqual(emitted_findings, [])

        cfg_dict["mode"] = "active"
        # First active attempt: 0 subscribers -> stays pending!
        find_mode[0] = "zero"
        r_zero = ctrl.run_scan(force=True)
        self.assertEqual(r_zero.emitted_count, 0)

        # Second active attempt: exception -> stays pending!
        find_mode[0] = "exc"
        r_exc = ctrl.run_scan(force=True)
        self.assertEqual(r_exc.emitted_count, 0)

        # Third active attempt: subscriber online -> emits ONCE!
        find_mode[0] = "ok"
        r_ok = ctrl.run_scan(force=True)
        self.assertEqual(r_ok.emitted_count, 1)
        self.assertEqual(len(emitted_findings), 1)
        # H08: payload carries stable external identity
        self.assertTrue(emitted_findings[0].get("external_id") or emitted_findings[0].get("source_key"))

        # Fourth active attempt: already accepted -> NOT re-emitted (never replays user-dismissed!)
        r_dup = ctrl.run_scan(force=True)
        self.assertEqual(r_dup.emitted_count, 0)
        self.assertEqual(len(emitted_findings), 1)

        # H07: Ordinary resolve fails with 0 subscribers, then exception, then survives RESTART and delivers!
        cur_mails.clear()
        clock[0] = self.now + timedelta(hours=1)
        res_mode[0] = "zero"
        ctrl.run_scan(force=True)
        self.assertEqual(emitted_resolves, [])

        res_mode[0] = "exc"
        ctrl.run_scan(force=True)
        self.assertEqual(emitted_resolves, [])

        # Simulate full process restart (reopen DB from disk!)
        self.store.close()
        restarted_store = CommsStore(data_dir=self.tmp / "comms")
        try:
            ctrl2 = _make_ctrl(restarted_store)
            res_mode[0] = "ok"
            clock[0] = self.now + timedelta(hours=2)
            ctrl2.run_scan(force=True)
            self.assertEqual(len(emitted_resolves), 1)
            self.assertIn(emitted_findings[0]["fingerprint"], emitted_resolves[0]["fingerprints"])
            # Subsequent scan does NOT re-emit already flushed resolve!
            ctrl2.run_scan(force=True)
            self.assertEqual(len(emitted_resolves), 1)
        finally:
            restarted_store.close()

        # H07 source recovery resolve retry across restart!
        s_rec = CommsStore(data_dir=self.tmp / "comms-rec")
        rec_resolves: list[dict] = []
        rec_err: list[str | None] = ["IMAP connection timeout"]
        rec_res_mode = ["zero"]
        rec_cfg = {"mode": "active", "degraded_alert_threshold": 2, "mail": {"enabled": True, "account": "gmail"}}
        try:
            def _make_rec(st: CommsStore) -> CommsController:
                return CommsController(
                    store=st,
                    get_config=lambda: load_comms_config(rec_cfg),
                    set_config=lambda k, v: rec_cfg.__setitem__(k, v),
                    profile_name_provider=lambda: "test",
                    emit_finding=lambda _p: 1,
                    emit_resolve=lambda p: (0 if rec_res_mode[0] == "zero" else (rec_resolves.append(p) or 1)),
                    has_proactive_core=lambda: True,
                    mail_reader=lambda _c, **_kw: ([], "imap", rec_err[0]),
                    calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                    now_provider=lambda: clock[0],
                )
            c_rec = _make_rec(s_rec)
            c_rec.run_scan(force=True)
            c_rec.run_scan(force=True)  # triggers degraded alert
            h_deg = s_rec.get_source_health("mail")
            self.assertTrue(h_deg and h_deg.get("alert_fingerprint"))
            alert_fp = str(h_deg["alert_fingerprint"])
            # Source recovers while resolve bus has 0 subscribers -> alert_fingerprint queued durably!
            rec_err[0] = None
            c_rec.run_scan(force=True)
            self.assertEqual(rec_resolves, [])
            s_rec.close()
            # Restart -> subscriber back online -> source recovery resolve flushes!
            s_rec2 = CommsStore(data_dir=self.tmp / "comms-rec")
            try:
                rec_res_mode[0] = "ok"
                _make_rec(s_rec2).run_scan(force=True)
                self.assertTrue(any(alert_fp in ev["fingerprints"] for ev in rec_resolves))
            finally:
                s_rec2.close()
        finally:
            s_rec.close()

        # Live cross-plugin Comms <-> Core bridge test (H06/H07 Core mode:off + ack + H08 distinct UIDs)
        core_pkg = _load_sibling_core_if_available()
        if core_pkg is not None:
            from hermes_lookout_sibling_pkg.background_radar import BackgroundRadar
            from hermes_lookout_sibling_pkg.config import load_proactive_config
            from hermes_lookout_sibling_pkg.store import ProactiveStore

            c_store = ProactiveStore(data_dir=self.tmp / "core-bridge")
            m_store = CommsStore(data_dir=self.tmp / "comms-bridge")
            try:
                core_cfg_dict = {"mode": "off"}
                radar = BackgroundRadar(
                    store=c_store,
                    get_config=lambda: load_proactive_config(core_cfg_dict),
                    now_provider=lambda: self.now,
                )
                comms_ctrl_holder: list[CommsController] = []

                def _bus_finding(payload: dict) -> int:
                    _pid, status = radar.ingest_external_finding_detailed(payload, allow_push=False)
                    if comms_ctrl_holder:
                        comms_ctrl_holder[0].handle_core_ack({
                            "kind": "finding",
                            "fingerprint": payload.get("fingerprint", ""),
                            "status": status,
                        })
                    return 1

                def _bus_resolve(payload: dict) -> int:
                    _cnt, status = radar.resolve_external_findings_detailed(payload)
                    if comms_ctrl_holder:
                        comms_ctrl_holder[0].handle_core_ack({
                            "kind": "resolve",
                            "fingerprints": list(payload.get("fingerprints") or []),
                            "status": status,
                        })
                    return 1

                live_mails = [
                    MailEnvelope("u1", "orders@amazon.example", "Rechnung #1", self.now, True, "imap", "gmail", "INBOX"),
                    MailEnvelope("u2", "orders@amazon.example", "Rechnung #1", self.now, True, "imap", "gmail", "INBOX"),
                ]
                b_cfg = {"mode": "active", "mail": {"enabled": True, "account": "gmail", "folder": "INBOX"}}
                b_ctrl = CommsController(
                    store=m_store,
                    get_config=lambda: load_comms_config(b_cfg),
                    set_config=lambda k, v: b_cfg.__setitem__(k, v),
                    profile_name_provider=lambda: "test",
                    emit_finding=_bus_finding,
                    emit_resolve=_bus_resolve,
                    has_proactive_core=lambda: True,
                    mail_reader=lambda _c, **_kw: (list(live_mails), "imap", None),
                    calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                    now_provider=lambda: self.now,
                )
                comms_ctrl_holder.append(b_ctrl)

                # Core is temporarily OFF -> Core acks deferred_off -> Comms keeps both findings pending!
                b_ctrl.run_scan(force=True)
                self.assertEqual(len(c_store.list_proposals(state="open")), 0)

                # Core turns ON -> Comms re-offers -> BOTH distinct UIDs with equal subject persist in Core (H08)!
                core_cfg_dict["mode"] = "full"
                b_ctrl.run_scan(force=True)
                open_props = c_store.list_proposals(state="open")
                self.assertEqual(len(open_props), 2)

                # User reads ONLY u1 while Core is temporarily OFF -> resolve acks deferred_off -> retries when Core turns ON!
                live_mails[:] = [live_mails[1]]
                core_cfg_dict["mode"] = "off"
                b_ctrl.run_scan(force=True)
                self.assertEqual(len(c_store.list_proposals(state="open")), 2)

                core_cfg_dict["mode"] = "full"
                b_ctrl.run_scan(force=True)
                # u1 resolved, u2 MUST remain visibly open!
                open_after_one = c_store.list_proposals(state="open")
                self.assertEqual(len(open_after_one), 1)
                # Resolving an already-resolved fingerprint is idempotent
                cnt_idem, st_idem = radar.resolve_external_findings_detailed({"fingerprints": ["already-gone"]})
                self.assertEqual(cnt_idem, 0)
                self.assertEqual(st_idem, "resolved")
            finally:
                c_store.close()
                m_store.close()

    # ── Priority Group 5: H10, H11, M08, M09, M10 ──

    def test_unload_during_blocked_scan_and_profile_switch(self) -> None:
        # 1. H10: Multiplex scope setup failure MUST fail closed (never run fn unscoped) + restore outer context
        home_a = self.tmp / "profile_a"
        home_b = self.tmp / "profile_b"
        home_a.mkdir()
        home_b.mkdir()
        state = {"home": home_a, "scope": {"LOOKOUT_IMAP_PASSWORD": "secret-a"}, "fail_build": True}

        fake_hc = types.ModuleType("hermes_constants")
        fake_hc.get_hermes_home = lambda: state["home"]
        def _set_home(h):
            prev = state["home"]
            state["home"] = Path(h)
            return prev
        def _reset_home(tok):
            state["home"] = tok
        fake_hc.set_hermes_home_override = _set_home
        fake_hc.reset_hermes_home_override = _reset_home

        fake_ss = types.ModuleType("agent.secret_scope")
        fake_ss.is_multiplex_active = lambda: True
        fake_ss.current_secret_scope = lambda: state["scope"]
        def _build(h):
            if state["fail_build"]:
                raise RuntimeError("broken vault")
            return {"LOOKOUT_IMAP_PASSWORD": f"secret-{Path(h).name}"}
        def _set_sc(sc, **_kw):
            prev = state["scope"]
            state["scope"] = dict(sc)
            return prev
        def _reset_sc(tok):
            state["scope"] = tok
        fake_ss.build_profile_secret_scope = _build
        fake_ss.set_secret_scope = _set_sc
        fake_ss.reset_secret_scope = _reset_sc
        fake_ss.get_secret = lambda k, d="": state["scope"].get(k, d)

        fake_agent = types.ModuleType("agent")
        fake_agent.secret_scope = fake_ss

        saved_mods = {k: sys.modules.get(k) for k in ("hermes_constants", "agent", "agent.secret_scope")}
        sys.modules["hermes_constants"] = fake_hc
        sys.modules["agent"] = fake_agent
        sys.modules["agent.secret_scope"] = fake_ss
        try:
            ran = [False]
            with self.assertRaises(RuntimeError):
                run_in_profile_secret_scope(lambda: ran.__setitem__(0, True), profile_home=home_b)
            self.assertFalse(ran[0], "Credential work MUST NOT run when multiplex scope setup fails")
            self.assertEqual(state["home"], home_a, "Outer profile home MUST be restored after setup failure")

            # Nested success & failure restore previous context cleanly
            state["fail_build"] = False
            seen = []
            def _outer():
                seen.append((state["home"], get_profile_secret("LOOKOUT_IMAP_PASSWORD")))
                with self.assertRaises(ValueError):
                    run_in_profile_secret_scope(lambda: (_ for _ in ()).throw(ValueError("boom")), profile_home=home_a)
                seen.append((state["home"], get_profile_secret("LOOKOUT_IMAP_PASSWORD")))
            run_in_profile_secret_scope(_outer, profile_home=home_b)
            self.assertEqual(seen, [(home_b, "secret-profile_b"), (home_b, "secret-profile_b")])
            self.assertEqual(state["home"], home_a)
            self.assertEqual(state["scope"]["LOOKOUT_IMAP_PASSWORD"], "secret-a")
        finally:
            for k, old in saved_mods.items():
                if old is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = old

        # Unavailable secret resolver (no agent.secret_scope) MUST NOT fall back to os.environ!
        old_env_val = os.environ.get("LOOKOUT_IMAP_PASSWORD")
        os.environ["LOOKOUT_IMAP_PASSWORD"] = "process-global-leak"
        try:
            self.assertEqual(get_profile_secret("LOOKOUT_IMAP_PASSWORD"), "")
            # Explicit test mapping still works!
            self.assertEqual(get_profile_secret("LOOKOUT_IMAP_PASSWORD", environ={"LOOKOUT_IMAP_PASSWORD": "explicit-ok"}), "explicit-ok")
        finally:
            if old_env_val is None:
                os.environ.pop("LOOKOUT_IMAP_PASSWORD", None)
            else:
                os.environ["LOOKOUT_IMAP_PASSWORD"] = old_env_val

        # 2. H11: Blocked scan outliving unload & purge MUST NOT reopen DB, recreate dir, or emit
        scan_entered = threading.Event()
        scan_release = threading.Event()
        late_emits: list[dict] = []
        unload_dir = self.tmp / "unload-comms"
        s_unload = CommsStore(data_dir=unload_dir)
        cfg_u = {"mode": "active", "mail": {"enabled": True, "account": "gmail"}}

        def _blocked_reader(_c, **_kw):
            scan_entered.set()
            scan_release.wait(timeout=5.0)
            return ([MailEnvelope("u1", "Alice <a@example.org>", "Rechnung #1", self.now, True, "imap", "gmail")], "imap", None)

        ctrl_u = CommsController(
            store=s_unload,
            get_config=lambda: load_comms_config(cfg_u),
            set_config=lambda k, v: cfg_u.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (late_emits.append(p) or 1),
            has_proactive_core=lambda: True,
            mail_reader=_blocked_reader,
            calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
            now_provider=lambda: self.now,
        )
        t = threading.Thread(target=lambda: ctrl_u.run_scan(force=True), daemon=True)
        t.start()
        self.assertTrue(scan_entered.wait(timeout=3.0))

        # Unload + purge while scan is blocked!
        ctrl_u.shutdown()
        s_unload.purge_data_dir()
        s_unload.shutdown()
        self.assertFalse(unload_dir.exists())

        scan_release.set()
        t.join(timeout=3.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(late_emits, [])
        self.assertFalse(unload_dir.exists(), "Old blocked worker MUST NOT recreate purged data_dir")

        # 2b. H11: Blocked Stage 2 LLM call outliving unload MUST NOT write cache or emit after release
        llm_entered = threading.Event()
        llm_release = threading.Event()
        llm_emits: list[dict] = []
        llm_dir = self.tmp / "unload-llm"
        s_llm = CommsStore(data_dir=llm_dir)
        cfg_l = {"mode": "active", "mail": {"enabled": True, "llm_triage": True, "account": "gmail"}}

        def _blocked_llm(*_a, **_kw):
            llm_entered.set()
            llm_release.wait(timeout=5.0)
            return {"decisions": [
                {"id": "1", "actionable": True, "priority": "high", "reason": "late", "suggested_action": "act"},
                {"id": "2", "actionable": True, "priority": "high", "reason": "late", "suggested_action": "act"},
            ]}

        ctrl_l = CommsController(
            store=s_llm,
            get_config=lambda: load_comms_config(cfg_l),
            set_config=lambda k, v: cfg_l.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (llm_emits.append(p) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: ([
                MailEnvelope("amb1", "alice@example.org", "Kannst du kurz schauen?", self.now, True, "imap", "gmail"),
                MailEnvelope("amb2", "bob@example.org", "Kurze Frage zum Garten", self.now, True, "imap", "gmail"),
            ], "imap", None),
            calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
            llm_triage_batch_caller=_blocked_llm,
            llm_triage_caller=_blocked_llm,
            has_llm_provider=lambda: True,
            now_provider=lambda: self.now,
        )
        t_llm = threading.Thread(target=lambda: ctrl_l.run_scan(force=True), daemon=True)
        t_llm.start()
        self.assertTrue(llm_entered.wait(timeout=3.0))
        ctrl_l.shutdown()
        s_llm.purge_data_dir()
        s_llm.shutdown()
        llm_release.set()
        t_llm.join(timeout=3.0)
        self.assertFalse(t_llm.is_alive())
        self.assertEqual(llm_emits, [])
        self.assertFalse(llm_dir.exists())

        # 3. M08: Reconnect catch-up preserves UIDNEXT advance even on final bounded 3rd round (no tight loop, no drop!)
        uidnext_seq = [102, 103, 104]  # advances on EVERY round including the final 3rd round!
        scan_hits = [0]

        class _BusyExamConn:
            def __init__(self):
                self.untagged_responses = {"UIDVALIDITY": [b"77"]}
            def select(self, _folder, readonly=True):
                nxt = uidnext_seq.pop(0) if uidnext_seq else 104
                self.untagged_responses = {
                    "UIDVALIDITY": [b"77"],
                    "UIDNEXT": [str(nxt).encode("ascii")],
                }
                return ("OK", [str(nxt - 100).encode("ascii")])

        watcher_m08 = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, account="personal"),
            on_new_mail=lambda: scan_hits.__setitem__(0, scan_hits[0] + 1),
            debounce_seconds=0.0,
        )
        watcher_m08._update_uid_markers(101, 77)
        keep_going, _exists, pending = watcher_m08._run_catchup_rounds(
            conn=_BusyExamConn(),
            creds=ImapCredentials("imap.example", 993, "u", "p", "test"),
            folder="INBOX",
            initial_reason="reconnect_catchup",
            last_exists=1,
            stop_event=threading.Event(),
            max_rounds=3,
        )
        self.assertTrue(keep_going)
        self.assertEqual(scan_hits[0], 3)
        self.assertTrue(pending, "Final bounded catch-up round must preserve pending_catchup=True (M08)")
        # Marker must stay at 103 (NOT 104) so 104 is detected and scanned on the next cycle!
        self.assertEqual(watcher_m08.snapshot().last_uidnext, 103)

        # 4. M09 + M10: Retained IDLE watcher refreshes multi-account mode dynamically (both directions),
        #    survives BOTH credential resolver and config-read exceptions, and stops promptly during backoff
        cfg_box = [MailConfig(enabled=True, realtime_idle=True, account="personal", accounts=())]
        cfg_fail_once = [True]
        seen_multi_flags: list[bool] = []
        cred_calls = [0]
        got_second = threading.Event()

        def _flaky_cfg() -> MailConfig:
            if cfg_fail_once[0]:
                cfg_fail_once[0] = False
                raise RuntimeError("transient config read glitch")
            return cfg_box[0]

        def _flaky_cred(mcfg: MailConfig):
            cred_calls[0] += 1
            seen_multi_flags.append(len(mcfg.accounts) > 1)
            if cred_calls[0] == 1:
                raise RuntimeError("transient secret scope hiccup")
            got_second.set()
            return None, "no creds yet"

        mgr = MultiImapIdleManager(
            get_mail_config=_flaky_cfg,
            on_new_mail=lambda: None,
            cred_resolver=_flaky_cred,
            initial_backoff_seconds=0.05,
        )
        try:
            mgr.sync(load_comms_config({"mode": "active", "mail": {"enabled": True, "realtime_idle": True, "account": "personal"}}), runtime_allowed=True)
            # Wait for retry after BOTH config-read exception and credential resolver exception (M10)!
            self.assertTrue(got_second.wait(timeout=3.0), "IDLE watcher died after config/credential exception (M10)")
            # Switch single -> multi while retaining "personal" watcher (M09)
            cfg_box[0] = MailConfig(enabled=True, realtime_idle=True, account="personal", accounts=("personal", "work"))
            mgr.sync(load_comms_config({"mode": "active", "mail": {"enabled": True, "realtime_idle": True, "accounts": ["personal", "work"]}}), runtime_allowed=True)
            resolved_cfg = mgr._watchers["personal"]._get_mail_config()
            self.assertGreater(len(resolved_cfg.accounts), 1, "Retained watcher kept stale single-account mode (M09)")
            self.assertIn("work", mgr._watchers)
            # Reverse switch multi -> single removes "work" and returns "personal" to single-account mode (M09)
            cfg_box[0] = MailConfig(enabled=True, realtime_idle=True, account="personal", accounts=())
            mgr.sync(load_comms_config({"mode": "active", "mail": {"enabled": True, "realtime_idle": True, "account": "personal"}}), runtime_allowed=True)
            self.assertNotIn("work", mgr._watchers)
            self.assertEqual(mgr._watchers["personal"]._get_mail_config().accounts, ())
        finally:
            mgr.stop(join_timeout=2.0)

    # ── H09: Default request_fn=None Google Calendar OAuth path ──

    def test_google_oauth_default_production_path_get_only_and_errors(self) -> None:
        calls: list[tuple[str, str, str]] = []

        class _ProvNotSignedIn(Exception):
            pass

        mode = ["ok"]
        def _fake_cpr(provider: str, method: str, url: str, **_kw):
            calls.append((provider, method, url))
            if mode[0] == "not_signed_in":
                raise _ProvNotSignedIn("sign in required")
            if mode[0] == "perm":
                raise PermissionError("host policy denied")
            if mode[0] == "http500":
                return types.SimpleNamespace(status=500, body=b"err")
            return types.SimpleNamespace(
                status=200,
                body=json.dumps({"items": [{
                    "id": "e1",
                    "summary": "Dentist",
                    "start": {"dateTime": "2026-12-14T15:00:00Z"},
                    "end": {"dateTime": "2026-12-14T16:00:00Z"},
                }]}).encode("utf-8"),
            )

        fake_mod = types.ModuleType("hermes_cli.plugin_provider_requests")
        fake_mod.credentialed_provider_request = _fake_cpr
        fake_mod.ProviderNotSignedIn = _ProvNotSignedIn
        fake_pkg = types.ModuleType("hermes_cli")
        fake_pkg.plugin_provider_requests = fake_mod

        saved = {k: sys.modules.get(k) for k in ("hermes_cli", "hermes_cli.plugin_provider_requests")}
        sys.modules["hermes_cli"] = fake_pkg
        sys.modules["hermes_cli.plugin_provider_requests"] = fake_mod
        try:
            cfg = CalendarConfig(backend="google_oauth", lookahead_hours=48)
            evs, err = read_calendar_google_oauth(cfg, now_dt=self.now)
            self.assertIsNone(err)
            self.assertEqual(len(evs), 1)
            self.assertEqual(calls[0][:2], ("google-calendar", "GET"))

            mode[0] = "not_signed_in"
            evs2, err2 = read_calendar_google_oauth(cfg, now_dt=self.now)
            self.assertEqual(evs2, [])
            self.assertIn("hermes auth add", err2 or "")

            mode[0] = "perm"
            evs3, err3 = read_calendar_google_oauth(cfg, now_dt=self.now)
            self.assertEqual(evs3, [])
            self.assertIn("unavailable", (err3 or "").lower())

            mode[0] = "http500"
            evs4, err4 = read_calendar_google_oauth(cfg, now_dt=self.now)
            self.assertEqual(evs4, [])
            self.assertIn("500", err4 or "")
        finally:
            for k, old in saved.items():
                if old is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = old

    # ── M03, M04, M05: Stage 2 batch duplicate IDs, cap/progress, partial parse health ──

    def test_stage2_batch_conflicting_ids_cap_progress_and_partial_parse_health(self) -> None:
        # M03: Conflicting ID 1 must NOT be cached; valid ID 2 IS accepted; unknown/shuffled handled
        raw = {
            "decisions": [
                {"id": "2", "actionable": False, "priority": "normal", "reason": "FYI", "suggested_action": ""},
                {"id": "99", "actionable": True, "priority": "high", "reason": "Ghost", "suggested_action": ""},
                {"id": "1", "actionable": True, "priority": "high", "reason": "Yes", "suggested_action": "Act"},
                {"id": "1", "actionable": False, "priority": "normal", "reason": "No", "suggested_action": ""},
            ]
        }
        parsed = parse_triage_batch_response(raw, ["1", "2"])
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertIn("2", parsed)
        self.assertFalse(parsed["2"].actionable)
        self.assertNotIn("1", parsed, "Conflicting duplicate ID 1 must be rejected, not silently taken")

        # M04: cap=5 with 5 candidates + malformed batch -> 1 batch + 4 singles = 5 calls, 1 deferred -> next scan finishes 5th
        mails_5 = [
            MailEnvelope(f"m{i}", f"u{i}@example.org", f"Frage Nummer {i}", self.now - timedelta(minutes=i), True, "imap", "gmail")
            for i in range(5)
        ]
        res_m04_1 = run_stage2_llm_triage(
            mails_5,
            store=self.store,
            llm_caller=lambda _s, _sub: {"actionable": False, "priority": "normal", "reason": "casual", "suggested_action": ""},
            batch_llm_caller=lambda _items: "NOT JSON AT ALL",
            max_calls=5,
            now_ts=self.now_ts,
        )
        self.assertEqual(res_m04_1.llm_calls, 5)
        self.assertEqual(res_m04_1.skipped_cap, 1)
        res_m04_2 = run_stage2_llm_triage(
            mails_5,
            store=self.store,
            llm_caller=lambda _s, _sub: {"actionable": True, "priority": "normal", "reason": "Action", "suggested_action": "Reply"},
            batch_llm_caller=lambda _items: "SHOULD NOT BE CALLED FOR 1 ITEM",
            max_calls=5,
            now_ts=self.now_ts + 60,
        )
        self.assertEqual(res_m04_2.cache_hits, 4)
        self.assertEqual(res_m04_2.llm_calls, 1)
        self.assertEqual(res_m04_2.skipped_cap, 0)
        self.assertEqual(len(res_m04_2.findings), 1)

        # M05: Partial parse success (1 valid + remaining unparseable) must NOT clear degraded ai_triage health!
        s_m05 = CommsStore(data_dir=self.tmp / "comms-m05")
        try:
            for _ in range(3):
                s_m05.record_source_failure("ai_triage", "timeout", now_ts=self.now_ts - 60)
            s_m05.mark_source_alerted("ai_triage", alert_fingerprint="alert-ai-1", now_ts=self.now_ts - 60)

            ambig = [
                MailEnvelope("a1", "f1@example.org", "Kurze Frage eins", self.now, True, "imap", "gmail"),
                MailEnvelope("a2", "f2@example.org", "Kurze Frage zwei", self.now, True, "imap", "gmail"),
                MailEnvelope("a3", "f3@example.org", "Kurze Frage drei", self.now, True, "imap", "gmail"),
            ]
            cfg_m05 = {"mode": "active", "mail": {"enabled": True, "llm_triage": True, "account": "gmail"}}
            ctrl_m05 = CommsController(
                store=s_m05,
                get_config=lambda: load_comms_config(cfg_m05),
                set_config=lambda k, v: cfg_m05.__setitem__(k, v),
                profile_name_provider=lambda: "test",
                emit_finding=lambda _p: 1,
                emit_resolve=lambda _p: 1,
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: (list(ambig), "imap", None),
                calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                llm_triage_batch_caller=lambda _items: {"decisions": [
                    {"id": "1", "actionable": False, "priority": "normal", "reason": "ok", "suggested_action": ""}
                ]},
                llm_triage_caller=lambda _s, _sub: "UNPARSEABLE GARBAGE",
                has_llm_provider=lambda: True,
                now_provider=lambda: self.now,
            )
            ctrl_m05.run_scan(force=True)
            health = s_m05.get_source_health("ai_triage")
            self.assertGreater(int(health["consecutive_failures"]), 0, "Partial parse failure falsely cleared degraded health (M05)")

            # Cache-only scan (a1 already cached) leaves degraded health untouched
            ambig[:] = [ambig[0]]
            ctrl_m05.run_scan(force=True)
            self.assertGreater(int(s_m05.get_source_health("ai_triage")["consecutive_failures"]), 0)

            # Privacy-only scan (only sensitive mail) leaves degraded health untouched
            ambig[:] = [MailEnvelope("priv_only", "lab@clinic.example", "Ihre Laborergebnisse", self.now, True, "imap", "gmail")]
            ctrl_m05.run_scan(force=True)
            self.assertGreater(int(s_m05.get_source_health("ai_triage")["consecutive_failures"]), 0)

            # Subsequent clean healthy live call DOES clear degraded health & enqueue resolve!
            ambig[:] = [MailEnvelope("clean1", "ok@example.org", "Kurze Rückfrage zur Liste", self.now, True, "imap", "gmail")]
            ctrl_m05._llm_triage_caller = lambda _s, _sub: {"actionable": False, "priority": "normal", "reason": "ok", "suggested_action": ""}
            ctrl_m05.run_scan(force=True)
            health_ok = s_m05.get_source_health("ai_triage")
            self.assertEqual(int(health_ok["consecutive_failures"]), 0)
            self.assertEqual(health_ok["alert_fingerprint"], "")
        finally:
            s_m05.close()

    # ── M07: Live interval changes above/below 1h ──

    def test_live_interval_changes_honored_without_duplicate_scans(self) -> None:
        fake_mono = [1000.0]
        scans: list[float] = []
        cfg_dict = {"mode": "active", "interval_hours": 0.5}
        gate = pkg._PeriodicCadenceGate(
            get_config=lambda: load_comms_config(cfg_dict),
            run_scan=lambda _run=None: (scans.append(fake_mono[0]) or "ok"),
            monotonic=lambda: fake_mono[0],
        )
        # Start at 0.5h, switch live to 6h -> hourly native callbacks at +1h..+5h MUST skip!
        cfg_dict["interval_hours"] = 6.0
        for h in (1, 2, 3, 4, 5):
            fake_mono[0] = 1000.0 + h * 3600.0
            self.assertIsNone(gate.maybe_run(source="idle_task"))
        self.assertEqual(scans, [])
        # At +6h -> scans ONCE; poller at same timestamp does NOT duplicate!
        fake_mono[0] = 1000.0 + 6 * 3600.0
        self.assertIsNotNone(gate.maybe_run(source="idle_task"))
        self.assertIsNone(gate.maybe_run(source="poller"))
        self.assertEqual(len(scans), 1)
        # Switch 6h -> 1h -> poller defers to native idle_task (R13: min_idle_hours preserved!)
        cfg_dict["interval_hours"] = 1.0
        fake_mono[0] += 3600.0
        self.assertIsNone(gate.maybe_run(source="poller"))
        self.assertIsNotNone(gate.maybe_run(source="idle_task"))
        self.assertEqual(len(scans), 2)
        # Switch 1h -> 0.5h -> poller fires after 30 min!
        cfg_dict["interval_hours"] = 0.5
        fake_mono[0] += 1800.0
        self.assertIsNotNone(gate.maybe_run(source="poller"))
        self.assertEqual(len(scans), 3)

    # ── M15 & M16: DAILY/YEARLY RRULE BYDAY & Nested overlap duration ──

    def test_daily_and_yearly_rrule_byday_and_nested_overlap_duration(self) -> None:
        # M15: Friday DAILY weekday-only COUNT=3 -> Fri Dec 18, Mon Dec 21, Tue Dec 22 (skipping Sat/Sun!)
        ics_daily = "\n".join([
            "BEGIN:VCALENDAR",
            "BEGIN:VEVENT",
            "UID:daily-wd-1",
            "SUMMARY:Weekday Standup",
            "DTSTART:20261218T090000Z",
            "DTEND:20261218T093000Z",
            "RRULE:FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR;COUNT=3",
            "END:VEVENT",
            "END:VCALENDAR",
        ])
        evs = parse_ics_text(ics_daily, now_dt=datetime(2026, 12, 18, 0, 0, tzinfo=timezone.utc), lookahead_hours=24 * 10)
        dates = [e.start.date().isoformat() for e in evs]
        self.assertEqual(dates, ["2026-12-18", "2026-12-21", "2026-12-22"])

        # M15: YEARLY with BYMONTH + BYDAY (e.g. 4th Thursday of November)
        ics_yearly = "\n".join([
            "BEGIN:VCALENDAR",
            "BEGIN:VEVENT",
            "UID:yearly-thx-1",
            "SUMMARY:Thanksgiving",
            "DTSTART:20261126T150000Z",
            "DTEND:20261126T170000Z",
            "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;COUNT=2",
            "END:VEVENT",
            "END:VCALENDAR",
        ])
        evs_y = parse_ics_text(ics_yearly, now_dt=datetime(2026, 11, 20, 0, 0, tzinfo=timezone.utc), lookahead_hours=24 * 400)
        self.assertEqual([e.start.date().isoformat() for e in evs_y], ["2026-11-26", "2027-11-25"])

        # M15: EXDATE + UNTIL interaction on DAILY;BYDAY, plus conservative fallback on unsupported clauses
        ics_ex_until = "\n".join([
            "BEGIN:VCALENDAR",
            "BEGIN:VEVENT",
            "UID:daily-ex-until",
            "SUMMARY:Weekday With Exdate",
            "DTSTART:20261218T090000Z",
            "DTEND:20261218T093000Z",
            "EXDATE:20261221T090000Z",
            "RRULE:FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR;UNTIL=20261222T235959Z",
            "END:VEVENT",
            "BEGIN:VEVENT",
            "UID:yearly-unsupported",
            "SUMMARY:Unsupported Yearly",
            "DTSTART:20261218T110000Z",
            "DTEND:20261218T120000Z",
            "RRULE:FREQ=YEARLY;BYDAY=MO;COUNT=3",
            "END:VEVENT",
            "BEGIN:VEVENT",
            "UID:setpos-unsupported",
            "SUMMARY:Unsupported Setpos",
            "DTSTART:20261218T130000Z",
            "DTEND:20261218T140000Z",
            "RRULE:FREQ=MONTHLY;BYDAY=MO,TU;BYSETPOS=-1;COUNT=3",
            "END:VEVENT",
            "END:VCALENDAR",
        ])
        evs_eu = parse_ics_text(ics_ex_until, now_dt=datetime(2026, 12, 18, 0, 0, tzinfo=timezone.utc), lookahead_hours=24 * 100)
        self.assertEqual([e.start.date().isoformat() for e in evs_eu if e.title == "Weekday With Exdate"], ["2026-12-18", "2026-12-22"])
        # Unsupported combinations MUST NOT silently invent bogus occurrences (conservative start-only fallback)
        self.assertEqual(len([e for e in evs_eu if e.title == "Unsupported Yearly"]), 1)
        self.assertEqual(len([e for e in evs_eu if e.title == "Unsupported Setpos"]), 1)

        # M16: Nested event 09:00-12:00 with 10:00-10:30 overlaps by 30 min, NOT 120 min!
        ev_a = CalendarEvent("a", "Workshop", datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc), datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc), False, "", "ics")
        ev_b = CalendarEvent("b", "Quick Sync", datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc), datetime(2026, 12, 14, 10, 30, tzinfo=timezone.utc), False, "", "ics")
        findings, _ = analyze_comms_with_stats(mails=[], events=[ev_a, ev_b], now_dt=datetime(2026, 12, 14, 8, 0, tzinfo=timezone.utc))
        overlaps = [f for f in findings if "Schedule Overlap" in f.title]
        self.assertEqual(len(overlaps), 1)
        self.assertIn("30 min", overlaps[0].reason)
        self.assertNotIn("120 min", overlaps[0].reason)

        # M16 boundary cases: same-start, touching (tight buffer, NOT overlap), and midnight-spanning overlap
        ev_s1 = CalendarEvent("s1", "Design", datetime(2026, 12, 14, 14, 0, tzinfo=timezone.utc), datetime(2026, 12, 14, 14, 20, tzinfo=timezone.utc), False, "", "ics")
        ev_s2 = CalendarEvent("s2", "Review", datetime(2026, 12, 14, 14, 0, tzinfo=timezone.utc), datetime(2026, 12, 14, 15, 0, tzinfo=timezone.utc), False, "", "ics")
        f_same, _ = analyze_comms_with_stats(mails=[], events=[ev_s1, ev_s2], now_dt=datetime(2026, 12, 14, 8, 0, tzinfo=timezone.utc))
        self.assertIn("20 min", next(f.reason for f in f_same if "Schedule Overlap" in f.title))

        ev_t1 = CalendarEvent("t1", "Call 1", datetime(2026, 12, 14, 16, 0, tzinfo=timezone.utc), datetime(2026, 12, 14, 16, 30, tzinfo=timezone.utc), False, "", "ics")
        ev_t2 = CalendarEvent("t2", "Call 2", datetime(2026, 12, 14, 16, 30, tzinfo=timezone.utc), datetime(2026, 12, 14, 17, 0, tzinfo=timezone.utc), False, "", "ics")
        f_touch, _ = analyze_comms_with_stats(mails=[], events=[ev_t1, ev_t2], min_buffer_minutes=15, now_dt=datetime(2026, 12, 14, 8, 0, tzinfo=timezone.utc))
        self.assertFalse(any("Schedule Overlap" in f.title for f in f_touch))
        self.assertTrue(any("Tight Schedule" in f.title for f in f_touch))

        ev_m1 = CalendarEvent("m1", "Night Deploy", datetime(2026, 12, 14, 23, 30, tzinfo=timezone.utc), datetime(2026, 12, 15, 1, 0, tzinfo=timezone.utc), False, "", "ics")
        ev_m2 = CalendarEvent("m2", "Night Backup", datetime(2026, 12, 14, 23, 45, tzinfo=timezone.utc), datetime(2026, 12, 15, 0, 15, tzinfo=timezone.utc), False, "", "ics")
        f_mid, _ = analyze_comms_with_stats(mails=[], events=[ev_m1, ev_m2], now_dt=datetime(2026, 12, 14, 22, 0, tzinfo=timezone.utc))
        self.assertIn("30 min", next(f.reason for f in f_mid if "Schedule Overlap" in f.title))

    # ── L01, L02, L03, L04: Watch validation, watch #101, distinct hit counting, IMAP tags ──

    def test_watch_validation_101_distinct_counts_and_imap_tag_cleanup(self) -> None:
        cfg_dict = {"mode": "active", "mail": {"enabled": True, "account": "gmail"}}
        ctrl = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_dict),
            set_config=lambda k, v: cfg_dict.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            now_provider=lambda: self.now,
        )
        # L01: Invalid --days values must error WITHOUT storing a watch!
        for bad_cmd in (
            "watch add Amazon --days",
            "watch add Amazon --days -5",
            "watch add Amazon --days abc",
            "watch add Amazon --days 999",
            "watch add Amazon days=-1",
            "watch add Amazon days=400",
        ):
            with self.subTest(bad_cmd=bad_cmd):
                out = ctrl.handle_slash(bad_cmd)
                self.assertIn("invalid", out.lower())
                self.assertEqual(self.store.count_watch_items(now_ts=self.now_ts), 0)

        # CLI accepts --days properly AND rejects invalid --days cleanly
        parser = argparse.ArgumentParser()
        ctrl.setup_cli(parser)
        ns_ok = parser.parse_args(["watch", "add", "Amazon", "--days", "0"])
        self.assertEqual(ctrl.handle_cli(ns_ok), 0)
        self.assertEqual(self.store.count_watch_items(now_ts=self.now_ts), 1)
        self.store.clear_watch_items()

        # Tool keeps literal pattern data separate from options and rejects invalid expire_days
        handler = build_comms_rules_handler(ctrl)
        bad_tool = json.loads(handler({"action": "watch_add", "value": "Amazon", "expire_days": -3}))
        self.assertFalse(bad_tool["ok"])
        self.assertEqual(self.store.count_watch_items(now_ts=self.now_ts), 0)
        lit_tool = json.loads(handler({"action": "watch_add", "value": "Promo --days 5", "expire_days": 365}))
        self.assertTrue(lit_tool["ok"])
        items_lit = self.store.list_watch_items(include_expired=False, now_ts=self.now_ts)
        self.assertEqual(items_lit[0]["pattern"], "Promo --days 5")
        self.store.clear_watch_items()

        # L02: Watch #101 MUST be returned by list_watch_items and participate in matching!
        for i in range(1, 102):
            self.store.add_watch_item(f"watchtoken{i:03d}", expire_days=30, now_ts=self.now_ts)
        self.assertEqual(self.store.count_watch_items(now_ts=self.now_ts), 101)
        listed = self.store.list_watch_items(include_expired=False, now_ts=self.now_ts)
        self.assertEqual(len(listed), 101)
        m101 = MailEnvelope("m101", "a@example.org", "Alert watchtoken101 arrived", self.now, True, "imap", "gmail")
        f101, _ = analyze_comms_with_stats(mails=[m101], events=[], watch_items=listed, now_dt=self.now)
        self.assertEqual(len(f101), 1)
        self.assertIn("Watch Match:", f101[0].title)
        self.store.clear_watch_items()

        # L03: 1 message across 10 scans -> count 1; 2 distinct messages in 1 scan -> count 2!
        wid, _ = self.store.add_watch_item("Amazon", expire_days=30, now_ts=self.now_ts)
        m_a1 = MailEnvelope("amz1", "orders@amazon.example", "Your Amazon Order #1", self.now, True, "imap", "gmail")
        m_a2 = MailEnvelope("amz2", "orders@amazon.example", "Your Amazon Order #2", self.now, True, "imap", "gmail")
        scan_box = [[m_a1]]
        ctrl_l03 = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_dict),
            set_config=lambda k, v: cfg_dict.__setitem__(k, v),
            profile_name_provider=lambda: "test",
            mail_reader=lambda _c, **_kw: (list(scan_box[0]), "imap", None),
            calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
            now_provider=lambda: self.now,
        )
        for _ in range(5):
            ctrl_l03.run_scan(force=True)
        wrow = self.store.list_watch_items(now_ts=self.now_ts)[0]
        self.assertEqual(wrow["id"], wid)
        self.assertEqual(wrow["matched_count"], 1, "Same message across 5 scans must count once (L03)")
        scan_box[0] = [m_a1, m_a2]
        ctrl_l03.run_scan(force=True)
        wrow2 = self.store.list_watch_items(now_ts=self.now_ts)[0]
        self.assertEqual(wrow2["matched_count"], 2, "Two distinct messages must yield count 2 (L03)")

        # L04: Manual IMAP tags cleaned from conn.tagged_commands without deleting unrelated tags
        class _TagTrackingConn:
            def __init__(self):
                self.tagged_commands: dict = {b"FOREIGN1": None}
                self._n = 0
                self._lines: list[bytes] = []
            def _new_tag(self):
                self._n += 1
                tag = f"A{self._n:03d}".encode("ascii")
                self.tagged_commands[tag] = None
                return tag
            def send(self, data: bytes):
                tag = data.split(b" ", 1)[0]
                self._lines.append(tag + b" OK ID completed\r\n")
            def readline(self):
                return self._lines.pop(0) if self._lines else b""
            def socket(self):
                return None

        tconn = _TagTrackingConn()
        for _ in range(10):
            self.assertTrue(_send_imap_id_safe(tconn))
        self.assertEqual(list(tconn.tagged_commands.keys()), [b"FOREIGN1"], "Owned IMAP tags accumulated in tagged_commands (L04)")

        # L04: Repeated IDLE loop renewals also clean up owned tags without touching foreign tags
        renewals_done = threading.Event()
        idle_cycles = [0]

        class _IdleTagConn:
            def __init__(self):
                self.tagged_commands: dict = {b"FOREIGN_IDLE": None}
                self.untagged_responses = {"UIDVALIDITY": [b"99"], "UIDNEXT": [b"50"]}
                self._n = 0
                self._exists = 5
                self._lines: list[bytes] = []
                self._cur_tag = b""
            def login(self, _u, _p):
                return ("OK", [b"ok"])
            def select(self, _f, readonly=True):
                return ("OK", [str(self._exists).encode("ascii")])
            def _new_tag(self):
                self._n += 1
                tag = f"I{self._n:03d}".encode("ascii")
                self.tagged_commands[tag] = None
                return tag
            def send(self, data: bytes):
                if b" ID " in data:
                    tag = data.split(b" ", 1)[0]
                    self._lines.append(tag + b" OK ID done\r\n")
                elif b" IDLE\r\n" in data:
                    self._cur_tag = data.split(b" ", 1)[0]
                    self._lines.append(b"+ idling\r\n")
                    idle_cycles[0] += 1
                    self._exists += 1
                    self._lines.append(f"* {self._exists} EXISTS\r\n".encode("ascii"))
                elif data == b"DONE\r\n":
                    self._lines.append(self._cur_tag + b" OK IDLE done\r\n")
                    if idle_cycles[0] >= 3:
                        renewals_done.set()
            def readline(self):
                return self._lines.pop(0) if self._lines else b""
            def socket(self):
                return None
            def logout(self):
                return ("BYE", [])

        idle_conn = _IdleTagConn()
        w_tags = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, account="gmail"),
            on_new_mail=lambda: None,
            cred_resolver=lambda _c: (ImapCredentials("imap.example", 993, "u", "p", "test"), None),
            imap_factory=lambda _h, _p: idle_conn,
            renew_seconds=5.0,
            debounce_seconds=0.0,
            poll_slice_seconds=0.05,
        )
        # Override renew to tiny value so 3 IDLE cycles run quickly and cleanly
        w_tags._renew_seconds = 0.05
        w_tags.start()
        try:
            self.assertTrue(renewals_done.wait(timeout=3.0))
        finally:
            w_tags.stop(join_timeout=2.0)
        self.assertEqual(list(idle_conn.tagged_commands.keys()), [b"FOREIGN_IDLE"])

    # ── Additive SQLite migrations (v0.1 & v1.3.1 -> current), H05 legacy row, M13 legacy fingerprint ──

    def test_additive_comms_db_migration_preserves_old_rows_and_repeat_open(self) -> None:
        # 1. Pre-v1.3.1 database with legacy single-account fingerprint (M13) & NULL message_ts (H05)
        mig_dir = self.tmp / "comms-mig"
        mig_dir.mkdir(parents=True, exist_ok=True)
        db_file = mig_dir / "comms.db"
        legacy_mail = MailEnvelope("42", "Alice <a@example.org>", "Rechnung #42", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        new_f = analyze_comms_with_stats(mails=[legacy_mail], events=[], now_dt=self.now)[0][0]
        self.assertTrue(new_f.legacy_fingerprints)
        old_fp = new_f.legacy_fingerprints[0]

        conn = sqlite3.connect(str(db_file))
        try:
            conn.executescript(
                """
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    title TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    suggested_action TEXT NOT NULL,
                    emitted INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    source_key TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER,
                    resolved_at INTEGER
                );
                """
            )
            conn.execute(
                "INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at, source_key) "
                "VALUES (?, 'mail', 'Important Mail: Rechnung #42', 'Legacy', 'Review', 1, ?, 'gmail:42')",
                (old_fp, self.now_ts - 3600),
            )
            conn.commit()
        finally:
            conn.close()

        # Repeat open twice -> zero data loss & idempotent additive migration
        for _ in range(2):
            st = CommsStore(data_dir=mig_dir)
            try:
                rows = st.list_findings(limit=10)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["fingerprint"], old_fp)
                self.assertIsNone(rows[0]["message_ts"])
            finally:
                st.close()

        # Scanning the same mail after upgrade matches legacy_fingerprints WITHOUT duplicating (M13)!
        st_mig = CommsStore(data_dir=mig_dir)
        try:
            emitted_after: list[dict] = []
            cfg_m = {"mode": "active", "mail": {"enabled": True, "account": "gmail", "folder": "INBOX"}}
            ctrl_m = CommsController(
                store=st_mig,
                get_config=lambda: load_comms_config(cfg_m),
                set_config=lambda k, v: cfg_m.__setitem__(k, v),
                profile_name_provider=lambda: "test",
                emit_finding=lambda p: (emitted_after.append(p) or 1),
                emit_resolve=lambda _p: 1,
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: ([legacy_mail], "imap", None),
                calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                now_provider=lambda: self.now,
            )
            res_m = ctrl_m.run_scan(force=True)
            self.assertEqual(res_m.emitted_count, 0)
            self.assertEqual(st_mig.count_findings(), 1)
            # And an unrelated account "work" with the same UID "42" does NOT collide!
            work_mail = MailEnvelope("42", "Alice <a@example.org>", "Rechnung #42", self.now, True, "imap", "work", "INBOX")
            cfg_m["mail"]["accounts"] = ["gmail", "work"]
            ctrl_m._mail_reader = lambda _c, **_kw: ([legacy_mail, work_mail], "imap", None)
            res_w = ctrl_m.run_scan(force=True)
            self.assertEqual(res_w.emitted_count, 1)
            self.assertEqual(st_mig.count_findings(), 2)
        finally:
            st_mig.close()

    # ── R01 + R06 + R07 + R14: Async event bus, missing/delayed/negative ACKs, atomic resolve, health & backoff ──

    def test_r01_r06_r07_r14_async_event_bus_ack_atomic_resolve_health_and_backoff(self) -> None:
        # 1. Real asynchronous queue-backed event bus (mirrors hermes_cli/plugins_dispatch.py!)
        bus_q: queue.Queue = queue.Queue()
        bus_stop = threading.Event()
        subs: dict[str, list] = {}
        drop_next_finding_delivery = [False]

        def _worker():
            while not bus_stop.is_set():
                try:
                    ev, payload = bus_q.get(timeout=0.05)
                except queue.Empty:
                    continue
                try:
                    if ev == "hermes-lookout-comms:finding" and drop_next_finding_delivery[0]:
                        # Simulate Core unloading AFTER emit() scheduled 1 subscriber!
                        drop_next_finding_delivery[0] = False
                        continue
                    for cb in list(subs.get(ev, ())):
                        cb(**json.loads(json.dumps(payload)))
                finally:
                    bus_q.task_done()

        bus_thread = threading.Thread(target=_worker, daemon=True)
        bus_thread.start()

        def _async_emit(ev: str, payload: dict) -> int:
            targets = list(subs.get(ev, ()))
            if not targets:
                return 0
            bus_q.put((ev, dict(payload)))
            return len(targets)

        core_pkg = _load_sibling_core_if_available()
        s_r01 = CommsStore(data_dir=self.tmp / "comms-r01")
        try:
            clock = [self.now]
            cfg_d: dict = {"mode": "active", "degraded_alert_threshold": 2, "mail": {"enabled": True, "account": "gmail", "folder": "INBOX"}}
            mails_box = [MailEnvelope("a1", "Alice <a@example.org>", "Rechnung #1", self.now, True, "imap", "gmail", "INBOX")]
            mail_err_box: list[str | None] = [None]

            ctrl = CommsController(
                store=s_r01,
                get_config=lambda: load_comms_config(cfg_d),
                set_config=lambda k, v: cfg_d.__setitem__(k, v),
                profile_name_provider=lambda: "test",
                emit_finding=lambda p: _async_emit("hermes-lookout-comms:finding", p),
                emit_resolve=lambda p: _async_emit("hermes-lookout-comms:resolve", p),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: (list(mails_box), "imap", mail_err_box[0]),
                calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                now_provider=lambda: clock[0],
                ack_required=True,
            )
            subs["hermes-lookout:ack"] = [lambda **kw: ctrl.handle_core_ack(kw)]

            # Core receiver (using real sibling Core if present, otherwise equivalent async responder)
            core_mode = ["full"]
            core_persisted: dict[str, dict] = {}
            core_declined: set[str] = set()
            core_resolved: set[str] = set()

            def _core_on_finding(**payload):
                fp = str(payload.get("fingerprint") or "")
                did = str(payload.get("delivery_id") or "")
                if core_mode[0] == "off":
                    _async_emit("hermes-lookout:ack", {"kind": "finding", "fingerprint": fp, "status": "deferred_off", "delivery_id": did})
                    return
                if fp in core_declined:
                    _async_emit("hermes-lookout:ack", {"kind": "finding", "fingerprint": fp, "status": "filtered_declined", "delivery_id": did})
                    return
                status = "filtered_duplicate" if fp in core_persisted else "persisted"
                core_persisted[fp] = payload
                _async_emit("hermes-lookout:ack", {"kind": "finding", "fingerprint": fp, "status": status, "delivery_id": did})

            def _core_on_resolve(**payload):
                fps = list(payload.get("fingerprints") or ())
                did = str(payload.get("delivery_id") or "")
                if core_mode[0] == "off":
                    _async_emit("hermes-lookout:ack", {"kind": "resolve", "fingerprints": fps, "status": "deferred_off", "delivery_id": did})
                    return
                core_resolved.update(fps)
                _async_emit("hermes-lookout:ack", {"kind": "resolve", "fingerprints": fps, "status": "resolved", "delivery_id": did})

            subs["hermes-lookout-comms:finding"] = [_core_on_finding]
            subs["hermes-lookout-comms:resolve"] = [_core_on_resolve]

            # (a) Missing ACK (Core unloaded right after emit returned 1!):
            drop_next_finding_delivery[0] = True
            ctrl.run_scan(force=True)
            bus_q.join()
            self.assertEqual(len(core_persisted), 0)
            row = s_r01.list_findings(limit=5)[0]
            self.assertEqual(row["delivery_state"], "in_flight", "Must stay in_flight until positive async ACK arrives (R01)")
            self.assertEqual(row["emitted"], 0)

            # Immediate rescan within backoff window -> NO retry storm!
            clock[0] = clock[0] + timedelta(seconds=10)
            ctrl.run_scan(force=True)
            bus_q.join()
            self.assertEqual(len(core_persisted), 0)

            # After backoff elapses -> retries automatically and Core ACKs asynchronously!
            clock[0] = clock[0] + timedelta(seconds=120)
            ctrl.run_scan(force=True)
            bus_q.join()
            self.assertEqual(len(core_persisted), 1, "Unacknowledged in_flight finding was lost permanently (R01)")
            row_acked = s_r01.list_findings(limit=5)[0]
            self.assertEqual(row_acked["delivery_state"], "acked")
            self.assertEqual(row_acked["emitted"], 1)

            # Stale negative ACK arriving late after positive ACK must NOT downgrade acked row!
            ctrl.handle_core_ack({"kind": "finding", "fingerprint": row_acked["fingerprint"], "status": "deferred_off", "delivery_id": "stale-old-id"})
            self.assertEqual(s_r01.list_findings(limit=5)[0]["delivery_state"], "acked")

            # (b) Terminal user decline ACK prevents future retries!
            m_decl = MailEnvelope("a_decl", "Bob <b@example.org>", "Rechnung Declined", clock[0], True, "imap", "gmail", "INBOX")
            f_decl = analyze_comms_with_stats(mails=[m_decl], events=[], now_dt=clock[0])[0][0]
            core_declined.add(f_decl.fingerprint)
            mails_box.append(m_decl)
            ctrl.run_scan(force=True)
            bus_q.join()
            row_d = next(r for r in s_r01.list_findings(limit=10) if r["fingerprint"] == f_decl.fingerprint)
            self.assertEqual(row_d["delivery_state"], "terminal_declined")

            # (c) R06: Atomic mark_resolved_and_enqueue rolls back BOTH tables on injected failure!
            target_id = row_acked["id"]
            conn = s_r01._connect()
            conn.execute(
                "CREATE TEMP TRIGGER fail_pending_insert BEFORE INSERT ON pending_resolves "
                "BEGIN SELECT RAISE(ABORT, 'injected disk fault'); END;"
            )
            try:
                with self.assertRaises(sqlite3.DatabaseError):
                    s_r01.mark_resolved_and_enqueue([target_id], reason="read_or_past", now_ts=int(clock[0].timestamp()))
            finally:
                conn.execute("DROP TRIGGER IF EXISTS temp.fail_pending_insert")
            # Because transaction rolled back atomically, finding MUST still be unresolved!
            row_still_open = next(r for r in s_r01.list_findings(limit=10) if r["id"] == target_id)
            self.assertIsNone(row_still_open["resolved_at"], "mark_resolved committed even though enqueue failed (R06)")

            # (d) R07: Source health Active -> Shadow recovery -> Active flushes queued resolve!
            mails_box.clear()
            mail_err_box[0] = "IMAP timeout"
            clock[0] = clock[0] + timedelta(minutes=5)
            ctrl.run_scan(force=True)
            clock[0] = clock[0] + timedelta(minutes=5)
            ctrl.run_scan(force=True)  # 2nd failure -> degraded alert emitted!
            bus_q.join()
            health_deg = s_r01.get_source_health("mail")
            alert_fp = str(health_deg["alert_fingerprint"])
            self.assertTrue(alert_fp)
            self.assertIn(alert_fp, core_persisted)

            # Switch to SHADOW while degraded, then source recovers during SHADOW!
            cfg_d["mode"] = "shadow"
            mail_err_box[0] = None
            clock[0] = clock[0] + timedelta(minutes=5)
            ctrl.run_scan(force=True)
            bus_q.join()
            # Must NOT emit externally while in shadow (Contract #3)!
            self.assertNotIn(alert_fp, core_resolved)
            # Switch back to ACTIVE -> queued recovery resolve MUST flush to Core!
            cfg_d["mode"] = "active"
            clock[0] = clock[0] + timedelta(minutes=5)
            ctrl.run_scan(force=True)
            bus_q.join()
            self.assertIn(alert_fp, core_resolved, "Recovery during shadow lost source_health resolve (R07)")

            # Second distinct degradation episode starts later -> alerts cleanly with fresh fingerprint!
            mail_err_box[0] = "IMAP second outage"
            clock[0] = clock[0] + timedelta(minutes=10)
            ctrl.run_scan(force=True)
            clock[0] = clock[0] + timedelta(minutes=5)
            ctrl.run_scan(force=True)
            bus_q.join()
            health_deg2 = s_r01.get_source_health("mail")
            alert_fp2 = str(health_deg2["alert_fingerprint"])
            self.assertTrue(alert_fp2)
            self.assertNotEqual(alert_fp2, alert_fp)
            self.assertIn(alert_fp2, core_persisted)

            # Live async bus check against real sibling Core (if present) including delivery_id echo & restart!
            if core_pkg is not None:
                from hermes_lookout_sibling_pkg.background_radar import BackgroundRadar
                from hermes_lookout_sibling_pkg.config import load_proactive_config
                from hermes_lookout_sibling_pkg.store import ProactiveStore

                c_async_store = ProactiveStore(data_dir=self.tmp / "core-r01-async")
                m_async_store = CommsStore(data_dir=self.tmp / "comms-r01-async")
                try:
                    c_cfg_d = {"mode": "off"}
                    c_radar = BackgroundRadar(
                        store=c_async_store,
                        get_config=lambda: load_proactive_config(c_cfg_d),
                        now_provider=lambda: clock[0],
                    )
                    m_cfg_d = {"mode": "active", "mail": {"enabled": True, "account": "gmail", "folder": "INBOX"}}
                    live_m = [MailEnvelope("async1", "Alice <a@example.org>", "Rechnung Async", clock[0], True, "imap", "gmail", "INBOX")]
                    async_ctrl = CommsController(
                        store=m_async_store,
                        get_config=lambda: load_comms_config(m_cfg_d),
                        set_config=lambda k, v: m_cfg_d.__setitem__(k, v),
                        profile_name_provider=lambda: "test",
                        emit_finding=lambda p: _async_emit("live:finding", p),
                        emit_resolve=lambda p: _async_emit("live:resolve", p),
                        has_proactive_core=lambda: True,
                        mail_reader=lambda _c, **_kw: (list(live_m), "imap", None),
                        calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                        now_provider=lambda: clock[0],
                        ack_required=True,
                    )
                    subs["live:ack"] = [lambda **kw: async_ctrl.handle_core_ack(kw)]
                    subs["live:finding"] = [lambda **p: _async_emit("live:ack", {
                        "kind": "finding",
                        "fingerprint": p.get("fingerprint", ""),
                        "status": c_radar.ingest_external_finding_detailed(p, allow_push=False)[1],
                        "delivery_id": p.get("delivery_id", ""),
                    })]
                    subs["live:resolve"] = [lambda **p: _async_emit("live:ack", {
                        "kind": "resolve",
                        "fingerprints": list(p.get("fingerprints") or ()),
                        "status": c_radar.resolve_external_findings_detailed(p)[1],
                        "delivery_id": p.get("delivery_id", ""),
                    })]
                    # Core is OFF -> async negative ACK keeps row pending!
                    async_ctrl.run_scan(force=True)
                    bus_q.join()
                    self.assertEqual(len(c_async_store.list_proposals(state="open")), 0)
                    self.assertEqual(m_async_store.list_findings(limit=5)[0]["delivery_state"], "pending")
                    # Core turns ON + clock advances past backoff -> async positive ACK persists & closes loop!
                    c_cfg_d["mode"] = "full"
                    clock[0] = clock[0] + timedelta(seconds=120)
                    async_ctrl.run_scan(force=True)
                    bus_q.join()
                    self.assertEqual(len(c_async_store.list_proposals(state="open")), 1)
                    self.assertEqual(m_async_store.list_findings(limit=5)[0]["delivery_state"], "acked")
                    # Mail read -> async resolve closes Core proposal & clears pending_resolves!
                    live_m.clear()
                    clock[0] = clock[0] + timedelta(minutes=5)
                    async_ctrl.run_scan(force=True)
                    bus_q.join()
                    self.assertEqual(len(c_async_store.list_proposals(state="open")), 0)
                    self.assertEqual(m_async_store.list_pending_resolves(now_ts=int(clock[0].timestamp()), include_not_due=True), [])
                finally:
                    subs.pop("live:ack", None)
                    subs.pop("live:finding", None)
                    subs.pop("live:resolve", None)
                    c_async_store.close()
                    m_async_store.close()

            # (e) R14: >20 failed attempts must NOT silently give up on still-valid finding or starve brand-new findings!
            s_r14 = CommsStore(data_dir=self.tmp / "comms-r14")
            try:
                r14_clock = [self.now]
                r14_cfg: dict = {"mode": "active", "max_findings_per_scan": 1, "mail": {"enabled": True, "account": "gmail", "folder": "INBOX"}}
                old_m = MailEnvelope("m_old_retry", "Alice <a@example.org>", "Rechnung Retry", self.now, True, "imap", "gmail", "INBOX")
                r14_mails = [old_m]
                r14_sub = [0]
                r14_emitted: list[dict] = []

                ctrl_14 = CommsController(
                    store=s_r14,
                    get_config=lambda: load_comms_config(r14_cfg),
                    set_config=lambda k, v: r14_cfg.__setitem__(k, v),
                    profile_name_provider=lambda: "test",
                    emit_finding=lambda p: (0 if r14_sub[0] == 0 else (r14_emitted.append(p) or 1)),
                    emit_resolve=lambda _p: 1,
                    has_proactive_core=lambda: True,
                    mail_reader=lambda _c, **_kw: (list(r14_mails), "imap", None),
                    calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                    now_provider=lambda: r14_clock[0],
                    ack_required=False,
                )
                for _ in range(25):
                    r14_clock[0] = r14_clock[0] + timedelta(hours=2)
                    ctrl_14.run_scan(force=True)
                # Brand-new mail arrives while old_m is pending retry -> cap=1 must NOT let old retry starve brand-new mail!
                fresh_m = MailEnvelope("m_brand_new", "Bob <b@example.org>", "Rechnung Brand New", r14_clock[0], True, "imap", "gmail", "INBOX")
                r14_mails.append(fresh_m)
                r14_sub[0] = 1
                r14_clock[0] = r14_clock[0] + timedelta(hours=2)
                ctrl_14.run_scan(force=True)
                emitted_keys = {p.get("source_key") for p in r14_emitted}
                self.assertIn("gmail:m_brand_new", emitted_keys, "Pending retry starved brand-new finding (R14)")
                self.assertIn("gmail:m_old_retry", emitted_keys, "Still-valid finding was silently abandoned after 20 attempts (R14)")
            finally:
                s_r14.close()
        finally:
            bus_stop.set()
            bus_thread.join(timeout=2.0)
            s_r01.close()

    # ── R02 + R13: Real poller loop has zero busy-loop in off/error & respects min_idle_hours for >=1h ──

    def test_r02_r13_real_poller_loop_no_busy_loop_and_min_idle_hours(self) -> None:
        fake_mono = [1000.0]
        scans: list[str] = []
        waits: list[float] = []
        cfg_box: list[Any] = [{"mode": "off", "interval_hours": 0.5}]

        class _FakeStopEvent:
            def __init__(self, max_waits: int = 8):
                self._set = False
                self._max_waits = max_waits
            def is_set(self) -> bool:
                return self._set
            def wait(self, timeout: float = 0.0) -> bool:
                waits.append(float(timeout))
                fake_mono[0] += max(0.0, float(timeout))
                if len(waits) >= self._max_waits:
                    self._set = True
                return self._set

        def _get_cfg():
            cur = cfg_box[0]
            if isinstance(cur, Exception):
                raise cur
            return load_comms_config(cur)

        gate = pkg._PeriodicCadenceGate(
            get_config=_get_cfg,
            run_scan=lambda _r=None: (scans.append("ran") or "ok"),
            monotonic=lambda: fake_mono[0],
        )
        # Advance clock past due (1800s) while mode == off -> MUST NOT busy-loop!
        fake_mono[0] = 5000.0
        stop1 = _FakeStopEvent(max_waits=5)
        pkg._run_periodic_poller_loop(gate, stop1)
        self.assertEqual(scans, [])
        self.assertEqual(len(waits), 5)
        self.assertTrue(all(w > 0.0 for w in waits), f"Busy-loop detected in off mode: waits={waits} (R02)")

        # Persistent config error -> bounded exponential backoff, no busy-loop!
        waits.clear()
        cfg_box[0] = RuntimeError("broken config")
        stop2 = _FakeStopEvent(max_waits=4)
        pkg._run_periodic_poller_loop(gate, stop2)
        self.assertEqual(scans, [])
        self.assertTrue(all(w >= 5.0 for w in waits), f"Missing error backoff: waits={waits} (R02)")
        self.assertGreater(waits[-1], waits[0])

        # R13: interval_hours >= 1.0 -> poller MUST NOT fire (defers to native idle_task respecting min_idle_hours)!
        waits.clear()
        cfg_box[0] = {"mode": "active", "interval_hours": 1.0}
        fake_mono[0] = 10000.0
        stop3 = _FakeStopEvent(max_waits=3)
        pkg._run_periodic_poller_loop(gate, stop3)
        self.assertEqual(scans, [], "Poller bypassed min_idle_hours for interval_hours >= 1.0 (R13)")
        # Native idle_task DOES fire when due at >= 1.0h!
        self.assertIsNotNone(gate.maybe_run(source="idle_task"))
        self.assertEqual(len(scans), 1)

        # Switching off/1h -> active + 0.5h lets poller fire when due!
        waits.clear()
        cfg_box[0] = {"mode": "active", "interval_hours": 0.5}
        fake_mono[0] += 1800.0
        stop4 = _FakeStopEvent(max_waits=1)
        pkg._run_periodic_poller_loop(gate, stop4)
        self.assertEqual(len(scans), 2)

    # ── R05C: Security incident containing OTP/TAN/passcode stays Stage 1 high & redacts code ──

    def test_r05c_security_incident_with_otp_code_preserved_and_code_redacted(self) -> None:
        mails = [
            MailEnvelope("sec_otp", "no-reply@acct.example", "Password changed – OTP 123456", self.now, True, "imap", "gmail"),
            MailEnvelope("sec_tan", "security@bank.example", "Unusual sign-in – TAN 654321", self.now, True, "imap", "gmail"),
            MailEnvelope("sec_pc", "alerts@portal.example", "Security alert: passcode 998877", self.now, True, "imap", "gmail"),
            MailEnvelope("non_sens", "shop@store.example", "Rechnung: use promo code 123456", self.now, True, "imap", "gmail"),
        ]
        findings, _ = analyze_comms_with_stats(mails=mails, events=[], now_dt=self.now)
        by_key = {f.source_key: f for f in findings}
        for key, code in (("gmail:sec_otp", "123456"), ("gmail:sec_tan", "654321"), ("gmail:sec_pc", "998877")):
            self.assertIn(key, by_key, f"Incident {key} disappeared (R05C)")
            f = by_key[key]
            self.assertEqual(f.priority, "high")
            self.assertTrue(f.sensitive, f"Incident {key} with inline code must be sensitive=True (R05C)")
            self.assertNotIn(code, json.dumps(f.to_event_payload()))
        self.assertIn("gmail:non_sens", by_key)
        self.assertFalse(by_key["gmail:non_sens"].sensitive)

    # ── R08: Auto fallback preserves valid IMAP partial results & source incompleteness ──

    def test_r08_auto_fallback_preserves_imap_partial_results_and_incompleteness(self) -> None:
        nine_mails = [
            MailEnvelope(f"77:{i}", f"u{i}@example.org", f"Rechnung #{i}", self.now, True, "imap", "gmail", "INBOX")
            for i in range(1, 10)
        ]
        with mock.patch.object(pkg.mail_reader, "resolve_imap_account_secrets", return_value=("imap.ex", "u", "p", 993)), \
             mock.patch.object(pkg.mail_reader, "find_binary", side_effect=lambda b: "/usr/bin/himalaya" if b == "himalaya" else None), \
             mock.patch.object(pkg.mail_reader, "_read_mail_imap_snapshot", return_value=(nine_mails, "incomplete IMAP fetch (1/10 failed)", True, None)), \
             mock.patch.object(pkg.mail_reader, "_read_mail_himalaya_detailed", return_value=([], None, False)):
            items, backend, err, truncated, cov = pkg.mail_reader.read_unread_mail_snapshot(
                MailConfig(backend="auto", account="gmail"),
                now_dt=self.now,
            )
        self.assertEqual(len(items), 9, "Auto fallback dropped 9 valid IMAP partial results (R08)")
        self.assertEqual(backend, "imap")
        self.assertIsNotNone(err, "Auto fallback hid IMAP fetch failure and would falsely heal source health (R08)")
        self.assertIn("gmail", truncated)
        self.assertFalse(cov["gmail"].complete)

    # ── R11 + R12: Legacy provenance backfilling & missing/changed UIDVALIDITY safety ──

    def test_r11_r12_legacy_provenance_backfill_and_uidvalidity_safety(self) -> None:
        # R11: Real old pre-v1.3.1 DB -> upgrade -> rescan while unread backfills provenance -> read -> resolves!
        leg_dir = self.tmp / "comms-r11"
        leg_dir.mkdir()
        leg_db = leg_dir / "comms.db"
        m_leg = MailEnvelope("77:42", "Alice <a@example.org>", "Rechnung Legacy #42", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        f_new = analyze_comms_with_stats(mails=[m_leg], events=[], now_dt=self.now)[0][0]
        old_fp = f_new.legacy_fingerprints[0]
        conn = sqlite3.connect(str(leg_db))
        try:
            conn.executescript(
                """
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    title TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    suggested_action TEXT NOT NULL,
                    emitted INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    source_key TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER,
                    resolved_at INTEGER
                );
                """
            )
            conn.execute(
                "INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at, source_key) "
                "VALUES (?, 'mail', 'Important Mail: Rechnung Legacy #42', 'Legacy', 'Review', 1, ?, 'gmail:77:42')",
                (old_fp, self.now_ts - 3600),
            )
            conn.commit()
        finally:
            conn.close()

        st_11 = CommsStore(data_dir=leg_dir)
        try:
            resolves_11: list[dict] = []
            snap_box: list[tuple] = [([m_leg], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"77:42"}), uidvalidity="77")})]
            cfg_11 = {"mode": "active", "mail": {"enabled": True, "account": "gmail", "folder": "INBOX"}}
            ctrl_11 = CommsController(
                store=st_11,
                get_config=lambda: load_comms_config(cfg_11),
                set_config=lambda k, v: cfg_11.__setitem__(k, v),
                profile_name_provider=lambda: "test",
                emit_finding=lambda _p: 1,
                emit_resolve=lambda p: (resolves_11.append(p) or 1),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: snap_box[0],
                calendar_reader=lambda _c, **_kw: ([], "google_oauth", None),
                now_provider=lambda: self.now,
            )
            # Re-identify still-unread mail -> backfills provenance without changing legacy fingerprint!
            ctrl_11.run_scan(force=True)
            row_bf = st_11.list_findings(limit=5)[0]
            self.assertEqual(row_bf["fingerprint"], old_fp)
            self.assertEqual(row_bf["source_backend"], "imap", "Legacy row provenance not backfilled on re-identification (R11)")

            # R12: Scan 2 omits UIDVALIDITY (unseen={"42"}, uidvalidity=None) -> MUST NOT resolve 77:42!
            snap_box[0] = ([], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"42"}), uidvalidity=None)})
            self.assertEqual(ctrl_11.run_scan(force=True).resolved_count, 0, "Missing UIDVALIDITY caused false resolve (R12)")

            # R12: Scan 3 has genuinely changed UIDVALIDITY=88 -> MUST NOT resolve 77:42!
            snap_box[0] = ([], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"88:42"}), uidvalidity="88")})
            self.assertEqual(ctrl_11.run_scan(force=True).resolved_count, 0, "Changed UIDVALIDITY epoch caused false resolve (R12)")

            # R11+R12: Scan 4 has matching UIDVALIDITY=77 and 77:42 absent (genuinely read!) -> resolves with old_fp!
            snap_box[0] = ([], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset(), uidvalidity="77")})
            r_done = ctrl_11.run_scan(force=True)
            self.assertEqual(r_done.resolved_count, 1)
            self.assertTrue(any(old_fp in ev["fingerprints"] for ev in resolves_11))
        finally:
            st_11.close()

    # ── R16 + R17: Missing secret_scope fail-closed & redacted credential error logs/status ──

    def test_r16_r17_missing_secret_scope_fail_closed_and_redacted_credential_errors(self) -> None:
        # R16: Missing agent.secret_scope MUST fail closed (raise ProfileScopeError without running callback!),
        # even when Hermes is installed and importable (or already imported in sys.modules with parent attrs).
        with mock.patch.dict(sys.modules, {"agent": None, "agent.secret_scope": None}):
            ran = [False]
            with self.assertRaisesRegex(pkg.config.ProfileScopeError, r"secret_scope"):
                run_in_profile_secret_scope(lambda: ran.__setitem__(0, True), profile_home=self.tmp)
            self.assertFalse(ran[0], "Callback executed despite missing agent.secret_scope (R16)")
            # Explicit credential-free opt-out still works
            self.assertEqual(run_in_profile_secret_scope(lambda: "free-ok", require_secret_scope=False), "free-ok")
            # Explicit IMAP scan via CommsController refuses to run when agent.secret_scope is missing!
            s_r16 = CommsStore(data_dir=self.tmp / "comms-r16")
            try:
                cfg_16 = {"mode": "active", "mail": {"enabled": True, "backend": "imap", "account": "gmail"}}
                ctrl_16 = CommsController(
                    store=s_r16,
                    get_config=lambda: load_comms_config(cfg_16),
                    set_config=lambda k, v: cfg_16.__setitem__(k, v),
                    profile_name_provider=lambda: "test",
                    now_provider=lambda: self.now,
                )
                with self.assertRaisesRegex(pkg.config.ProfileScopeError, r"secret_scope"):
                    ctrl_16.run_scan(force=True)
            finally:
                s_r16.close()

        # Also verify the case where parent `agent` is already loaded in sys.modules with a bound
        # `secret_scope` attribute, while `agent.secret_scope` itself is marked unavailable (`None`).
        fake_parent_only = types.ModuleType("agent")
        fake_parent_only.secret_scope = types.ModuleType("agent.secret_scope")
        with mock.patch.dict(sys.modules, {"agent": fake_parent_only, "agent.secret_scope": None}):
            delattr(fake_parent_only, "secret_scope")
            with self.assertRaisesRegex(pkg.config.ProfileScopeError, r"secret_scope"):
                run_in_profile_secret_scope(lambda: None, profile_home=self.tmp)

        # R17: Synthetic credentials inside exceptions must be redacted in ProfileScopeError, last_error, AND logs!
        fake_pw = "FAKE_IMAP_PW_98765"
        fake_tok = "FAKE_BEARER_TOKEN_XYZ"
        fake_ss = types.ModuleType("agent.secret_scope")
        fake_ss.is_multiplex_active = lambda: True
        fake_ss.current_secret_scope = lambda: None
        def _leaky_build(_h):
            raise RuntimeError(f"vault error password={fake_pw} Authorization: Bearer {fake_tok}")
        fake_ss.build_profile_secret_scope = _leaky_build
        fake_agent = types.ModuleType("agent")
        fake_agent.secret_scope = fake_ss
        with mock.patch.dict(sys.modules, {"agent": fake_agent, "agent.secret_scope": fake_ss}):
            with self.assertRaises(pkg.config.ProfileScopeError) as ctx_exc:
                run_in_profile_secret_scope(lambda: None, profile_home=self.tmp)
            self.assertNotIn(fake_pw, str(ctx_exc.exception), "ProfileScopeError leaked fake password (R17)")
            self.assertNotIn(fake_tok, str(ctx_exc.exception), "ProfileScopeError leaked fake bearer token (R17)")

        # Also check ImapIdleWatcher logs & snapshot.last_error on BOTH credential resolver & login exceptions
        log_records: list[str] = []
        class _ListHandler(logging.Handler):
            def emit(self, record):
                log_records.append(self.format(record))

        idle_logger = logging.getLogger("hermes_lookout_comms.imap_idle")
        handler = _ListHandler()
        idle_logger.addHandler(handler)
        saw_err = threading.Event()

        class _LeakyLoginConn:
            def socket(self):
                return None
            def login(self, u, p):
                saw_err.set()
                raise RuntimeError(f"LOGIN {u} {p} rejected for https://me:{fake_pw}@imap.example")
            def logout(self):
                pass

        watcher = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, account="gmail"),
            on_new_mail=lambda: None,
            cred_resolver=lambda _c: (ImapCredentials("imap.example", 993, "me@example", fake_pw, "test"), None),
            imap_factory=lambda _h, _p: _LeakyLoginConn(),
            initial_backoff_seconds=5.0,
        )
        try:
            watcher.start()
            self.assertTrue(saw_err.wait(timeout=3.0))
            # Wait briefly for state update by polling snapshot cleanly
            for _ in range(50):
                if watcher.snapshot().last_error:
                    break
                threading.Event().wait(0.01)
            snap_err = watcher.snapshot().last_error
            self.assertTrue(snap_err)
            self.assertNotIn(fake_pw, snap_err, "Watcher last_error leaked fake password (R17)")
            all_logs = "\n".join(log_records)
            self.assertNotIn(fake_pw, all_logs, "Watcher logs leaked fake password (R17)")
        finally:
            watcher.stop(join_timeout=2.0)
            idle_logger.removeHandler(handler)

    # ── R18: Monthly & yearly BYMONTHDAY RRULE expansion (month-ends, Feb, leap years, EXDATE, UNTIL, TZ) ──

    def test_r18_monthly_and_yearly_bymonthday_rrule_expansion(self) -> None:
        ics = "\n".join([
            "BEGIN:VCALENDAR",
            "BEGIN:VEVENT",
            "UID:m-15",
            "SUMMARY:Midmonth Bill",
            "DTSTART;TZID=Europe/Berlin:20261015T090000",
            "DTEND;TZID=Europe/Berlin:20261015T100000",
            "EXDATE;TZID=Europe/Berlin:20261115T090000",
            "RRULE:FREQ=MONTHLY;BYMONTHDAY=15;COUNT=4",
            "END:VEVENT",
            "BEGIN:VEVENT",
            "UID:m-31",
            "SUMMARY:Day31 Only",
            "DTSTART:20270131T080000Z",
            "DTEND:20270131T090000Z",
            "RRULE:FREQ=MONTHLY;BYMONTHDAY=31;UNTIL=20270601T000000Z",
            "END:VEVENT",
            "BEGIN:VEVENT",
            "UID:m-last",
            "SUMMARY:Month End Leap",
            "DTSTART:20280131T100000Z",
            "DTEND:20280131T110000Z",
            "RRULE:FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=4",
            "END:VEVENT",
            "BEGIN:VEVENT",
            "UID:m-unsup",
            "SUMMARY:Unsupported Combo",
            "DTSTART:20261015T120000Z",
            "DTEND:20261015T130000Z",
            "RRULE:FREQ=MONTHLY;BYMONTHDAY=15;BYDAY=MO;COUNT=4",
            "END:VEVENT",
            "END:VCALENDAR",
        ])
        evs_1 = parse_ics_text(ics, now_dt=datetime(2026, 10, 1, 0, 0, tzinfo=timezone.utc), lookahead_hours=24 * 200)
        mid = [e.start.date().isoformat() for e in evs_1 if e.title == "Midmonth Bill"]
        self.assertEqual(mid, ["2026-10-15", "2026-12-15", "2027-01-15"], "MONTHLY;BYMONTHDAY=15 regressed (R18)")

        evs_2 = parse_ics_text(ics, now_dt=datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc), lookahead_hours=24 * 200)
        d31 = [e.start.date().isoformat() for e in evs_2 if e.title == "Day31 Only"]
        self.assertEqual(d31, ["2027-01-31", "2027-03-31", "2027-05-31"])

        evs_3 = parse_ics_text(ics, now_dt=datetime(2028, 1, 1, 0, 0, tzinfo=timezone.utc), lookahead_hours=24 * 200)
        mend = [e.start.date().isoformat() for e in evs_3 if e.title == "Month End Leap"]
        self.assertEqual(mend, ["2028-01-31", "2028-02-29", "2028-03-31", "2028-04-30"])

        # Unsupported intersection combination stays conservative (start-only)
        unsup = [e for e in evs_1 if e.title == "Unsupported Combo"]
        self.assertEqual(len(unsup), 1)

    # ── A01: Lost ACK -> failed retry -> restart -> mail read must STILL auto-resolve in Core ──

    def test_ack_lost_retry_failed_then_mail_read(self) -> None:
        from hermes_lookout_comms_pkg.store import CommsStore as _CS

        db_dir = self.tmp / "a01_db"
        clock = [datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)]
        cfg = load_comms_config({"mode": "active", "mail": {"enabled": True, "backend": "imap", "account": "gmail"}})
        m1 = MailEnvelope("77:42", "boss@company.example", "Bitte um Rückmeldung", clock[0] - timedelta(hours=1), True, "imap", "gmail", "INBOX")

        # 1. Scan 1: Comms emits finding -> Core saves it (subs=1), BUT positive ACK is lost!
        emit_outcomes = [1, 0]  # Attempt 1 reaches Core (ACK lost); Attempt 2 finds 0 subscribers!
        emitted_payloads: list[dict] = []
        resolve_payloads: list[dict] = []

        def _make_ctrl(store_inst: CommsStore, mail_list_ref: list[list[MailEnvelope]]):
            return CommsController(
                store=store_inst,
                get_config=lambda: cfg,
                set_config=lambda _k, _v: None,
                profile_name_provider=lambda: "test",
                emit_finding=lambda p: (emitted_payloads.append(dict(p)) or (emit_outcomes.pop(0) if emit_outcomes else 0)),
                emit_resolve=lambda p: (resolve_payloads.append(dict(p)) or 1),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: (
                    list(mail_list_ref[0]),
                    "imap",
                    None,
                    set(),
                    {
                        "gmail": MailAccountSnapshot(
                            account_label="gmail",
                            backend="imap",
                            folder="INBOX",
                            complete=True,
                            authoritative_unseen_ids=frozenset(m.msg_id for m in mail_list_ref[0]),
                            uidvalidity="77",
                        )
                    },
                ),
                calendar_reader=lambda _c, **_kw: ([], "ics", None),
                now_provider=lambda: clock[0],
                ack_required=True,
            )

        mail_box = [[m1]]
        s1 = _CS(data_dir=db_dir)
        try:
            c1 = _make_ctrl(s1, mail_box)
            c1.run_scan(force=True)
            self.assertEqual(len(emitted_payloads), 1)
        finally:
            s1.close()

        # 2. Process restart + backoff elapsed -> Retry attempt finds 0 subscribers -> reverts to pending!
        clock[0] = clock[0] + timedelta(minutes=10)
        s2 = _CS(data_dir=db_dir)
        try:
            c2 = _make_ctrl(s2, mail_box)
            c2.run_scan(force=True)
            self.assertEqual(len(emitted_payloads), 2)
            row = s2.list_findings(limit=5)[0]
            self.assertEqual(row["delivery_state"], "pending")
            self.assertEqual(int(row["emitted"]), 0)
        finally:
            s2.close()

        # 3. Process restart -> User reads mail -> Scan 3 MUST still auto-resolve and enqueue/emit resolve!
        clock[0] = clock[0] + timedelta(minutes=5)
        mail_box[0] = []
        s3 = _CS(data_dir=db_dir)
        try:
            c3 = _make_ctrl(s3, mail_box)
            c3.run_scan(force=True)
            self.assertEqual(len(resolve_payloads), 1, "Lost ACK + failed retry caused permanent resolve loss (A01)")
            self.assertEqual(resolve_payloads[0]["fingerprints"], [emitted_payloads[0]["fingerprint"]])
            row_after = s3.list_findings(limit=5)[0]
            self.assertIsNotNone(row_after["resolved_at"])
        finally:
            s3.close()

        # 4. Same invariant for source_health alerts: emit (ACK lost) -> failed retry -> restart -> source recovers -> resolve emitted!
        h_dir = self.tmp / "a01_health_db"
        h_cfg = load_comms_config({
            "mode": "active",
            "degraded_alert_threshold": 1,
            "mail": {"enabled": True, "backend": "imap", "account": "gmail"},
            "calendar": {"enabled": False},
        })
        h_emit_outcomes = [1, 0]
        h_emitted: list[dict] = []
        h_resolves: list[dict] = []
        h_err = ["IMAP connection reset"]
        h_clock = [datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)]

        def _make_h_ctrl(st: CommsStore):
            return CommsController(
                store=st,
                get_config=lambda: h_cfg,
                set_config=lambda _k, _v: None,
                profile_name_provider=lambda: "test",
                emit_finding=lambda p: (h_emitted.append(dict(p)) or (h_emit_outcomes.pop(0) if h_emit_outcomes else 0)),
                emit_resolve=lambda p: (h_resolves.append(dict(p)) or 1),
                has_proactive_core=lambda: True,
                mail_reader=lambda _c, **_kw: ([], "imap", h_err[0], set(), {}),
                calendar_reader=lambda _c, **_kw: ([], "disabled", None),
                now_provider=lambda: h_clock[0],
                ack_required=True,
            )

        hs1 = _CS(data_dir=h_dir)
        try:
            _make_h_ctrl(hs1).run_scan(force=True)
            self.assertEqual(len(h_emitted), 1)
        finally:
            hs1.close()

        h_clock[0] = h_clock[0] + timedelta(minutes=10)
        hs2 = _CS(data_dir=h_dir)
        try:
            _make_h_ctrl(hs2).run_scan(force=True)
            self.assertEqual(len(h_emitted), 2)
        finally:
            hs2.close()

        h_clock[0] = h_clock[0] + timedelta(minutes=5)
        h_err[0] = None
        hs3 = _CS(data_dir=h_dir)
        try:
            _make_h_ctrl(hs3).run_scan(force=True)
            self.assertEqual(len(h_resolves), 1, "Source-health alert lost resolve capability after failed retry (A01)")
            self.assertEqual(h_resolves[0]["fingerprints"], [h_emitted[0]["fingerprint"]])
        finally:
            hs3.close()

    # ── A02: Stale/out-of-order ACKs must never revive completed resolves or clobber newer attempts ──

    def test_a02_stale_acks_never_revive_completed_resolves_or_clobber_newer_attempts(self) -> None:
        from hermes_lookout_comms_pkg.store import CommsStore as _CS

        db_dir = self.tmp / "a02_db"
        t0 = int(self.now.timestamp())
        s1 = _CS(data_dir=db_dir)
        try:
            # Resolve sequence: Attempt A -> timeout -> Attempt B -> positive ACK B -> late negative ACK A
            s1.enqueue_pending_resolves(["fp-res-a02"], reason="read_or_past", now_ts=t0)
            s1.begin_pending_resolves_delivery(["fp-res-a02"], delivery_id="deliv-A", now_ts=t0)
            s1.begin_pending_resolves_delivery(["fp-res-a02"], delivery_id="deliv-B", now_ts=t0 + 120)
            done = s1.apply_resolve_ack(["fp-res-a02"], status="resolved", delivery_id="deliv-B", now_ts=t0 + 125)
            self.assertEqual(done, 1)
            self.assertEqual(s1.list_pending_resolves(now_ts=t0 + 130, include_not_due=True), [])

            # Late negative ACK from attempt A arrives AFTER positive ACK B -> MUST NOT revive queue entry!
            revived = s1.apply_resolve_ack(["fp-res-a02"], status="deferred_off", delivery_id="deliv-A", now_ts=t0 + 140)
            self.assertEqual(revived, 0, "Late negative resolve ACK A revived completed resolve (A02)")
            self.assertEqual(s1.list_pending_resolves(now_ts=t0 + 1000, include_not_due=True), [])

            # Duplicate positive ACK and late negative ACK without delivery_id also stay permanently completed
            self.assertEqual(s1.apply_resolve_ack(["fp-res-a02"], status="error", delivery_id="", now_ts=t0 + 150), 0)
            self.assertEqual(s1.apply_resolve_ack(["fp-res-a02"], status="resolved", delivery_id="deliv-A", now_ts=t0 + 155), 0)

            # Finding sequence: Attempt A -> Attempt B -> late negative A ignored; terminal_declined stays final
            fid, _, _ = s1.upsert_for_delivery(
                fingerprint="fp-find-a02",
                source="mail",
                title="Important Mail: Contract",
                reason="Unread.",
                suggested_action="Review.",
                emitted=False,
                now_ts=t0,
                delivery_state="pending",
            )
            assert fid is not None
            self.assertTrue(s1.begin_finding_delivery(fid, delivery_id="f-A", now_ts=t0))
            self.assertTrue(s1.begin_finding_delivery(fid, delivery_id="f-B", now_ts=t0 + 120))
            self.assertEqual(s1.apply_finding_ack("fp-find-a02", status="deferred_off", delivery_id="f-A", now_ts=t0 + 125), "stale_ignored")
            self.assertEqual(s1.apply_finding_ack("fp-find-a02", status="filtered_declined", delivery_id="f-B", now_ts=t0 + 130), "terminal_declined")
            # Late positive ACK from attempt A MUST NOT overwrite terminal_declined!
            self.assertEqual(s1.apply_finding_ack("fp-find-a02", status="persisted", delivery_id="f-A", now_ts=t0 + 135), "stale_ignored")
            row_f = [r for r in s1.list_findings(limit=10) if r["fingerprint"] == "fp-find-a02"][0]
            self.assertEqual(row_f["delivery_state"], "terminal_declined")
        finally:
            s1.close()

        # Persistence across restart: late negative resolve ACK A after restart STILL stays ignored!
        s2 = _CS(data_dir=db_dir)
        try:
            self.assertEqual(s2.apply_resolve_ack(["fp-res-a02"], status="stopped", delivery_id="deliv-A", now_ts=t0 + 500), 0)
            self.assertEqual(s2.list_pending_resolves(now_ts=t0 + 9999, include_not_due=True), [])
        finally:
            s2.close()

    # ── A05: Reversed-order OTP codes redacted across VIP, Watch, Incident & mail_calendar ──

    def test_vip_watch_otp_reversed_word_order_redacted(self) -> None:
        ev = CalendarEvent(
            event_id="ev-auth",
            title="Account Review",
            start=self.now + timedelta(hours=2),
            end=self.now + timedelta(hours=3),
            all_day=False,
            location="",
            source_backend="ics",
        )
        mails = [
            MailEnvelope("u1", "vip@bank.example", "123456 is your verification code", self.now, True, "imap", "gmail"),
            MailEnvelope("u2", "alerts@portal.example", "654321 ist Ihr Anmeldecode", self.now, True, "imap", "gmail"),
            MailEnvelope("u3", "sec@corp.example", "Security alert: Your OTP is 789012", self.now, True, "imap", "gmail"),
            MailEnvelope("u4", "boss@corp.example", "Account Review verschoben — 445566 ist Ihr Bestätigungscode", self.now, True, "imap", "gmail"),
            MailEnvelope("u5", "shop@store.example", "Rechnung #1042 bitte prüfen", self.now, True, "imap", "gmail"),
        ]
        findings, _stats = analyze_comms_with_stats(
            mails=mails,
            events=[ev],
            vip_senders=("vip@bank.example",),
            watch_items=({"id": 1, "pattern": "alerts@portal.example", "label": "Portal"},),
            now_dt=self.now,
        )
        by_src_key = {f.source_key: f for f in findings}
        for key, code in (
            ("gmail:u1", "123456"),
            ("gmail:u2", "654321"),
            ("gmail:u3", "789012"),
            ("gmail:u4", "445566"),
        ):
            self.assertIn(key, by_src_key, f"Expected promoted finding for {key} (A05)")
            f = by_src_key[key]
            self.assertTrue(f.sensitive, f"Finding {key} was NOT marked sensitive (A05)")
            payload = f.to_event_payload()
            for field_name in ("title", "reason", "suggested_action", "match_text"):
                self.assertNotIn(code, str(payload.get(field_name) or ""), f"Raw code {code} leaked in {field_name} for {key} (A05)")

        # Non-sensitive invoice control remains unredacted
        self.assertIn("gmail:u5", by_src_key)
        self.assertFalse(by_src_key["gmail:u5"].sensitive)
        self.assertIn("1042", by_src_key["gmail:u5"].to_event_payload()["title"])

    # ── A06: Standalone source-health alert must NOT be marked acked; delivers when Core enables later ──

    def test_a06_standalone_health_alert_delivers_when_core_later_enabled(self) -> None:
        clock = [datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)]
        cfg = load_comms_config({
            "mode": "active",
            "degraded_alert_threshold": 1,
            "mail": {"enabled": True, "backend": "imap", "account": "gmail"},
            "calendar": {"enabled": False},
        })
        core_online = [False]
        emitted: list[dict] = []

        ctrl = CommsController(
            store=self.store,
            get_config=lambda: cfg,
            set_config=lambda _k, _v: None,
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (emitted.append(dict(p)) or 1) if core_online[0] else 0,
            has_proactive_core=lambda: core_online[0],
            mail_reader=lambda _c, **_kw: ([], "imap", "IMAP connection timed out", set(), {}),
            calendar_reader=lambda _c, **_kw: ([], "disabled", None),
            now_provider=lambda: clock[0],
            ack_required=True,
        )
        # 1. Standalone (Core off/unloaded) hits failure threshold
        ctrl.run_scan(force=True)
        self.assertEqual(emitted, [])
        rows = self.store.list_findings(limit=5)
        self.assertEqual(len(rows), 1)
        self.assertNotEqual(rows[0]["delivery_state"], "acked", "Standalone health alert wrongly marked acked (A06)")
        self.assertEqual(int(rows[0]["emitted"]), 0)

        # 2. Core is enabled later while degradation persists -> MUST deliver alert to Core!
        core_online[0] = True
        clock[0] = clock[0] + timedelta(minutes=10)
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 1, "Standalone health alert never reached Core after Core enabled (A06)")
        self.assertEqual(emitted[0]["source"], "source_health")

    # ── A07: Missing untagged IMAP SEARCH response ('OK', [None]) must be incomplete ──

    def test_imap_missing_search_response_is_incomplete(self) -> None:
        cfg = MailConfig(enabled=True, backend="imap", account="gmail", folder="INBOX")
        env = {"LOOKOUT_IMAP_HOST": "imap.example", "LOOKOUT_IMAP_USER": "u@example", "LOOKOUT_IMAP_PASSWORD": "secret"}

        class _FakeImapSearch:
            search_resp = ("OK", [None])

            def __init__(self, *_a, **_kw):
                self.untagged_responses = {"UIDVALIDITY": [b"77"]}

            def login(self, _u, _p):
                return ("OK", [b"Logged in"])

            def select(self, _f, readonly=True):
                return ("OK", [b"1"])

            def uid(self, cmd, *_args):
                if cmd.lower() == "search":
                    return self.search_resp
                return ("NO", [])

            def logout(self):
                return ("BYE", [])

        with mock.patch("imaplib.IMAP4_SSL", _FakeImapSearch):
            # 1. ('OK', [None]) -> missing untagged SEARCH response MUST be incomplete & non-authoritative!
            _FakeImapSearch.search_resp = ("OK", [None])
            envs, err, truncated, auth_ids, epoch = _read_mail_imap_snapshot_epoch(cfg, env=env, now_dt=self.now)
            self.assertEqual(envs, [])
            self.assertIsNotNone(err, "('OK', [None]) was silently accepted as clean empty inbox (A07)")
            self.assertTrue(truncated)
            self.assertIsNone(auth_ids)
            self.assertIsNone(epoch)

            # Warmup path must also treat ('OK', [None]) as error, not empty mailbox!
            w_hdrs, w_backend, w_err = read_recent_headers_for_warmup(cfg, env=env, now_dt=self.now)
            self.assertEqual(w_hdrs, [])
            self.assertEqual(w_backend, "imap")
            self.assertIsNotNone(w_err, "Warmup treated ('OK', [None]) as clean empty mailbox (A07)")

            # 2. ('OK', [b""]) -> confirmed empty UNSEEN set remains authoritative!
            _FakeImapSearch.search_resp = ("OK", [b""])
            envs_ok, err_ok, trunc_ok, auth_ok, epoch_ok = _read_mail_imap_snapshot_epoch(cfg, env=env, now_dt=self.now)
            self.assertEqual(envs_ok, [])
            self.assertIsNone(err_ok)
            self.assertFalse(trunc_ok)
            self.assertEqual(auth_ok, frozenset())
            self.assertEqual(epoch_ok, "77")

    # ── A10: Unacknowledged resolves must NOT be silently deleted after 14 days ──

    def test_a10_unacked_resolves_not_silently_dropped_after_14_days(self) -> None:
        t0 = int(self.now.timestamp())
        self.store.enqueue_pending_resolves(["fp-old-resolve"], reason="read_or_past", now_ts=t0)
        # Advance 20 days and 45 days without ACK -> must still exist (with slowed backoff), NEVER silently deleted!
        day20 = t0 + 20 * 86400
        due_20 = self.store.list_pending_resolves(now_ts=day20)
        self.assertEqual([r["fingerprint"] for r in due_20], ["fp-old-resolve"], "Unacked resolve deleted after 14 days (A10)")
        self.store.begin_pending_resolves_delivery(["fp-old-resolve"], delivery_id="d20", now_ts=day20)
        self.store.revert_pending_resolves_to_pending(["fp-old-resolve"], delivery_id="d20")

        day45 = t0 + 45 * 86400
        due_45 = self.store.list_pending_resolves(now_ts=day45)
        self.assertEqual([r["fingerprint"] for r in due_45], ["fp-old-resolve"], "Unacked resolve dropped at 45 days (A10)")
        self.assertGreaterEqual(self.store.count_pending_resolves(), 1)

    # ── A11 & A12: Missing UIDVALIDITY causes no duplicate findings; ambiguous legacy rows never hijack ──

    def test_a11_a12_missing_uidvalidity_no_duplicates_and_ambiguous_legacy_no_hijack(self) -> None:
        cfg = load_comms_config({"mode": "active", "mail": {"enabled": True, "backend": "imap", "account": "gmail"}})
        emitted: list[dict] = []
        scan_state: list[tuple[list[MailEnvelope], Optional[str], frozenset[str]]] = []

        ctrl = CommsController(
            store=self.store,
            get_config=lambda: cfg,
            set_config=lambda _k, _v: None,
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (emitted.append(dict(p)) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: (
                list(scan_state[0][0]),
                "imap",
                None,
                set(),
                {
                    "gmail": MailAccountSnapshot(
                        account_label="gmail",
                        backend="imap",
                        folder="INBOX",
                        complete=True,
                        authoritative_unseen_ids=scan_state[0][2],
                        uidvalidity=scan_state[0][1],
                    )
                },
            ),
            calendar_reader=lambda _c, **_kw: ([], "ics", None),
            now_provider=lambda: self.now,
            ack_required=False,
        )

        # A11: Scan 1 (UIDVALIDITY 77, UID 42) -> Scan 2 (missing UIDVALIDITY, same unread UID 42) -> Scan 3 (77:42)
        m_ep77 = MailEnvelope("77:42", "boss@example.org", "Dringend: Vertrag prüfen", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        m_no_ep = MailEnvelope("42", "boss@example.org", "Dringend: Vertrag prüfen", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        scan_state.append(([m_ep77], "77", frozenset({"77:42"})))
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(self.store.count_findings(), 1)

        scan_state[0] = ([m_no_ep], None, frozenset({"42"}))
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 1, "Missing UIDVALIDITY emitted duplicate finding for same UID 42 (A11)")
        self.assertEqual(self.store.count_findings(), 1, "Missing UIDVALIDITY inserted duplicate DB row (A11)")

        scan_state[0] = ([m_ep77], "77", frozenset({"77:42"}))
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(self.store.count_findings(), 1)

        # True UIDVALIDITY epoch change (88:42) MUST still be treated as a separate message!
        m_ep88 = MailEnvelope("88:42", "boss@example.org", "Dringend: Vertrag prüfen", self.now - timedelta(minutes=10), True, "imap", "gmail", "INBOX")
        scan_state[0] = ([m_ep88], "88", frozenset({"88:42"}))
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 2, "Genuine UIDVALIDITY epoch change 77->88 was wrongly merged (A11)")

        # A12: Legacy DB row with accountless fingerprint & empty source_key MUST NOT be hijacked by another account/sender!
        from hermes_lookout_comms_pkg.analyzer import _sha as _a_sha

        leg_dir = self.tmp / "a12_legacy"
        leg_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(leg_dir / "comms.db"))
        conn.execute(
            """
            CREATE TABLE findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                reason TEXT NOT NULL,
                suggested_action TEXT NOT NULL,
                emitted INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
            """
        )
        old_fp = _a_sha("mail:imap:42")
        conn.execute(
            """
            INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at)
            VALUES (?, 'mail', 'Important Mail: Original Private Invoice',
                    'Unread email from Alice <alice@personal.example> (via imap, left unread).',
                    'Review.', 1, ?)
            """,
            (old_fp, self.now_ts - 3600),
        )
        conn.commit()
        conn.close()

        leg_store = CommsStore(data_dir=leg_dir)
        try:
            # Different account ('work') + different sender/subject with same local UID '42'
            rid, is_new, _existing = leg_store.upsert_for_delivery(
                fingerprint=_a_sha("mail:imap:work:42"),
                source="mail",
                title="Important Mail: Work Server Outage",
                reason="Unread email from Ops <ops@work.example> (via imap/work, left unread).",
                suggested_action="Review.",
                emitted=False,
                source_key="work:42",
                source_backend="imap",
                source_account="work",
                source_folder="INBOX",
                now_ts=self.now_ts,
                legacy_fingerprints=(old_fp,),
            )
            self.assertTrue(is_new, "Unrelated work account UID 42 hijacked old accountless finding (A12)")
            self.assertIsNotNone(rid)
            old_row = [r for r in leg_store.list_findings(limit=10) if r["fingerprint"] == old_fp][0]
            self.assertEqual(old_row["source_key"], "", "Legacy row source_key was corrupted by unrelated account (A12)")
        finally:
            leg_store.close()

    # ── A13 & A14: Fractional-hour intervals (1.5h / 2.5h) run on exact cadence without busy-loop ──

    def test_a13_a14_fractional_hour_intervals_and_min_idle_documentation(self) -> None:
        from hermes_lookout_comms_pkg import _PeriodicCadenceGate, _run_periodic_poller_loop

        now_mono = [1000.0]
        cfg_box = [load_comms_config({"mode": "active", "interval_hours": 1.5})]
        runs: list[float] = []

        gate = _PeriodicCadenceGate(
            get_config=lambda: cfg_box[0],
            run_scan=lambda _r=None: runs.append(now_mono[0]),
            monotonic=lambda: now_mono[0],
        )

        # 1.5h = 5400s: at 3600s not due yet; at 5400s poller MUST fire (not delayed to 7200s!)
        now_mono[0] = 1000.0 + 3600.0
        action_1h, wait_1h = gate.poll_wait_hint(idle_poll_seconds=60.0)
        self.assertEqual(action_1h, "sleep", "1.5h interval deferred to hourly idle_task instead of exact cadence (A14)")
        self.assertAlmostEqual(wait_1h, 1800.0, delta=2.0)

        now_mono[0] = 1000.0 + 5400.0
        action_90m, _ = gate.poll_wait_hint(idle_poll_seconds=60.0)
        self.assertEqual(action_90m, "run")
        gate.maybe_run(source="poller")
        self.assertEqual(len(runs), 1)
        # Concurrent idle_task tick immediately after poller run MUST NOT duplicate scan!
        gate.maybe_run(source="idle_task")
        self.assertEqual(len(runs), 1)

        # Whole-hour intervals (1.0h, 6.0h) still defer to native idle_task so min_idle_hours is honored!
        for whole_h in (1.0, 6.0):
            cfg_box[0] = load_comms_config({"mode": "active", "interval_hours": whole_h})
            now_mono[0] += whole_h * 3600.0 + 10.0
            act, _ = gate.poll_wait_hint(idle_poll_seconds=60.0)
            self.assertEqual(act, "defer_idle", f"Whole-hour interval {whole_h}h should use native idle_task (A13/A14)")

        # Sub-hour (0.25h, 0.5h) and fractional-hour (2.5h) all run accurately via poller loop with zero busy-loop!
        for frac_h in (0.25, 0.5, 2.5):
            cfg_box[0] = load_comms_config({"mode": "active", "interval_hours": frac_h})
            now_mono[0] += frac_h * 3600.0 + 5.0
            act, _ = gate.poll_wait_hint(idle_poll_seconds=60.0)
            self.assertEqual(act, "run", f"Interval {frac_h}h should be runnable by poller (A14)")
            before = len(runs)
            gate.maybe_run(source="poller")
            self.assertEqual(len(runs), before + 1)

        # Off -> Active live transition inside real poller loop without busy-looping
        cfg_box[0] = load_comms_config({"mode": "off", "interval_hours": 1.5})
        waits: list[float] = []
        stopped = [False]

        class _FakeEv:
            def is_set(self) -> bool:
                return stopped[0]

            def wait(self, timeout: float = 0.0) -> bool:
                waits.append(float(timeout))
                now_mono[0] += float(timeout)
                if len(waits) == 1:
                    cfg_box[0] = load_comms_config({"mode": "active", "interval_hours": 1.5})
                    now_mono[0] += 5400.0
                elif len(waits) >= 3:
                    stopped[0] = True
                return stopped[0]

        before_loop = len(runs)
        _run_periodic_poller_loop(gate, _FakeEv(), max_sleep_seconds=300.0, idle_poll_seconds=60.0)
        self.assertEqual(len(runs), before_loop + 1)
        self.assertTrue(all(w >= 1.0 for w in waits))

    # ── A15 & A16: Consistent secret-scope fail-closed + redacted warmup/calendar/health/tool errors ──

    def test_a15_a16_consistent_secret_scope_and_redacted_warmup_calendar_tool_errors(self) -> None:
        # A15: run_idle_tick() and _handle_warmup() MUST enforce secret scope consistently with run_scan()
        imap_cfg = load_comms_config({
            "mode": "active",
            "mail": {"enabled": True, "backend": "imap", "account": "gmail"},
            "calendar": {"enabled": False},
        })
        ctrl_scope = CommsController(
            store=self.store,
            get_config=lambda: imap_cfg,
            set_config=lambda _k, _v: None,
            profile_name_provider=lambda: "test",
            now_provider=lambda: self.now,
        )
        orig_import = __import__

        def _block_secret_scope(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "agent.secret_scope" or name.startswith("agent.secret_scope."):
                raise ImportError("simulated missing agent.secret_scope")
            return orig_import(name, globals, locals, fromlist, level)

        with mock.patch("builtins.__import__", side_effect=_block_secret_scope):
            with mock.patch.dict(sys.modules, {"agent.secret_scope": None}):
                with self.assertRaises(RuntimeError):
                    ctrl_scope.run_scan(force=True)
                with self.assertRaises(RuntimeError):
                    ctrl_scope.run_idle_tick()
                with self.assertRaises(RuntimeError):
                    ctrl_scope.handle_slash("warmup")

                # backend='auto' also probes IMAP/ICS profile secrets and MUST fail closed without secret_scope!
                auto_cfg = load_comms_config({
                    "mode": "active",
                    "mail": {"enabled": True, "backend": "auto"},
                    "calendar": {"enabled": True, "backend": "auto"},
                })
                ctrl_auto = CommsController(
                    store=self.store,
                    get_config=lambda: auto_cfg,
                    set_config=lambda _k, _v: None,
                    profile_name_provider=lambda: "test",
                    now_provider=lambda: self.now,
                )
                with self.assertRaises(RuntimeError):
                    ctrl_auto.run_scan(force=True)
                with self.assertRaises(RuntimeError):
                    ctrl_auto.run_idle_tick()
                with self.assertRaises(RuntimeError):
                    ctrl_auto.handle_slash("warmup")

        # A16: Fake credentials/tokens/ICS URLs MUST be redacted across warmup, OAuth, ICS fetch, health & tool outputs
        fake_pass = "SUPER_SECRET_IMAP_PASS_999"
        fake_tok = "ya29.FAKE_OAUTH_BEARER_TOKEN_XYZ"
        fake_ics_url = "https://cal.example.org/private/SECRET_ICS_TOKEN_888/basic.ics"

        # 1. Warmup IMAP error redaction
        class _FailImapWarmup:
            def __init__(self, *_a, **_kw):
                pass

            def login(self, _u, _p):
                raise RuntimeError(f"LOGIN failed password={fake_pass} Bearer {fake_tok}")

            def logout(self):
                return ("BYE", [])

        with mock.patch("imaplib.IMAP4_SSL", _FailImapWarmup):
            _h, _b, w_err = read_recent_headers_for_warmup(
                MailConfig(enabled=True, backend="imap"),
                env={"LOOKOUT_IMAP_HOST": "imap.example", "LOOKOUT_IMAP_USER": "u@example", "LOOKOUT_IMAP_PASSWORD": fake_pass},
                now_dt=self.now,
            )
            self.assertIsNotNone(w_err)
            self.assertNotIn(fake_pass, w_err or "", "Warmup IMAP error leaked password (A16)")
            self.assertNotIn(fake_tok, w_err or "", "Warmup IMAP error leaked Bearer token (A16)")

        # 2. Google Calendar OAuth error redaction
        def _fail_oauth(*_a, **_kw):
            raise RuntimeError(f"HTTP error Authorization: Bearer {fake_tok} client_secret=TOPSECRET_CS")

        _evs, o_err = read_calendar_google_oauth(
            CalendarConfig(enabled=True, backend="google_oauth"),
            now_dt=self.now,
            request_fn=_fail_oauth,
        )
        self.assertIsNotNone(o_err)
        self.assertNotIn(fake_tok, o_err or "", "OAuth error leaked token (A16)")
        self.assertNotIn("TOPSECRET_CS", o_err or "", "OAuth error leaked client_secret (A16)")

        # 3. ICS URL fetch error redaction (secret ICS URL must never appear in error!)
        with mock.patch(
            "hermes_lookout_comms_pkg.calendar_reader._fetch_ics_https_strict",
            side_effect=RuntimeError(f"HTTPError fetching {fake_ics_url} token=LEAKME"),
        ):
            _ievs, i_err = read_calendar_ics(
                CalendarConfig(enabled=True, backend="ics", ics_paths=(), ics_url_env="HERMES_TEST_ICS_URL"),
                env={"HERMES_TEST_ICS_URL": fake_ics_url},
                now_dt=self.now,
            )
            self.assertIsNotNone(i_err)
            self.assertNotIn("SECRET_ICS_TOKEN_888", i_err or "", "ICS fetch error leaked secret ICS URL (A16)")
            self.assertNotIn("LEAKME", i_err or "")

        # 4. Source-health alert, event payload, and comms_rules tool output redact raw credentials!
        emitted_h: list[dict] = []
        ctrl_a16 = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config({
                "mode": "active",
                "degraded_alert_threshold": 1,
                "mail": {"enabled": True, "backend": "imap"},
                "calendar": {"enabled": False},
            }),
            set_config=lambda _k, _v: None,
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (emitted_h.append(dict(p)) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: ([], "imap", f"Auth failed password={fake_pass} Bearer {fake_tok}", set(), {}),
            calendar_reader=lambda _c, **_kw: ([], "disabled", None),
            warmup_reader=lambda _c, **_kw: ([], "imap", f"LOGIN rejected password={fake_pass}"),
            calendar_lister=lambda _c, **_kw: ([], f"OAuth error Bearer {fake_tok}"),
            now_provider=lambda: self.now,
            ack_required=False,
        )
        scan_res = ctrl_a16.run_scan(force=True)
        for text_blob in (
            " ".join(scan_res.errors),
            json.dumps(emitted_h),
            ctrl_a16.handle_slash("health"),
            ctrl_a16.handle_slash("warmup"),
            ctrl_a16.handle_slash("calendar discover"),
            build_comms_rules_handler(ctrl_a16)({"action": "warmup"}),
            build_comms_rules_handler(ctrl_a16)({"action": "calendar_discover"}),
        ):
            self.assertNotIn(fake_pass, text_blob, "Fake password leaked in Comms error surface (A16)")
            self.assertNotIn(fake_tok, text_blob, "Fake Bearer token leaked in Comms error surface (A16)")

    # ── A17 & A18: Unsupported RRULE surfaces incomplete-coverage warning; honest delivery UI ──

    def test_a17_a18_unsupported_rrule_incomplete_warning_and_honest_delivery_ui(self) -> None:
        # A17: Past DTSTART with unsupported MONTHLY;BYMONTHDAY=15;BYDAY=MO must NOT vanish silently!
        ics_path = self.tmp / "a17_unsup.ics"
        ics_path.write_text(
            "\r\n".join([
                "BEGIN:VCALENDAR",
                "VERSION:2.0",
                "BEGIN:VEVENT",
                "UID:past-unsup",
                "SUMMARY:Special Tax Audit",
                "DTSTART:20250115T090000Z",
                "DTEND:20250115T100000Z",
                "RRULE:FREQ=MONTHLY;BYMONTHDAY=15;BYDAY=MO",
                "END:VEVENT",
                "BEGIN:VEVENT",
                "UID:valid-ok",
                "SUMMARY:Team Sync",
                "DTSTART:20261214T140000Z",
                "DTEND:20261214T150000Z",
                "END:VEVENT",
                "END:VCALENDAR",
            ]),
            encoding="utf-8",
        )
        evs, err = read_calendar_ics(
            CalendarConfig(enabled=True, backend="ics", ics_paths=(str(ics_path),), lookahead_hours=48),
            env={},
            now_dt=self.now,
        )
        # Valid event is preserved, no invented dates for unsupported rule, AND incomplete-coverage warning returned!
        self.assertEqual([e.title for e in evs], ["Team Sync"])
        self.assertIsNotNone(err, "Unsupported RRULE vanished silently with err=None (A17)")
        self.assertIn("incomplete", (err or "").lower())

        # A18: format_scan and format_inbox must distinguish dispatched/in_flight/pending/acked/standalone!
        cfg = load_comms_config({"mode": "active", "mail": {"enabled": True, "backend": "imap", "account": "gmail"}})
        m1 = MailEnvelope("77:91", "boss@example.org", "Bitte um Freigabe", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        ctrl = CommsController(
            store=self.store,
            get_config=lambda: cfg,
            set_config=lambda _k, _v: None,
            profile_name_provider=lambda: "test",
            emit_finding=lambda _p: 1,  # Scheduled async subscriber, no ACK yet!
            emit_resolve=lambda _p: 1,
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: ([m1], "imap", None, set(), {}),
            calendar_reader=lambda _c, **_kw: ([], "ics", None),
            now_provider=lambda: self.now,
            ack_required=True,
        )
        res = ctrl.run_scan(force=True)
        scan_text = ctrl.format_scan(res)
        self.assertNotIn("Emitted to `hermes-lookout`:", scan_text, "Unacked async emit labeled as confirmed emitted (A18)")
        self.assertIn("awaiting ack", scan_text.lower())

        inbox_text = ctrl.format_inbox()
        self.assertNotIn("(local/shadow only)", inbox_text, "in_flight finding labeled as local/shadow only (A18)")
        self.assertIn("in-flight", inbox_text.lower())

        # After positive ACK, inbox reflects confirmed delivery
        fp = self.store.list_findings(limit=5)[0]["fingerprint"]
        self.store.apply_finding_ack(fp, status="persisted", now_ts=self.now_ts)
        inbox_acked = ctrl.format_inbox()
        self.assertIn("sent to /lookout", inbox_acked.lower())

    # ── H11 residual: Blocked credential resolver returning after stop must never call imap_factory ──

    def test_h11_blocked_cred_resolver_returning_after_stop_never_calls_imap_factory(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        factory_calls: list[tuple[str, int]] = []

        def _slow_resolver(_cfg):
            entered.set()
            release.wait(timeout=5.0)
            return ImapCredentials(host="imap.example", port=993, user="u", password="p", source="env"), None

        def _counting_factory(host: str, port: int):
            factory_calls.append((host, port))
            raise AssertionError("imap_factory must never be called after stop() (H11 residual)")

        watcher = ImapIdleWatcher(
            get_mail_config=lambda: MailConfig(enabled=True, realtime_idle=True, backend="imap"),
            on_new_mail=lambda: None,
            cred_resolver=_slow_resolver,
            imap_factory=_counting_factory,
            initial_backoff_seconds=0.02,
        )
        watcher.start()
        self.assertTrue(entered.wait(timeout=3.0))
        t = watcher.stop(join_timeout=0.05)  # Stop while resolver is still blocked
        release.set()
        if t is not None:
            t.join(timeout=3.0)
        self.assertEqual(factory_calls, [], "imap_factory was invoked after stop() when blocked resolver returned (H11)")

    # ── F03: Ambiguous legacy rows (same subject+UID, no sender/ts/account) must NOT merge ──

    def test_f03_ambiguous_legacy_mails_never_merged_across_accounts_or_placeholders(self) -> None:
        from hermes_lookout_comms_pkg.analyzer import _sha as _a_sha

        leg_dir = self.tmp / "f03_legacy_db"
        leg_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(leg_dir / "comms.db"))
        try:
            conn.executescript(
                """
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    title TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    suggested_action TEXT NOT NULL,
                    emitted INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );
                """
            )
            fp_ambig = _a_sha("mail:imap:42")
            fp_resolved = _a_sha("mail:imap:43")
            fp_placeholder = _a_sha("mail:imap:44")
            fp_corrob = _a_sha("mail:imap:45")
            # 1. Ambiguous legacy row: subject 'Rechnung', NO extractable email, NO account, NO ts, NO source_key
            conn.execute(
                "INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at) "
                "VALUES (?, 'mail', 'Important Mail: Rechnung', 'Unread email from Billing Desk (via imap, left unread).', 'Review.', 1, ?)",
                (fp_ambig, self.now_ts - 7200),
            )
            # 2. Legacy row for UID 43 that will be marked resolved before new account arrives
            conn.execute(
                "INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at) "
                "VALUES (?, 'mail', 'Important Mail: Vertrag', 'Unread email from Alice <alice@example.org> (via imap, left unread).', 'Review.', 1, ?)",
                (fp_resolved, self.now_ts - 7200),
            )
            # 3. Generic sensitive placeholder title row
            conn.execute(
                "INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at) "
                "VALUES (?, 'mail', 'Sensitive email — view locally in /comms inbox', 'Unread email from Bank <bank@example.org> (via imap, left unread).', 'Review.', 1, ?)",
                (fp_placeholder, self.now_ts - 7200),
            )
            # 4. Unambiguous legacy row with positive sender-email corroboration (same sender + same non-placeholder subject)
            conn.execute(
                "INSERT INTO findings (fingerprint, source, title, reason, suggested_action, emitted, created_at) "
                "VALUES (?, 'mail', 'Important Mail: Projekt X Termin', 'Unread email from Bob <bob@client.example> (via imap, left unread).', 'Review.', 1, ?)",
                (fp_corrob, self.now_ts - 7200),
            )
            conn.commit()
        finally:
            conn.close()

        st = CommsStore(data_dir=leg_dir)
        try:
            # Mark legacy UID 43 resolved after schema migration
            r43 = [r for r in st.list_findings(limit=20) if r["fingerprint"] == fp_resolved][0]
            st.mark_resolved([int(r43["id"])], now_ts=self.now_ts - 3600)

            # Case 1 (exact F03 repro): Different account 'work' with local UID 42 and same subject 'Rechnung',
            # no positive identity proof -> MUST NOT merge; old row stays untouched and new mail is inserted!
            rid1, is_new1, _ = st.upsert_for_delivery(
                fingerprint=_a_sha("mail:imap:work:42"),
                source="mail",
                title="Important Mail: Rechnung",
                reason="Unread email from Vendor Accounting (via imap/work, left unread).",
                suggested_action="Review.",
                emitted=False,
                source_key="work:42",
                source_backend="imap",
                source_account="work",
                source_folder="INBOX",
                now_ts=self.now_ts,
                legacy_fingerprints=(fp_ambig,),
            )
            self.assertTrue(is_new1, "Ambiguous legacy row with same subject+UID wrongly absorbed new account mail (F03)")
            self.assertIsNotNone(rid1)
            old_ambig = [r for r in st.list_findings(limit=20) if r["fingerprint"] == fp_ambig][0]
            self.assertEqual(old_ambig["source_key"], "", "Ambiguous legacy row was mutated during backfill (F03)")

            # Case 2: Already-resolved accountless legacy row MUST NOT suppress new unread mail!
            rid2, is_new2, _ = st.upsert_for_delivery(
                fingerprint=_a_sha("mail:imap:work:43"),
                source="mail",
                title="Important Mail: Vertrag",
                reason="Unread email from Alice <alice@example.org> (via imap/work, left unread).",
                suggested_action="Review.",
                emitted=False,
                source_key="work:43",
                source_backend="imap",
                source_account="work",
                source_folder="INBOX",
                now_ts=self.now_ts,
                legacy_fingerprints=(fp_resolved,),
            )
            self.assertTrue(is_new2, "Already-resolved accountless legacy row suppressed new mail (F03)")

            # Case 3: Generic sensitive placeholder title MUST NOT merge independent sensitive mails!
            rid3, is_new3, _ = st.upsert_for_delivery(
                fingerprint=_a_sha("mail:imap:gmail:44"),
                source="mail",
                title="Sensitive email — view locally in /comms inbox",
                reason="Unread email from Bank <bank@example.org> (via imap/gmail, left unread).",
                suggested_action="Review.",
                emitted=False,
                source_key="gmail:44",
                source_backend="imap",
                source_account="gmail",
                source_folder="INBOX",
                sensitive=True,
                now_ts=self.now_ts,
                legacy_fingerprints=(fp_placeholder,),
            )
            self.assertTrue(is_new3, "Generic sensitive placeholder title merged independent legacy mail (F03)")

            # Case 4: Unambiguous legacy row (unresolved + matching non-placeholder subject + matching sender email)
            # STILL migrates and backfills cleanly while preserving legacy Core fingerprint!
            rid4, is_new4, ex4 = st.upsert_for_delivery(
                fingerprint=_a_sha("mail:imap:default:45"),
                source="mail",
                title="Important Mail: Projekt X Termin",
                reason="Unread email from Bob <bob@client.example> (via imap, left unread).",
                suggested_action="Review.",
                emitted=False,
                source_key="default:45",
                source_backend="imap",
                source_account="default",
                source_folder="INBOX",
                now_ts=self.now_ts,
                legacy_fingerprints=(fp_corrob,),
            )
            self.assertFalse(is_new4, "Unambiguous legacy migration with sender+subject proof broke (F03)")
            assert ex4 is not None
            self.assertEqual(ex4["fingerprint"], fp_corrob)
            self.assertEqual(ex4["source_key"], "default:45")
        finally:
            st.close()

    # ── F06: Stale positive & terminal ACKs across operations and restarts ──

    def test_f06_stale_positive_and_terminal_acks_across_operations_and_restarts(self) -> None:
        from hermes_lookout_comms_pkg.store import CommsStore as _CS

        db_dir = self.tmp / "f06_db"
        t0 = int(self.now.timestamp())
        s1 = _CS(data_dir=db_dir)
        try:
            # 1. Finding: Attempt A -> Attempt B -> persisted(B) -> late filtered_declined(A) MUST stay acked!
            fid1, _, _ = s1.upsert_for_delivery(
                fingerprint="fp-f06-find-1",
                source="mail",
                title="Important Mail: Budget Review",
                reason="Unread.",
                suggested_action="Review.",
                emitted=False,
                now_ts=t0,
                delivery_state="pending",
            )
            assert fid1 is not None
            self.assertTrue(s1.begin_finding_delivery(fid1, delivery_id="f-A", now_ts=t0))
            self.assertTrue(s1.begin_finding_delivery(fid1, delivery_id="f-B", now_ts=t0 + 120))
            self.assertEqual(s1.apply_finding_ack("fp-f06-find-1", status="persisted", delivery_id="f-B", now_ts=t0 + 125), "acked")
            # Late terminal decline from superseded Attempt A MUST NOT overwrite confirmed Attempt B!
            self.assertEqual(
                s1.apply_finding_ack("fp-f06-find-1", status="filtered_declined", delivery_id="f-A", now_ts=t0 + 130),
                "stale_ignored",
                "Late filtered_declined(A) overwrote confirmed persisted(B) (F06)",
            )
            row1 = [r for r in s1.list_findings(limit=10) if r["fingerprint"] == "fp-f06-find-1"][0]
            self.assertEqual(row1["delivery_state"], "acked")

            # 2. Finding: Attempt A -> Attempt B -> late filtered_declined(A) BEFORE B responds -> ignored!
            fid2, _, _ = s1.upsert_for_delivery(
                fingerprint="fp-f06-find-2",
                source="mail",
                title="Important Mail: Follow-up",
                reason="Unread.",
                suggested_action="Review.",
                emitted=False,
                now_ts=t0,
                delivery_state="pending",
            )
            assert fid2 is not None
            self.assertTrue(s1.begin_finding_delivery(fid2, delivery_id="f2-A", now_ts=t0))
            self.assertTrue(s1.begin_finding_delivery(fid2, delivery_id="f2-B", now_ts=t0 + 120))
            self.assertEqual(
                s1.apply_finding_ack("fp-f06-find-2", status="filtered_declined", delivery_id="f2-A", now_ts=t0 + 125),
                "stale_ignored",
            )
            # Delayed positive ACK from earlier retry of SAME operation when still in_flight IS accepted (lost-ACK resilience)
            self.assertEqual(
                s1.apply_finding_ack("fp-f06-find-2", status="persisted", delivery_id="f2-A", now_ts=t0 + 128),
                "acked",
            )
            # Foreign delivery_id is rejected
            self.assertEqual(
                s1.apply_finding_ack("fp-f06-find-2", status="persisted", delivery_id="f2-FOREIGN", now_ts=t0 + 129),
                "stale_ignored",
            )

            # 3. Resolve: Completed Op A (r-A) -> NEW independent Op B with SAME fingerprint (r-B)
            #    -> late positive ACK 'resolved'(r-A) MUST NOT close Op B!
            s1.enqueue_pending_resolves(["fp-f06-res"], reason="read_1", now_ts=t0)
            s1.begin_pending_resolves_delivery(["fp-f06-res"], delivery_id="r-A", now_ts=t0)
            self.assertEqual(s1.apply_resolve_ack(["fp-f06-res"], status="resolved", delivery_id="r-A", now_ts=t0 + 10), 1)

            # Independent new resolve operation B for same fingerprint (e.g. re-opened/re-resolved item)
            s1.enqueue_pending_resolves(["fp-f06-res"], reason="read_2", now_ts=t0 + 100)
            s1.begin_pending_resolves_delivery(["fp-f06-res"], delivery_id="r-B1", now_ts=t0 + 100)
            s1.begin_pending_resolves_delivery(["fp-f06-res"], delivery_id="r-B2", now_ts=t0 + 220)
        finally:
            s1.close()

        # 4. Restart between steps -> late positive ACK from completed Op A (r-A) MUST STILL be rejected!
        s2 = _CS(data_dir=db_dir)
        try:
            closed_by_stale = s2.apply_resolve_ack(["fp-f06-res"], status="resolved", delivery_id="r-A", now_ts=t0 + 230)
            self.assertEqual(closed_by_stale, 0, "Late positive ACK from old Resolve Op A closed new Op B (F06)")
            self.assertEqual(s2.count_pending_resolves(), 1)

            # Delayed positive ACK from retry 1 of THIS SAME Op B (r-B1) IS accepted!
            self.assertEqual(s2.apply_resolve_ack(["fp-f06-res"], status="resolved", delivery_id="r-B1", now_ts=t0 + 235), 1)
            self.assertEqual(s2.count_pending_resolves(), 0)
            # Duplicate ACK for r-B2 is safely idempotent (0)
            self.assertEqual(s2.apply_resolve_ack(["fp-f06-res"], status="resolved", delivery_id="r-B2", now_ts=t0 + 240), 0)
        finally:
            s2.close()

    # ── F07: UIDVALIDITY recognition for mail_calendar findings ──

    def test_f07_mail_calendar_uidvalidity_missing_and_epoch_change_safety(self) -> None:
        cfg = load_comms_config({
            "mode": "active",
            "mail": {"enabled": True, "backend": "imap", "account": "gmail"},
            "calendar": {"enabled": True, "backend": "ics"},
        })
        emitted: list[dict] = []
        resolves: list[dict] = []
        ev1 = CalendarEvent(
            event_id="ev-dentist",
            title="Dentist Appointment",
            start=self.now + timedelta(hours=5),
            end=self.now + timedelta(hours=6),
            all_day=False,
            location="Clinic",
            source_backend="ics",
        )
        ev2 = CalendarEvent(
            event_id="ev-dentist-2",
            title="Dentist Followup",
            start=self.now + timedelta(hours=8),
            end=self.now + timedelta(hours=9),
            all_day=False,
            location="Clinic",
            source_backend="ics",
        )
        scan_box: list[tuple] = []
        cal_box: list[list[CalendarEvent]] = [[ev1]]

        ctrl = CommsController(
            store=self.store,
            get_config=lambda: cfg,
            set_config=lambda _k, _v: None,
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (emitted.append(dict(p)) or 1),
            emit_resolve=lambda p: (resolves.append(dict(p)) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: scan_box[0],
            calendar_reader=lambda _c, **_kw: (list(cal_box[0]), "ics", None),
            now_provider=lambda: self.now,
            ack_required=False,
        )

        # 1. Scan 1: UIDVALIDITY 77, UID 42 + Event E1 -> 1 mail_calendar finding
        m_77 = MailEnvelope("77:42", "clinic@example.org", "Dentist Appointment rescheduled", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        scan_box.append(([m_77], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"77:42"}), uidvalidity="77")}))
        ctrl.run_scan(force=True)
        mc_rows = [r for r in self.store.list_findings(limit=20) if r["source"] == "mail_calendar"]
        self.assertEqual(len(mc_rows), 1)
        orig_fp = mc_rows[0]["fingerprint"]

        # 2. Scan 2: Missing UIDVALIDITY (bare UID 42) + same Event E1 -> MUST NOT create duplicate or false-resolve!
        m_bare = MailEnvelope("42", "clinic@example.org", "Dentist Appointment rescheduled", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        scan_box[0] = ([m_bare], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"42"}), uidvalidity=None)})
        ctrl.run_scan(force=True)
        mc_rows2 = [r for r in self.store.list_findings(limit=20) if r["source"] == "mail_calendar"]
        self.assertEqual(len(mc_rows2), 1, "Missing UIDVALIDITY created duplicate mail_calendar finding (F07)")
        self.assertEqual(resolves, [])

        # 3. Scan 3: UIDVALIDITY 77 returns with UID 42 + Event E1 -> still 1 finding!
        scan_box[0] = ([m_77], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"77:42"}), uidvalidity="77")})
        ctrl.run_scan(force=True)
        self.assertEqual(len([r for r in self.store.list_findings(limit=20) if r["source"] == "mail_calendar"]), 1)

        # 4. Different calendar event (E2) for same mail bare UID 42 MUST NOT merge with E1!
        m_bare_e2 = MailEnvelope("42", "clinic@example.org", "Dentist Followup rescheduled", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        cal_box[0] = [ev2]
        scan_box[0] = ([m_bare_e2], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"42"}), uidvalidity=None)})
        ctrl.run_scan(force=True)
        self.assertEqual(len([r for r in self.store.list_findings(limit=20) if r["source"] == "mail_calendar"]), 2, "Distinct calendar event wrongly merged (F07)")

        # 5. True epoch change (77 -> 88) for same Event E1 MUST create a separate finding!
        cal_box[0] = [ev1]
        m_88 = MailEnvelope("88:42", "clinic@example.org", "Dentist Appointment rescheduled", self.now - timedelta(minutes=10), True, "imap", "gmail", "INBOX")
        scan_box[0] = ([m_88], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset({"88:42"}), uidvalidity="88")})
        ctrl.run_scan(force=True)
        self.assertEqual(len([r for r in self.store.list_findings(limit=20) if r["source"] == "mail_calendar"]), 3, "True UIDVALIDITY epoch change 77->88 wrongly merged (F07)")

        # 6. Different account or folder or missing provenance MUST NEVER merge!
        rid_other_acct, is_new_acct, _ = self.store.upsert_for_delivery(
            fingerprint="fp-mc-work-42",
            source="mail_calendar",
            title="Mail ↔ Calendar Check: Dentist Appointment",
            reason=mc_rows[0]["reason"],
            suggested_action="Review.",
            emitted=False,
            source_key="work:42",
            expires_at=int(ev1.end.timestamp()),
            source_backend="imap",
            source_account="work",
            source_folder="INBOX",
            message_ts=int((self.now - timedelta(hours=1)).timestamp()),
            now_ts=self.now_ts,
        )
        self.assertTrue(is_new_acct)
        rid_other_folder, is_new_folder, _ = self.store.upsert_for_delivery(
            fingerprint="fp-mc-archive-42",
            source="mail_calendar",
            title="Mail ↔ Calendar Check: Dentist Appointment",
            reason=mc_rows[0]["reason"],
            suggested_action="Review.",
            emitted=False,
            source_key="gmail:42",
            expires_at=int(ev1.end.timestamp()),
            source_backend="imap",
            source_account="gmail",
            source_folder="Archive",
            message_ts=int((self.now - timedelta(hours=1)).timestamp()),
            now_ts=self.now_ts,
        )
        self.assertTrue(is_new_folder)
        rid_missing_prov, is_new_missing, _ = self.store.upsert_for_delivery(
            fingerprint="fp-mc-noprov-42",
            source="mail_calendar",
            title="Mail ↔ Calendar Check: Dentist Appointment",
            reason=mc_rows[0]["reason"],
            suggested_action="Review.",
            emitted=False,
            source_key="gmail:42",
            expires_at=int(ev1.end.timestamp()),
            source_backend="imap",
            source_account="",
            source_folder="",
            message_ts=int((self.now - timedelta(hours=1)).timestamp()),
            now_ts=self.now_ts,
        )
        self.assertTrue(is_new_missing)

        # 7. Reading mail 77:42 on Scan 4 cleanly auto-resolves the original finding with orig_fp!
        scan_box[0] = ([], "imap", None, set(), {"gmail": MailAccountSnapshot("gmail", "imap", "INBOX", True, frozenset(), uidvalidity="77")})
        ctrl.run_scan(force=True)
        self.assertTrue(any(orig_fp in ev["fingerprints"] for ev in resolves), "Original mail_calendar finding did not auto-resolve cleanly (F07)")

    # ── F04: Google Calendar OAuth uses ONLY public plugin_provider_requests & declared hosts ──

    def test_f04_google_oauth_host_isolation_origin_and_manifest_contract(self) -> None:
        import ast

        comms_root = Path(__file__).resolve().parents[1]
        # 1. AST audit across ALL Comms production files: ONLY official public hermes_cli.plugin_provider_requests
        hermes_cli_imports: set[str] = set()
        for py_file in sorted(comms_root.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "hermes_cli" or alias.name.startswith("hermes_cli."):
                            hermes_cli_imports.add(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "hermes_cli" or node.module.startswith("hermes_cli."):
                        hermes_cli_imports.add(node.module)
        self.assertEqual(
            hermes_cli_imports,
            {"hermes_cli.plugin_provider_requests"},
            f"Unexpected hermes_cli imports in Comms production code: {hermes_cli_imports} (F04)",
        )

        # 2. Verify plugin.yaml declares google-calendar OAuth with read-only scope & www.googleapis.com host
        manifest_text = (comms_root / "plugin.yaml").read_text(encoding="utf-8")
        self.assertIn("id: google-calendar", manifest_text)
        self.assertIn("https://www.googleapis.com/auth/calendar.readonly", manifest_text)
        self.assertIn("www.googleapis.com", manifest_text)

        # 3. Synthetic host boundary test mirroring hermes_cli.plugin_provider_requests.credentialed_provider_request
        from hermes_lookout_comms_pkg.calendar_reader import list_google_calendars

        recorded: list[tuple[str, str, str]] = []

        class _HostNotSignedIn(RuntimeError):
            pass

        def _host_cpr(provider: str, method: str, url: str, **_kw):
            recorded.append((provider, method, url))
            if provider != "google-calendar":
                raise PermissionError(f"undeclared provider {provider}")
            if not url.startswith("https://www.googleapis.com/"):
                raise PermissionError(f"origin outside allowlist: {url}")
            if method != "GET":
                raise PermissionError(f"non-GET refused: {method}")
            if "calendarList" in url:
                return types.SimpleNamespace(
                    status=200,
                    body=json.dumps({"items": [{"id": "primary", "summary": "Personal", "primary": True}]}).encode("utf-8"),
                )
            raise _HostNotSignedIn("not signed in")

        _HostNotSignedIn.__name__ = "ProviderNotSignedIn"
        fake_mod = types.ModuleType("hermes_cli.plugin_provider_requests")
        fake_mod.credentialed_provider_request = _host_cpr
        fake_mod.ProviderNotSignedIn = _HostNotSignedIn
        fake_pkg = types.ModuleType("hermes_cli")
        fake_pkg.plugin_provider_requests = fake_mod
        with mock.patch.dict(sys.modules, {"hermes_cli": fake_pkg, "hermes_cli.plugin_provider_requests": fake_mod}):
            cals, err_c = list_google_calendars(CalendarConfig(enabled=True, backend="google_oauth"), now_dt=self.now)
            self.assertIsNone(err_c)
            self.assertEqual(len(cals), 1)
            self.assertEqual(cals[0]["id"], "primary")
            evs, err_e = read_calendar_google_oauth(CalendarConfig(enabled=True, backend="google_oauth"), now_dt=self.now)
            self.assertEqual(evs, [])
            self.assertIn("hermes auth add hermes-lookout-comms:google-calendar", err_e or "")
        self.assertTrue(all(p == "google-calendar" and m == "GET" and u.startswith("https://www.googleapis.com/") for p, m, u in recorded))

    # ── Release Edge Case 2: Ambiguous mail_calendar events sharing identical title and end time ──

    def test_release_edge_mail_calendar_same_title_and_end_time_no_merge(self) -> None:
        cfg = load_comms_config({
            "mode": "active",
            "mail": {"enabled": True, "backend": "imap", "account": "gmail"},
            "calendar": {"enabled": True, "backend": "ics"},
        })
        ev_alpha = CalendarEvent(
            event_id="ev-alpha",
            title="Team Sync",
            start=self.now + timedelta(hours=2),
            end=self.now + timedelta(hours=3),
            location="",
            all_day=False,
            source_backend="ics",
        )
        # Distinct event with IDENTICAL title, IDENTICAL start, AND IDENTICAL end time (differs only by event_id)!
        ev_beta = CalendarEvent(
            event_id="ev-beta",
            title="Team Sync",
            start=self.now + timedelta(hours=2),
            end=self.now + timedelta(hours=3),
            location="",
            all_day=False,
            source_backend="ics",
        )
        mail_s1 = MailEnvelope("77:42", "boss@example.org", "Team Sync rescheduled", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        mail_s2_bare = MailEnvelope("42", "boss@example.org", "Team Sync rescheduled", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")

        state: dict[str, Any] = {"mails": [mail_s1], "events": [ev_alpha]}
        emitted: list[dict] = []
        ctrl = CommsController(
            store=self.store,
            get_config=lambda: cfg,
            set_config=lambda _k, _v: None,
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (emitted.append(dict(p)) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: (list(state["mails"]), "imap", None, set(), {"gmail:INBOX": "complete"}),
            calendar_reader=lambda _c, **_kw: (list(state["events"]), "ics", None),
            now_provider=lambda: self.now,
            ack_required=False,
        )

        # Scan 1: UIDVALIDITY=77, UID=42 correlates with ev-alpha.
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 1)
        fp_alpha = emitted[0]["fingerprint"]

        # Scan 2: Missing UIDVALIDITY (bare UID 42), calendar now has ev-beta (SAME title & SAME end time!).
        # Must NOT merge ev-beta into ev-alpha!
        state["mails"] = [mail_s2_bare]
        state["events"] = [ev_beta]
        ctrl.run_scan(force=True)
        self.assertEqual(
            len(emitted),
            2,
            "Distinct calendar event with identical title & end time was wrongly merged under missing UIDVALIDITY!",
        )
        self.assertNotEqual(emitted[1]["fingerprint"], fp_alpha)

        # Scan 3: Missing UIDVALIDITY (bare UID 42), calendar has ev-alpha again -> MUST match ev-alpha cleanly (no 3rd finding)!
        state["events"] = [ev_alpha]
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 2, "Known ev-alpha under bare UID should reuse its existing row without duplicating!")

        # Also test UID-less events with identical title & end time but different start times (reason differs):
        ev_uidless_a = CalendarEvent(
            event_id="",
            title="Board Review",
            start=self.now + timedelta(hours=4),
            end=self.now + timedelta(hours=6),
            location="",
            all_day=False,
            source_backend="ics",
        )
        ev_uidless_b = CalendarEvent(
            event_id="",
            title="Board Review",
            start=self.now + timedelta(hours=5),
            end=self.now + timedelta(hours=6),
            location="",
            all_day=False,
            source_backend="ics",
        )
        m_u1 = MailEnvelope("77:99", "lead@example.org", "Board Review rescheduled", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        m_u2 = MailEnvelope("99", "lead@example.org", "Board Review rescheduled", self.now - timedelta(hours=1), True, "imap", "gmail", "INBOX")
        state["mails"] = [m_u1]
        state["events"] = [ev_uidless_a]
        ctrl.run_scan(force=True)
        self.assertEqual(len(emitted), 3)
        state["mails"] = [m_u2]
        state["events"] = [ev_uidless_b]
        ctrl.run_scan(force=True)
        self.assertEqual(
            len(emitted),
            4,
            "UID-less calendar event with different start time was wrongly merged under missing UIDVALIDITY!",
        )


if __name__ == "__main__":
    unittest.main()
