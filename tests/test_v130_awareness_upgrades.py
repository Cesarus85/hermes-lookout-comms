"""Regression & feature tests for hermes-lookout-comms v1.3.0:
1. 0-token OTP / 2FA code suppression (while preserving genuine security incidents).
2. Stage 2 AI triage privacy gate (banking/PIN/password/medical headers stay local).
3. Batched Stage 2 AI header triage (1 LLM call per scan + partial/unparseable/fail-fast fallbacks).
4. 0-token Watch Items ("tell me when X arrives") across store, analyzer, slash, CLI & comms_rules tool.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from _loader import load_plugin_package

load_plugin_package()

from hermes_lookout_comms_pkg.analyzer import (  # noqa: E402
    analyze_comms_with_stats,
    is_otp_mail_subject,
    is_sensitive_mail_header,
)
from hermes_lookout_comms_pkg.commands import CommsController  # noqa: E402
from hermes_lookout_comms_pkg.config import load_comms_config  # noqa: E402
from hermes_lookout_comms_pkg.llm_triage import (  # noqa: E402
    parse_triage_batch_response,
    run_stage2_llm_triage,
)
from hermes_lookout_comms_pkg.mail_reader import MailEnvelope  # noqa: E402
from hermes_lookout_comms_pkg.store import CommsStore  # noqa: E402
from hermes_lookout_comms_pkg.tools import build_comms_rules_handler  # noqa: E402


class TestV130AwarenessUpgrades(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.store = CommsStore(data_dir=self.tmp / "comms")
        self.now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        self.now_ts = int(self.now.timestamp())

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ── 1. OTP / 2FA filter (0 tokens) ──

    def test_otp_filter_drops_routine_codes_and_preserves_security_incidents(self) -> None:
        otp_subjects = [
            "Your verification code is 482910",
            "482910 is your GitHub login code",
            "Ihr Bestätigungscode für die Anmeldung",
            "Sicherheitscode: 991234",
            "Ihre photoTAN Freigabe",
            "One-time password for Portal",
            "Sign-in code for WorkApp",
        ]
        for subj in otp_subjects:
            self.assertTrue(is_otp_mail_subject(subj), f"Expected OTP suppression for: {subj!r}")

        incident_subjects = [
            "Unusual sign-in activity detected on your account",
            "Verdächtige Anmeldung von unbekanntem Gerät",
            "[Wordfence Alert] Problems found on example.org",
            "Your password was changed",
            "Account locked due to suspicious login",
        ]
        for subj in incident_subjects:
            self.assertFalse(is_otp_mail_subject(subj), f"Must NOT suppress security incident: {subj!r}")

        mails = [
            MailEnvelope("otp1", "Auth <auth@service.example>", "Your verification code is 123456", self.now, True, "imap"),
            MailEnvelope("otp2", "Bank <service@bank.example>", "Ihr Bestätigungscode für die Anmeldung", self.now, True, "imap"),
            MailEnvelope("sec1", "Security <security@portal.example>", "Unusual sign-in activity detected", self.now, True, "imap"),
            MailEnvelope("hum1", "Alice <alice@example.org>", "Can you bring the ladder?", self.now, True, "imap"),
        ]
        findings, stats = analyze_comms_with_stats(mails=mails, events=[], now_dt=self.now)
        # M01 fix: genuine security incidents are promoted directly in Stage 1 (0 tokens, high priority)
        # so they are never silently lost when Stage 2 is off or when sent from no-reply addresses.
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].priority, "high")
        self.assertIn("Unusual sign-in activity detected", findings[0].title)
        self.assertEqual(stats.filtered_otp, 2)
        self.assertIn("2 otp/code", stats.format_summary())
        # Routine OTPs MUST NOT enter Stage 2 ambiguous_human_mails; ordinary human note DOES
        ambig_ids = {m.msg_id for m in stats.ambiguous_human_mails}
        self.assertNotIn("otp1", ambig_ids)
        self.assertNotIn("otp2", ambig_ids)
        self.assertNotIn("sec1", ambig_ids)
        self.assertIn("hum1", ambig_ids)

    # ── 2. Stage 2 Privacy Gate ──

    def test_privacy_gate_keeps_sensitive_headers_off_llm_and_toggles_cleanly(self) -> None:
        self.assertTrue(is_sensitive_mail_header("bank@example.de", "Ihr Kontoauszug Dezember"))
        self.assertTrue(is_sensitive_mail_header("clinic@example.de", "Laborbefund liegt vor"))
        self.assertTrue(is_sensitive_mail_header("ops@example.de", "Password reset for portal"))
        self.assertTrue(is_sensitive_mail_header("hr@example.de", "Gehaltsabrechnung 12/2026"))
        self.assertTrue(is_sensitive_mail_header("user@example.de", "Überweisung DE89 3704 0044 0532"))
        self.assertFalse(is_sensitive_mail_header("alice@example.de", "Can you pick up the parcel?"))

        mails = [
            MailEnvelope("sens1", "Bank <info@bank.example>", "Ihr Kontoauszug Dezember", self.now, True, "imap"),
            MailEnvelope("sens2", "Lab <lab@clinic.example>", "Ihr Laborbefund ist bereit", self.now, True, "imap"),
            MailEnvelope("norm1", "Alice <alice@example.org>", "Kannst du die Hecke schneiden?", self.now, True, "imap"),
        ]
        seen_subjects: list[str] = []

        def _single_llm(_sender: str, subject: str):
            seen_subjects.append(subject)
            return {"actionable": True, "priority": "normal", "reason": "Chore request", "suggested_action": "Reply"}

        # Privacy gate ON (default): sensitive headers NEVER reach the LLM and are NOT cached
        res_on = run_stage2_llm_triage(
            mails,
            store=self.store,
            llm_caller=_single_llm,
            privacy_gate=True,
            now_ts=self.now_ts,
        )
        self.assertEqual(res_on.skipped_privacy, 2)
        self.assertEqual(res_on.llm_calls, 1)
        self.assertEqual(seen_subjects, ["Kannst du die Hecke schneiden?"])
        self.assertEqual(len(res_on.findings), 1)
        self.assertEqual(self.store.count_triage_cache(), 1)

        # Privacy gate OFF (e.g. local Ollama/MLX): previously skipped sensitive headers CAN now be evaluated
        seen_subjects.clear()
        res_off = run_stage2_llm_triage(
            mails,
            store=self.store,
            llm_caller=_single_llm,
            privacy_gate=False,
            now_ts=self.now_ts,
        )
        self.assertEqual(res_off.skipped_privacy, 0)
        self.assertEqual(res_off.cache_hits, 1)
        self.assertEqual(res_off.llm_calls, 2)
        self.assertEqual(len(seen_subjects), 2)

    # ── 3. Batched Stage 2 AI Header Triage ──

    def test_batched_stage2_triage_runs_in_one_call_and_caches_all_items(self) -> None:
        mails = [
            MailEnvelope(f"b{i}", f"Friend{i} <f{i}@example.org>", f"Question {i} about weekend", self.now - timedelta(minutes=i), True, "imap")
            for i in range(4)
        ]
        batch_calls: list[list[tuple[str, str, str]]] = []
        single_calls: list[str] = []

        def _batch_llm(items):
            batch_calls.append(list(items))
            return SimpleNamespace(
                model="test-batch-model",
                text=(
                    "<think>evaluating batch</think>\n"
                    '{"decisions": ['
                    '{"id": "1", "actionable": true, "priority": "high", "reason": "Needs reply today", "suggested_action": "Reply"},'
                    '{"id": "2", "actionable": false, "priority": "normal", "reason": "FYI only", "suggested_action": ""},'
                    '{"id": "3", "actionable": true, "priority": "normal", "reason": "Weekend plan", "suggested_action": "Check"},'
                    '{"id": "4", "actionable": false, "priority": "normal", "reason": "Chatter", "suggested_action": ""}'
                    "]}"
                ),
            )

        res = run_stage2_llm_triage(
            mails,
            store=self.store,
            llm_caller=lambda _s, subj: single_calls.append(subj) or {"actionable": False},
            batch_llm_caller=_batch_llm,
            max_calls=5,
            privacy_gate=True,
            now_ts=self.now_ts,
        )
        self.assertEqual(len(batch_calls), 1)
        self.assertEqual(len(batch_calls[0]), 4)
        self.assertEqual(single_calls, [])
        self.assertEqual(res.llm_calls, 1)
        self.assertEqual(res.succeeded_calls, 4)
        self.assertEqual(len(res.findings), 2)
        self.assertEqual(res.findings[0].priority, "high")
        self.assertEqual(self.store.count_triage_cache(), 4)

        # Second scan hits SQLite cache with ZERO LLM calls!
        res2 = run_stage2_llm_triage(
            mails,
            store=self.store,
            llm_caller=lambda _s, _subj: (_ for _ in ()).throw(AssertionError("should not call")),
            batch_llm_caller=lambda _items: (_ for _ in ()).throw(AssertionError("should not call")),
            max_calls=5,
            now_ts=self.now_ts,
        )
        self.assertEqual(res2.llm_calls, 0)
        self.assertEqual(res2.cache_hits, 4)
        self.assertEqual(len(res2.findings), 2)

    def test_batched_triage_partial_fallback_and_fail_fast_on_provider_error(self) -> None:
        mails = [
            MailEnvelope(f"p{i}", f"User{i} <u{i}@example.org>", f"Note {i}", self.now - timedelta(minutes=i), True, "imap")
            for i in range(3)
        ]
        # 1. Partial batch response (only IDs 1 & 2 returned -> single-item fallback ONLY for missing ID 3)
        single_seen: list[str] = []
        res_part = run_stage2_llm_triage(
            mails,
            store=self.store,
            llm_caller=lambda _s, subj: (single_seen.append(subj) or {"actionable": True, "priority": "normal", "reason": "Fallback ok"}),
            batch_llm_caller=lambda _items: {
                "decisions": [
                    {"id": "1", "actionable": False, "reason": "No"},
                    {"id": "2", "actionable": True, "reason": "Yes"},
                ]
            },
            max_calls=5,
            now_ts=self.now_ts,
        )
        self.assertEqual(res_part.llm_calls, 2)  # 1 batch + 1 single fallback
        self.assertEqual(len(single_seen), 1)
        self.assertEqual(len(res_part.findings), 2)

        # 2. Batch provider exception -> fails fast in 1 call (zero single-item hammering)
        self.store.clear_triage_cache()
        single_seen.clear()
        res_err = run_stage2_llm_triage(
            mails,
            store=self.store,
            llm_caller=lambda _s, subj: single_seen.append(subj) or {"actionable": False},
            batch_llm_caller=lambda _items: (_ for _ in ()).throw(TimeoutError("provider down")),
            max_calls=5,
            now_ts=self.now_ts,
        )
        self.assertEqual(res_err.llm_calls, 1)
        self.assertEqual(res_err.provider_errors, 1)
        self.assertEqual(single_seen, [])

        # Direct parser check for bare JSON list
        parsed_list = parse_triage_batch_response('[{"id": "1", "actionable": true}]', ["1"])
        self.assertIsNotNone(parsed_list)
        assert parsed_list is not None
        self.assertTrue(parsed_list["1"].actionable)

    # ── 4. Watch Items ("tell me when X arrives", 0 tokens, [HIGH]) ──

    def test_watch_items_end_to_end_matching_expiry_commands_and_tool(self) -> None:
        cfg_state = {
            "mode": "active",
            "mail": {"enabled": True, "ignore_senders": ["blocked@spam.example"]},
            "calendar": {"enabled": False},
        }
        emitted: list[dict] = []
        clock = [self.now]
        inbox_mails = [
            # Multi-word order-independent watch match ("Dana contract") — no Stage 1 keyword needed!
            MailEnvelope("w1", "Dana Lee <dana@partner.example>", "Fully signed: Services contract attached", self.now, True, "imap", "default"),
            # Domain/sender watch match ("@notar.de") even with a plain subject
            MailEnvelope("w2", "Kanzlei <office@notar.de>", "Kurze Rückinfo", self.now, True, "imap", "default"),
            # Ignored sender still wins over watch item!
            MailEnvelope("w3", "Spam <blocked@spam.example>", "Dana contract promo", self.now, True, "imap", "default"),
            # Unmatched casual mail stays silent
            MailEnvelope("w4", "Bob <bob@example.org>", "Just saying hi", self.now, True, "imap", "default"),
        ]
        ctrl = CommsController(
            store=self.store,
            get_config=lambda: load_comms_config(cfg_state),
            set_config=lambda k, v: (
                cfg_state.setdefault(k.split(".", 1)[0], {}).__setitem__(k.split(".", 1)[1], v)
                if "." in k else cfg_state.__setitem__(k, v)
            ),
            profile_name_provider=lambda: "test",
            emit_finding=lambda p: (emitted.append(p) or 1),
            has_proactive_core=lambda: True,
            mail_reader=lambda _c, **_kw: (list(inbox_mails), "imap", None),
            calendar_reader=lambda _c, **_kw: ([], "disabled", None),
            now_provider=lambda: clock[0],
        )

        # Add watch items via natural-language comms_rules tool AND slash command
        handler = build_comms_rules_handler(ctrl)
        r_add1 = json.loads(handler({"action": "watch_add", "value": "Dana contract", "expire_days": 14}))
        self.assertTrue(r_add1["ok"], r_add1)
        r_bad = json.loads(handler({"action": "watch_add", "value": "bad\nline"}))
        self.assertFalse(r_bad["ok"])
        out_add2 = ctrl.handle_slash("watch add @notar.de --days 2")
        self.assertIn("Added mail watch item", out_add2)

        # Toggle privacy gate via tool and verify config update
        r_priv_off = json.loads(handler({"action": "triage_privacy_off"}))
        self.assertTrue(r_priv_off["ok"])
        self.assertFalse(load_comms_config(cfg_state).mail.triage_privacy_gate)
        r_priv_on = json.loads(handler({"action": "triage_privacy_on"}))
        self.assertTrue(r_priv_on["ok"])
        self.assertTrue(load_comms_config(cfg_state).mail.triage_privacy_gate)

        # Run scan: w1 & w2 promoted to [HIGH] Watch Match, w3 ignored, w4 skipped!
        scan = ctrl.run_scan(force=True)
        self.assertEqual(len(scan.new_findings), 2)
        self.assertEqual(scan.emitted_count, 2)
        for f in scan.new_findings:
            self.assertEqual(f.priority, "high")
            self.assertTrue(f.title.startswith("Watch Match:"), f.title)
            self.assertIn("matches your watch item", f.reason)

        # Status & watch list reflect active watches and match count
        self.assertIn("watch=2", ctrl.format_status())
        list_out = ctrl.handle_slash("watch list")
        self.assertIn("Dana contract", list_out)
        self.assertIn("matched 1×", list_out)

        # After 3 days, the 2-day @notar.de watch expires automatically while 14-day Dana watch stays active
        clock[0] = self.now + timedelta(days=3)
        self.store.prune_expired_watch_items(now_ts=int(clock[0].timestamp()))
        remaining = self.store.list_watch_items(now_ts=int(clock[0].timestamp()))
        self.assertEqual([it["pattern"] for it in remaining], ["Dana contract"])

        # Remove via tool
        r_rem = json.loads(handler({"action": "watch_remove", "value": "Dana contract"}))
        self.assertTrue(r_rem["ok"])
        self.assertEqual(self.store.count_watch_items(now_ts=int(clock[0].timestamp())), 0)


if __name__ == "__main__":
    unittest.main()
