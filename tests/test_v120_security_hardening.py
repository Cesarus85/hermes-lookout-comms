"""Security hardening tests for v1.2.0:
1. Every IMAP4_SSL factory/call uses a verified ssl.SSLContext (CERT_REQUIRED + check_hostname).
2. ICS feed HTTPS fetcher refuses cross-host and non-HTTPS redirects while allowing same-host HTTPS redirects.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import MagicMock, patch
import urllib.request

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT.parent) not in sys.path:
    sys.path.insert(0, str(_ROOT.parent))


def _load_pkg():
    pkg_name = "hermes_lookout_comms_v120_sec_test"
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


_load_pkg()
from hermes_lookout_comms_v120_sec_test import calendar_reader as cr
from hermes_lookout_comms_v120_sec_test import imap_idle as idle
from hermes_lookout_comms_v120_sec_test import mail_reader as mr
from hermes_lookout_comms_v120_sec_test.config import (
    CalendarConfig,
    MailConfig,
    create_verified_ssl_context,
)


class _DummyImapConn:
    def login(self, _u: str, _p: str) -> tuple[str, list[bytes]]:
        return "OK", [b"logged in"]

    def select(self, _folder: str, readonly: bool = True) -> tuple[str, list[bytes]]:
        assert readonly is True
        return "OK", [b"0"]

    def search(self, _charset, _crit: str) -> tuple[str, list[bytes]]:
        return "OK", [b""]

    def uid(self, _command: str, *_args) -> tuple[str, list[bytes]]:
        return "OK", [b""]

    def logout(self) -> tuple[str, list[bytes]]:
        return "BYE", [b"bye"]


class TestV120SecurityHardening(unittest.TestCase):
    def _assert_verifying_context(self, ctx: object) -> None:
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_create_verified_ssl_context_enforces_cert_and_hostname(self) -> None:
        self._assert_verifying_context(create_verified_ssl_context())

    def test_default_imap_ssl_factory_passes_verifying_ssl_context(self) -> None:
        captured: dict = {}

        def _fake_imap4_ssl(host, port, **kwargs):
            captured["host"] = host
            captured["port"] = port
            captured["kwargs"] = kwargs
            return _DummyImapConn()

        with patch.object(idle.imaplib, "IMAP4_SSL", side_effect=_fake_imap4_ssl):
            idle.default_imap_ssl_factory("imap.example.org", 993)

        self.assertEqual(captured["host"], "imap.example.org")
        self.assertEqual(captured["port"], 993)
        self._assert_verifying_context(captured["kwargs"].get("ssl_context"))

    def test_idle_watcher_and_manager_default_to_verifying_imap_factory(self) -> None:
        w = idle.ImapIdleWatcher(get_mail_config=lambda: MailConfig(), on_new_mail=lambda: None)
        m = idle.MultiImapIdleManager(get_mail_config=lambda: MailConfig(), on_new_mail=lambda: None)
        self.assertIs(w._imap_factory, idle.default_imap_ssl_factory)
        self.assertIs(m._imap_factory, idle.default_imap_ssl_factory)

    def test_mail_reader_scan_and_warmup_pass_verifying_ssl_context(self) -> None:
        seen_contexts: list[object] = []

        def _fake_imap4_ssl(host, port, **kwargs):
            seen_contexts.append(kwargs.get("ssl_context"))
            return _DummyImapConn()

        env = {
            "LOOKOUT_IMAP_HOST": "imap.example.org",
            "LOOKOUT_IMAP_USER": "user@example.org",
            "LOOKOUT_IMAP_PASSWORD": "app-password",
        }
        cfg = MailConfig(enabled=True, backend="imap")
        with patch.object(mr.imaplib, "IMAP4_SSL", side_effect=_fake_imap4_ssl):
            envelopes, err = mr.read_mail_imap(cfg, env=env)
            self.assertIsNone(err)
            self.assertEqual(envelopes, [])

            headers, backend, werr = mr.read_recent_headers_for_warmup(cfg, env=env)
            self.assertIsNone(werr)
            self.assertEqual(backend, "imap")
            self.assertEqual(headers, [])

        self.assertEqual(len(seen_contexts), 2)
        for ctx in seen_contexts:
            self._assert_verifying_context(ctx)

    def test_ics_redirect_handler_refuses_cross_host_and_non_https_and_allows_same_host(self) -> None:
        handler = cr._SameHostHttpsRedirectHandler("cal.example.org", 443)
        req = urllib.request.Request("https://cal.example.org/private/feed.ics")

        # 1. Same-host HTTPS redirect allowed (absolute and relative)
        r_abs = handler.redirect_request(req, None, 302, "Found", {}, "https://cal.example.org/v2/feed.ics")
        self.assertEqual(r_abs.full_url, "https://cal.example.org/v2/feed.ics")

        r_rel = handler.redirect_request(req, None, 302, "Found", {}, "/v3/feed.ics")
        self.assertEqual(r_rel.full_url, "https://cal.example.org/v3/feed.ics")

        # 2. Downgrade to http:// refused
        with self.assertRaises(ValueError) as cm_http:
            handler.redirect_request(req, None, 302, "Found", {}, "http://cal.example.org/feed.ics")
        self.assertIn("non-HTTPS", str(cm_http.exception))

        # 3. Cross-host redirect refused
        with self.assertRaises(ValueError) as cm_host:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.net/feed.ics")
        self.assertIn("cross-host", str(cm_host.exception))

        # 4. Port change on same host refused
        with self.assertRaises(ValueError) as cm_port:
            handler.redirect_request(req, None, 302, "Found", {}, "https://cal.example.org:8443/feed.ics")
        self.assertIn("cross-host", str(cm_port.exception))

        # 5. End-to-end read_calendar_ics propagates refusal cleanly
        cal_cfg = CalendarConfig(enabled=True, backend="ics")
        with patch.object(cr, "_fetch_ics_https_strict", side_effect=ValueError("refused cross-host redirect to evil.example.net:443")):
            events, err = cr.read_calendar_ics(cal_cfg, env={"LOOKOUT_CALENDAR_ICS_URL": "https://cal.example.org/feed.ics"})
        self.assertEqual(events, [])
        self.assertIsNotNone(err)
        self.assertIn("cross-host redirect", err)


if __name__ == "__main__":
    unittest.main()
