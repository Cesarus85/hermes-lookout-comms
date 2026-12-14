"""Tests for hermes-lookout-comms v1.3.1: active comms_rules system-prompt tool-routing section."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from tests._loader import load_plugin_package

pkg = load_plugin_package()

from hermes_lookout_comms_pkg.config import load_comms_config  # noqa: E402
from hermes_lookout_comms_pkg.tools import (  # noqa: E402
    COMMS_CALENDAR_ONLY_GUIDANCE_TEXT,
    COMMS_GUIDANCE_SECTION_ID,
    COMMS_GUIDANCE_TEXT,
    build_comms_prompt_section,
)


class _PromptSectionContext:
    def __init__(self, settings: dict | None = None) -> None:
        self.profile_name = "default"
        self.settings = dict(settings or {"mode": "shadow"})
        self.prompt_sections: dict = {}
        self.tools: dict = {}
        self.commands: dict = {}
        self.cli_commands: dict = {}
        self.unload_callbacks: list = []

    def get_config(self, key: str, default=None):
        return self.settings.get(key, default)

    def set_config(self, key: str, value) -> None:
        self.settings[key] = value

    def has_plugin(self, plugin_id: str) -> bool:
        return plugin_id == "hermes-lookout"

    def register_command(self, name, handler, description="", args_hint=""):
        self.commands[name] = handler

    def register_cli_command(self, name, help="", setup_fn=None, handler_fn=None, description=""):
        self.cli_commands[name] = (setup_fn, handler_fn)

    def register_tool(self, name, toolset, schema, handler, **kwargs):
        self.tools[name] = (toolset, schema, handler, kwargs)

    def register_system_prompt_section(self, section_id, content, *, position="after_memory", max_chars=2000):
        self.prompt_sections[section_id] = (content, position, max_chars)

    def on_unload(self, callback):
        self.unload_callbacks.append(callback)

    def unload(self):
        for cb in reversed(self.unload_callbacks):
            cb()


class TestV131PromptRouting(unittest.TestCase):
    def test_guidance_length_and_key_directives(self) -> None:
        self.assertLessEqual(len(COMMS_GUIDANCE_TEXT), 1200)
        self.assertLessEqual(len(COMMS_CALENDAR_ONLY_GUIDANCE_TEXT), 1200)
        self.assertIn("comms_rules", COMMS_GUIDANCE_TEXT)
        self.assertIn("watch_add", COMMS_GUIDANCE_TEXT)
        self.assertIn("tool_describe", COMMS_GUIDANCE_TEXT)
        self.assertIn("tool_call", COMMS_GUIDANCE_TEXT)
        self.assertIn("himalaya", COMMS_GUIDANCE_TEXT)
        self.assertIn("cronjob_manage", COMMS_GUIDANCE_TEXT)

    def test_silent_in_off_and_shadow_modes(self) -> None:
        session = {"session_id": "api_123", "platform": "api_server"}
        self.assertEqual(build_comms_prompt_section(session, load_comms_config({"mode": "off"})), "")
        self.assertEqual(build_comms_prompt_section(session, load_comms_config({"mode": "shadow"})), "")

    def test_active_interactive_platforms_including_api_server(self) -> None:
        cfg = load_comms_config({"mode": "active"})
        for plat in ("api_server", "telegram", "cli", "tui", "discord", "slack", "whatsapp", "signal", ""):
            rendered = build_comms_prompt_section({"session_id": "s1", "platform": plat}, cfg)
            self.assertEqual(rendered, COMMS_GUIDANCE_TEXT, f"Expected guidance for platform={plat!r}")

    def test_skipped_for_non_interactive_cron_and_child_sessions(self) -> None:
        cfg = load_comms_config({"mode": "active"})
        for plat in ("cron", "webhook", "msgraph_webhook", "kanban", "headless", "oneshot", "batch"):
            self.assertEqual(
                build_comms_prompt_section({"session_id": "s1", "platform": plat}, cfg),
                "",
                f"Must stay silent on platform={plat!r}",
            )
        self.assertEqual(
            build_comms_prompt_section({"session_id": "cron_job_42", "platform": ""}, cfg),
            "",
        )
        self.assertEqual(
            build_comms_prompt_section({"session_id": "cron:42", "platform": "cli"}, cfg),
            "",
        )
        self.assertEqual(
            build_comms_prompt_section({"session_id": "child_1", "platform": "api_server", "parent_session_id": "p1"}, cfg),
            "",
        )

    def test_calendar_only_and_both_disabled_variants(self) -> None:
        session = {"session_id": "api_1", "platform": "api_server"}
        cal_only_cfg = load_comms_config({
            "mode": "active",
            "mail": {"enabled": False},
            "calendar": {"enabled": True},
        })
        rendered = build_comms_prompt_section(session, cal_only_cfg)
        self.assertEqual(rendered, COMMS_CALENDAR_ONLY_GUIDANCE_TEXT)
        self.assertNotIn("watch_add", rendered)

        both_off_cfg = load_comms_config({
            "mode": "active",
            "mail": {"enabled": False},
            "calendar": {"enabled": False},
        })
        self.assertEqual(build_comms_prompt_section(session, both_off_cfg), "")

    def test_register_wires_prompt_section_and_reflects_live_mode_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_home = os.environ.get("HERMES_HOME")
            os.environ["HERMES_HOME"] = tmp
            try:
                ctx = _PromptSectionContext({"mode": "shadow"})
                pkg.register(ctx)
                try:
                    self.assertIn(COMMS_GUIDANCE_SECTION_ID, ctx.prompt_sections)
                    fn, position, max_chars = ctx.prompt_sections[COMMS_GUIDANCE_SECTION_ID]
                    self.assertEqual(position, "after_memory")
                    self.assertEqual(max_chars, 1200)

                    # Shadow -> empty
                    self.assertEqual(fn({"session_id": "api_1", "platform": "api_server"}), "")
                    # Flip live to active -> emits guidance on api_server
                    ctx.settings["mode"] = "active"
                    self.assertEqual(fn({"session_id": "api_1", "platform": "api_server"}), COMMS_GUIDANCE_TEXT)
                    # Handles None session_info safely
                    self.assertEqual(fn(None), COMMS_GUIDANCE_TEXT)
                    # Cron stays empty even when active
                    self.assertEqual(fn({"session_id": "cron_1", "platform": "cron"}), "")
                finally:
                    ctx.unload()
            finally:
                if old_home is None:
                    os.environ.pop("HERMES_HOME", None)
                else:
                    os.environ["HERMES_HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
