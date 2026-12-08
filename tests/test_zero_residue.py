"""End-to-end Zero-Residue verification test for hermes-lookout-comms."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from tests._loader import load_plugin_package

pkg = load_plugin_package()


class FakeCommsContext:
    def __init__(self):
        self.profile_name = "personal"
        self.settings: dict = {"mode": "shadow"}
        self.commands: dict = {}
        self.cli_commands: dict = {}
        self.tools: dict = {}
        self.idle_tasks: dict = {}
        self.unload_callbacks: list = []
        self.emitted: list = []

    def get_config(self, key: str, default=None):
        return self.settings.get(key, default)

    def set_config(self, key: str, value) -> None:
        self.settings[key] = value

    def has_plugin(self, plugin_id: str) -> bool:
        return plugin_id == "hermes-lookout"

    def emit(self, event: str, payload=None) -> int:
        self.emitted.append((event, payload))
        return 1

    def register_command(self, name, handler, description="", args_hint=""):
        self.commands[name] = handler

    def register_cli_command(self, name, help="", setup_fn=None, handler_fn=None, description=""):
        self.cli_commands[name] = (setup_fn, handler_fn)

    def register_tool(self, name, toolset, schema, handler, **kwargs):
        self.tools[name] = (toolset, schema, handler, kwargs)

    def register_idle_task(self, name, fn, *, interval_hours, min_idle_hours=0.5, first_run="defer"):
        self.idle_tasks[name] = (fn, interval_hours, min_idle_hours, first_run)

    def on_unload(self, callback):
        self.unload_callbacks.append(callback)

    def simulate_unload(self):
        for cb in reversed(self.unload_callbacks):
            cb()
        self.commands.clear()
        self.cli_commands.clear()
        self.tools.clear()
        self.idle_tasks.clear()
        self.unload_callbacks.clear()


def _snapshot(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and not str(p.relative_to(root)).startswith("backups/config/")
    }


class TestCommsZeroResidue(unittest.TestCase):
    def test_profile_byte_identical_after_lifecycle_and_teardown(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "profile"
            (home / "cron").mkdir(parents=True)
            (home / "SOUL.md").write_text("# Agent\n", encoding="utf-8")
            (home / "config.yaml").write_text("model:\n  default: test\n", encoding="utf-8")
            (home / "cron" / "jobs.json").write_text(json.dumps([]), encoding="utf-8")
            (home / "state.db").write_bytes(b"untouched")

            before = _snapshot(home)
            old_home = os.environ.get("HERMES_HOME")
            os.environ["HERMES_HOME"] = str(home)
            try:
                ctx = FakeCommsContext()
                pkg.register(ctx)
                self.assertIn("comms", ctx.commands)
                self.assertIn("comms_rules", ctx.tools)
                self.assertIn("comms_scan", ctx.idle_tasks)
                slash = ctx.commands["comms"]
                self.assertIn("hermes-lookout-comms", slash("status"))
                self.assertIn("NONE (strictly read-only", slash("doctor"))
                tool_res = json.loads(ctx.tools["comms_rules"][2]({"action": "status"}))
                self.assertTrue(tool_res["ok"])
                self.assertIn("hermes-lookout-comms", tool_res["message"])

                setup_fn, handler_fn = ctx.cli_commands["comms"]
                parser = argparse.ArgumentParser()
                setup_fn(parser)
                ns = parser.parse_args(["teardown", "--purge"])
                self.assertEqual(handler_fn(ns), 0)
                ctx.simulate_unload()
                self.assertEqual(ctx.tools, {})

                if (home / "plugin-data").is_dir() and not any((home / "plugin-data").iterdir()):
                    (home / "plugin-data").rmdir()

                self.assertEqual(before, _snapshot(home))
            finally:
                if old_home is None:
                    os.environ.pop("HERMES_HOME", None)
                else:
                    os.environ["HERMES_HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
