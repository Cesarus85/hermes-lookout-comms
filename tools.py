"""Natural-language agent tool (``comms_rules``) for Hermes Lookout Mail & Calendar.

Allows users to manage VIP/ignore sender rules, toggle optional Stage 2 AI header
triage (From + Subject only, default off), discover readable Google Calendars, or run
read-only contact warmup conversationally (e.g. "treat @school.example as VIP", "turn on
AI mail header triage", "ignore emails from promo@shop.example", "discover my calendars",
or "suggest VIPs from my recent inbox") without memorizing slash commands.

Hard safety boundary:
- Strictly read-only on email & calendar (never sends mail, never sets ``\\Seen``,
  never edits calendar events).
- Only mutates local plugin config keys (``mail.vip_senders``, ``mail.ignore_senders``,
  ``mail.llm_triage``) inside ``plugins.entries.hermes-lookout-comms``.
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from .commands import CommsController

COMMS_RULES_TOOL_NAME = "comms_rules"
COMMS_TOOLSET_NAME = "lookout_comms"

COMMS_RULES_SCHEMA: dict[str, Any] = {
    "name": COMMS_RULES_TOOL_NAME,
    "description": (
        "Inspect or manage Hermes Lookout Mail & Calendar sender rules (VIP/ignore), "
        "0-token mail watch items ('tell me when Dana's contract arrives'), "
        "toggle optional Stage 2 batched AI header triage (From + Subject only, privacy-gated, cached, default off), "
        "discover readable Google Calendars, or suggest VIP candidates via strictly read-only "
        "contact warmup when the user asks in natural language (for example: 'treat @school.example "
        "as VIP', 'let me know when the signed contract from Dana arrives', 'turn on AI mail header triage', "
        "'ignore newsletters from offers@shop.example', 'discover my calendars', or 'suggest VIP contacts from my inbox'). "
        "Strictly read-only on mail and calendar."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "status",
                    "vip_list",
                    "vip_add",
                    "vip_remove",
                    "ignore_list",
                    "ignore_add",
                    "ignore_remove",
                    "watch_list",
                    "watch_add",
                    "watch_remove",
                    "watch_clear",
                    "triage_status",
                    "triage_on",
                    "triage_off",
                    "triage_privacy_on",
                    "triage_privacy_off",
                    "calendar_list",
                    "calendar_discover",
                    "warmup",
                ],
                "description": "Rule, watch item, triage, or discovery action to perform.",
            },
            "value": {
                "type": "string",
                "description": (
                    "Sender address/domain pattern (for vip_*/ignore_*), watch keywords/sender "
                    "(e.g. 'Dana contract' or '@notar.de' for watch_add), or watch ID/pattern (for watch_remove)."
                ),
            },
            "expire_days": {
                "type": "integer",
                "description": "Optional expiry in days for watch_add (default 30, 0 = no expiry, max 365).",
            },
        },
        "required": ["action"],
    },
}


def build_comms_rules_handler(controller: CommsController):
    """Build a bounded Hermes tool handler delegating to :class:`CommsController`."""

    def _handle(args: Mapping[str, Any], **_kwargs: Any) -> str:
        if not isinstance(args, Mapping):
            return json.dumps({"ok": False, "error": "Invalid arguments object."})

        action = str(args.get("action") or "").strip().lower()
        value = str(args.get("value") or "").strip()

        if action == "status":
            return json.dumps({"ok": True, "action": action, "message": controller.format_status()})

        if action == "vip_list":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("vip list")})

        if action == "ignore_list":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("ignore list")})

        if action in {"vip_add", "vip_remove", "ignore_add", "ignore_remove"}:
            if not value:
                return json.dumps({
                    "ok": False,
                    "error": f"action='{action}' requires a non-empty 'value' (email address or @domain).",
                })
            if any(ch in value for ch in ("\r", "\n", "\x00")):
                return json.dumps({
                    "ok": False,
                    "error": "Sender pattern must not contain newline or control characters.",
                })
            kind, verb = action.split("_", 1)
            msg = controller.handle_slash(f"{kind} {verb} {value}")
            ok = "was not in" not in msg.lower() and not msg.lower().startswith("usage:")
            return json.dumps({"ok": ok, "action": action, "value": value.lower(), "message": msg})

        if action == "watch_list":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("watch list")})

        if action == "watch_clear":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("watch clear")})

        if action == "watch_add":
            if not value:
                return json.dumps({
                    "ok": False,
                    "error": "action='watch_add' requires a non-empty 'value' (keywords or sender to watch for).",
                })
            if any(ch in value for ch in ("\r", "\n", "\x00")):
                return json.dumps({
                    "ok": False,
                    "error": "Watch pattern must not contain newline or control characters.",
                })
            raw_days = args.get("expire_days")
            days_arg = ""
            if isinstance(raw_days, int) and not isinstance(raw_days, bool) and 0 <= raw_days <= 365:
                days_arg = f" --days {raw_days}"
            msg = controller.handle_slash(f"watch add {value}{days_arg}")
            ok = msg.startswith(("Added mail watch item", "Updated mail watch item"))
            return json.dumps({"ok": ok, "action": action, "value": value, "message": msg})

        if action == "watch_remove":
            if not value:
                return json.dumps({
                    "ok": False,
                    "error": "action='watch_remove' requires 'value' (watch ID or pattern).",
                })
            if any(ch in value for ch in ("\r", "\n", "\x00")):
                return json.dumps({
                    "ok": False,
                    "error": "Watch identifier must not contain newline or control characters.",
                })
            msg = controller.handle_slash(f"watch remove {value}")
            ok = "was not found" not in msg.lower() and not msg.lower().startswith("usage:")
            return json.dumps({"ok": ok, "action": action, "value": value, "message": msg})

        if action == "triage_status":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("triage status")})

        if action == "triage_on":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("triage on")})

        if action == "triage_off":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("triage off")})

        if action == "triage_privacy_on":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("triage privacy on")})

        if action == "triage_privacy_off":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("triage privacy off")})

        if action == "calendar_list":
            return json.dumps({"ok": True, "action": action, "message": controller.handle_slash("calendar list")})

        if action == "calendar_discover":
            msg = controller.handle_slash("calendar discover")
            ok = not msg.lower().startswith("calendar discovery failed")
            return json.dumps({"ok": ok, "action": action, "message": msg})

        if action == "warmup":
            msg = controller.handle_slash("warmup")
            low = msg.lower()
            ok = not low.startswith(("warmup failed", "email scanning is currently"))
            return json.dumps({"ok": ok, "action": action, "message": msg})

        return json.dumps({"ok": False, "error": f"Unsupported action: {action!r}"})

    return _handle
