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
from typing import Any, Mapping, Optional

from .commands import CommsController
from .config import CommsConfig

COMMS_RULES_TOOL_NAME = "comms_rules"
COMMS_TOOLSET_NAME = "lookout_comms"
COMMS_GUIDANCE_SECTION_ID = "hermes-lookout-comms.tool-routing"

_NON_INTERACTIVE_PLATFORMS = frozenset({
    "cron",
    "webhook",
    "msgraph_webhook",
    "kanban",
    "headless",
    "oneshot",
    "batch",
})

COMMS_GUIDANCE_TEXT = (
    "Mail & Calendar Alerts (hermes-lookout-comms is active):\n"
    "- Background read-only IMAP and Calendar monitoring is already running. Whenever the user "
    "asks to be notified about incoming emails from a sender, domain, or topic (e.g. 'tell me "
    "when a mail from Amazon arrives', 'watch for contract from Dana'), or wants to manage "
    "VIP/ignored senders, AI header triage, contact warmup, or calendars, ALWAYS use the "
    "`comms_rules` tool first (if not directly listed, call `tool_describe(\"comms_rules\")` "
    "and invoke it via `tool_call`).\n"
    "- Use `comms_rules(action=\"watch_add\", value=\"<concise sender or keywords>\")` (e.g. "
    "`value=\"Amazon\"` or `value=\"Dana contract\"`, never a full sentence) for temporary "
    "email alerts, `vip_add`/`ignore_add` for permanent sender rules, and "
    "`watch_list`/`watch_remove` to inspect or clear watches.\n"
    "- NEVER write custom `himalaya`/IMAP watcher scripts, shell pollers, or `cronjob_manage` "
    "jobs to watch for incoming emails; `comms_rules` handles this natively with zero tokens."
)

COMMS_CALENDAR_ONLY_GUIDANCE_TEXT = (
    "Calendar Monitoring (hermes-lookout-comms is active):\n"
    "- Background read-only calendar monitoring is already running. Whenever the user asks "
    "to inspect or discover monitored calendars, use `comms_rules` (if not directly listed, "
    "call `tool_describe(\"comms_rules\")` and invoke it via `tool_call`) with "
    "`action=\"calendar_list\"` or `action=\"calendar_discover\"`."
)


def build_comms_prompt_section(
    session_info: Optional[Mapping[str, Any]],
    cfg: CommsConfig,
) -> str:
    """Return bounded tool-routing guidance for interactive chat sessions when active.

    Returns ``""`` in ``off`` or ``shadow`` mode (preserving 0-token shadow residue),
    when both mail and calendar monitoring are disabled, or for non-interactive/child
    sessions (cron, webhook, batch, delegated subagents).
    """
    if not cfg.is_active:
        return ""
    if not cfg.mail.enabled and not cfg.calendar.enabled:
        return ""

    info = session_info if isinstance(session_info, Mapping) else {}
    if info.get("parent_session_id"):
        return ""

    platform = str(info.get("platform") or "").strip().lower()
    if platform in _NON_INTERACTIVE_PLATFORMS:
        return ""

    session_id = str(info.get("session_id") or "").strip().lower()
    if session_id.startswith("cron_") or session_id.startswith("cron:"):
        return ""

    if cfg.mail.enabled:
        return COMMS_GUIDANCE_TEXT
    return COMMS_CALENDAR_ONLY_GUIDANCE_TEXT


COMMS_RULES_SCHEMA: dict[str, Any] = {
    "name": COMMS_RULES_TOOL_NAME,
    "description": (
        "Inspect or manage Hermes Lookout Mail & Calendar sender rules (VIP/ignore), "
        "0-token incoming email alert watch items ('tell me when a mail from Amazon or Dana's contract arrives'), "
        "toggle optional Stage 2 batched AI header triage (From + Subject only, privacy-gated, cached, default off), "
        "discover readable Google Calendars, or suggest VIP candidates via strictly read-only "
        "contact warmup when the user asks in natural language (for example: 'treat @school.example "
        "as VIP', 'let me know when the signed contract from Dana arrives', 'turn on AI mail header triage', "
        "'ignore newsletters from offers@shop.example', 'discover my calendars', or 'suggest VIP contacts from my inbox'). "
        "Preferred over custom himalaya/IMAP scripts or cron jobs for email alerts. Strictly read-only on mail and calendar."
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
            raw_days = args.get("expire_days", 30)
            if raw_days is None:
                raw_days = 30
            if isinstance(raw_days, bool) or not isinstance(raw_days, int) or not (0 <= raw_days <= 365):
                return json.dumps({
                    "ok": False,
                    "error": "expire_days must be an integer between 0 (no expiry) and 365.",
                })
            ok, msg = controller.add_watch_item_validated(value, expire_days=raw_days)
            return json.dumps({"ok": ok, "action": action, "value": value, "expire_days": raw_days, "message": msg})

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
