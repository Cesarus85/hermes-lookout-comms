"""hermes-proactive-comms — Strictly read-only Email & Calendar companion plugin for Hermes Agent.

Zero-residue & read-only contract:
- Never sends mail, never marks mail as read (\\Seen), never creates/edits/deletes calendar events.
- Never mutates SOUL.md, MEMORY.md, cron/jobs.json, or foreign config keys.
- Emits findings on ``hermes-proactive-comms:finding`` so ``hermes-proactive`` automatically
  filters them through declines, quiet hours, daily push caps, and Telegram/Desktop delivery.
"""

from __future__ import annotations

from typing import Any

from .commands import CommsController
from .config import CommsConfig, read_comms_config_from_ctx
from .store import CommsStore

__version__ = "0.1.3"


def register(ctx: Any) -> None:
    """Hermes plugin entry point."""
    store = CommsStore()

    def _get_config() -> CommsConfig:
        return read_comms_config_from_ctx(ctx)

    def _set_config(key: str, value: Any) -> None:
        ctx.set_config(key, value)

    def _profile_name() -> str:
        try:
            return str(ctx.profile_name or "default")
        except Exception:
            return "default"

    def _has_proactive_core() -> bool:
        try:
            return bool(ctx.has_plugin("hermes-proactive"))
        except Exception:
            return False

    def _emit_finding(payload: dict[str, Any]) -> int:
        if hasattr(ctx, "emit"):
            return int(ctx.emit("finding", payload))
        return 0

    controller = CommsController(
        store=store,
        get_config=_get_config,
        set_config=_set_config,
        profile_name_provider=_profile_name,
        emit_finding=_emit_finding,
        has_proactive_core=_has_proactive_core,
    )

    ctx.register_command(
        "comms",
        controller.handle_slash,
        description="Control read-only Mail & Calendar scanner (status, mode, scan, inbox, mail, calendar, doctor)",
        args_hint="[status|mode|scan|inbox|mail|calendar|doctor]",
    )
    ctx.register_cli_command(
        "comms",
        help="Manage hermes-proactive-comms (status, mode, scan, inbox, doctor, teardown)",
        setup_fn=controller.setup_cli,
        handler_fn=controller.handle_cli,
    )

    if hasattr(ctx, "register_idle_task"):
        init_cfg = _get_config()
        ctx.register_idle_task(
            "comms_scan",
            controller.run_idle_tick,
            interval_hours=max(1.0, float(init_cfg.interval_hours)),
            min_idle_hours=max(0.25, float(init_cfg.min_idle_hours)),
            first_run="defer",
        )

    ctx.on_unload(store.close)
