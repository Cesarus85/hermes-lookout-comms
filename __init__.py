"""hermes-proactive-comms — Strictly read-only Email & Calendar companion plugin for Hermes Agent.

Zero-residue & read-only contract:
- Never sends mail, never marks mail as read (\\Seen), never creates/edits/deletes calendar events.
- Never mutates SOUL.md, MEMORY.md, cron/jobs.json, or foreign config keys.
- Emits findings on ``hermes-proactive-comms:finding`` so ``hermes-proactive`` automatically
  filters them through declines, quiet hours, daily push caps, and Telegram/Desktop delivery.
"""

from __future__ import annotations

import threading
from typing import Any

from .commands import CommsController
from .config import CommsConfig, read_comms_config_from_ctx
from .store import CommsStore

__version__ = "0.1.4"


def _start_periodic_poller(
    controller: CommsController,
    get_config: Any,
    stop_event: threading.Event,
) -> threading.Thread:
    """Lightweight daemon poller for sub-1h scan cadences (e.g. 0.5h / 30 min).

    Hermes's native ``register_idle_task`` floors intervals to ``MIN_INTERVAL_HOURS = 1.0``.
    This poller sleeps via ``stop_event.wait(...)`` so unload terminates it immediately
    without touching ``cron/jobs.json`` or leaking threads.
    """
    def _loop() -> None:
        while not stop_event.is_set():
            cfg = get_config()
            wait_sec = max(300.0, float(cfg.interval_hours) * 3600.0)
            if stop_event.wait(wait_sec):
                return
            try:
                cur = get_config()
                if not cur.is_off and float(cur.interval_hours) < 1.0:
                    controller.run_idle_tick()
            except Exception:
                pass

    t = threading.Thread(target=_loop, name="hermes-proactive-comms-poller", daemon=True)
    t.start()
    return t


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

    stop_event = threading.Event()
    init_cfg = _get_config()

    if hasattr(ctx, "register_idle_task"):
        # Native Hermes idle task handles >= 1.0h schedules; for < 1.0h (e.g. 0.5h),
        # our cleanly unloadable daemon poller runs at the exact sub-hour interval.
        def _idle_tick(_run: Any = None) -> Any:
            if float(_get_config().interval_hours) < 1.0:
                return None
            return controller.run_idle_tick(_run)

        ctx.register_idle_task(
            "comms_scan",
            _idle_tick,
            interval_hours=max(1.0, float(init_cfg.interval_hours)),
            min_idle_hours=max(0.05, float(init_cfg.min_idle_hours)),
            first_run="defer",
        )
        _start_periodic_poller(controller, _get_config, stop_event)

    def _cleanup() -> None:
        stop_event.set()
        store.close()

    ctx.on_unload(_cleanup)
