"""hermes-lookout-comms — Strictly read-only Email & Calendar companion plugin for Hermes Agent.

Zero-residue & read-only contract:
- Never sends mail, never marks mail as read (\\Seen), never creates/edits/deletes calendar events.
- Never mutates SOUL.md, MEMORY.md, cron/jobs.json, or foreign config keys.
- Emits findings on ``hermes-lookout-comms:finding`` so ``hermes-lookout`` automatically
  filters them through declines, quiet hours, adaptive silence, daily push caps, and
  Telegram/Desktop delivery.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from .commands import CommsController
from .config import (
    CommsConfig,
    read_comms_config_from_ctx,
    resolve_profile_home,
    run_in_profile_secret_scope,
)
from .imap_idle import MultiImapIdleManager, resolve_imap_credentials
from .llm_triage import (
    TRIAGE_BATCH_INSTRUCTIONS,
    TRIAGE_INSTRUCTIONS,
    TRIAGE_SYSTEM_PROMPT,
    TRIAGE_TASK_DEFAULTS,
    TRIAGE_TASK_DESCRIPTION,
    TRIAGE_TASK_DISPLAY_NAME,
    TRIAGE_TASK_KEY,
    build_triage_batch_prompt_input,
    build_triage_prompt_input,
)
from .store import CommsStore, resolve_default_data_dir
from .tools import (
    COMMS_GUIDANCE_SECTION_ID,
    COMMS_RULES_SCHEMA,
    COMMS_RULES_TOOL_NAME,
    COMMS_TOOLSET_NAME,
    build_comms_prompt_section,
    build_comms_rules_handler,
)

__version__ = "1.3.1"


def _start_periodic_poller(
    controller: CommsController,
    get_config: Any,
    stop_event: threading.Event,
) -> threading.Thread:
    """Lightweight daemon poller for sub-1h scan cadences (e.g. 0.5h / 30 min).

    Hermes's native ``register_idle_task`` floors intervals to ``MIN_INTERVAL_HOURS = 1.0``.
    Sleeps in <= 300s slices and re-reads ``interval_hours`` on each wake so live
    ``/comms interval`` changes take effect promptly without touching ``cron/jobs.json``.
    """
    def _loop() -> None:
        last_tick = time.monotonic()
        while not stop_event.is_set():
            try:
                cfg = get_config()
                target_sec = max(300.0, float(cfg.interval_hours) * 3600.0)
            except Exception:
                target_sec = 1800.0
            elapsed = time.monotonic() - last_tick
            remaining = target_sec - elapsed
            if remaining > 0:
                if stop_event.wait(min(remaining, 300.0)):
                    return
                continue
            last_tick = time.monotonic()
            try:
                cur = get_config()
                if not cur.is_off and float(cur.interval_hours) < 1.0:
                    controller.run_idle_tick()
            except Exception:
                pass

    t = threading.Thread(target=_loop, name="hermes-lookout-comms-poller", daemon=True)
    t.start()
    return t


def _coerce_emit_count(raw: Any) -> int:
    if isinstance(raw, bool):
        return 1 if raw else 0
    if raw is None:
        return 0
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def register(ctx: Any) -> None:
    """Hermes plugin entry point."""
    profile_home = resolve_profile_home()
    # Pin data_dir at register() time so background threads never drift across profiles
    store = CommsStore(data_dir=resolve_default_data_dir())

    def _in_scope(fn: Any) -> Any:
        return run_in_profile_secret_scope(fn, profile_home=profile_home)

    def _get_config() -> CommsConfig:
        return _in_scope(lambda: read_comms_config_from_ctx(ctx))

    def _set_config(key: str, value: Any) -> None:
        _in_scope(lambda: ctx.set_config(key, value))

    def _profile_name() -> str:
        try:
            return str(ctx.profile_name or "default")
        except Exception:
            return "default"

    def _has_proactive_core() -> bool:
        try:
            return bool(ctx.has_plugin("hermes-lookout"))
        except Exception:
            return False

    def _emit_finding(payload: dict[str, Any]) -> int:
        if hasattr(ctx, "emit"):
            return _coerce_emit_count(ctx.emit("finding", payload))
        return 0

    def _emit_resolve(payload: dict[str, Any]) -> int:
        if hasattr(ctx, "emit"):
            return _coerce_emit_count(ctx.emit("resolve", payload))
        return 0

    controller_holder: list[CommsController] = []

    def _on_realtime_new_mail() -> None:
        if controller_holder:
            _in_scope(controller_holder[0].run_idle_tick)

    idle_manager = MultiImapIdleManager(
        get_mail_config=lambda: _get_config().mail,
        on_new_mail=_on_realtime_new_mail,
        cred_resolver=lambda mcfg: _in_scope(lambda: resolve_imap_credentials(mcfg)),
    )

    def _sync_realtime() -> None:
        idle_manager.sync(_get_config(), runtime_allowed=hasattr(ctx, "register_idle_task"))

    registered_aux_task = False
    if hasattr(ctx, "register_auxiliary_task"):
        try:
            ctx.register_auxiliary_task(
                TRIAGE_TASK_KEY,
                display_name=TRIAGE_TASK_DISPLAY_NAME,
                description=TRIAGE_TASK_DESCRIPTION,
                defaults=dict(TRIAGE_TASK_DEFAULTS),
            )
            registered_aux_task = True
        except Exception:
            registered_aux_task = False

    def _has_llm_provider() -> bool:
        llm = getattr(ctx, "llm", None)
        return llm is not None and hasattr(llm, "complete_structured")

    def _llm_triage_caller(sender: str, subject: str) -> Any:
        llm = getattr(ctx, "llm", None)
        if llm is None or not hasattr(llm, "complete_structured"):
            raise RuntimeError("ctx.llm.complete_structured is unavailable")
        return llm.complete_structured(
            instructions=TRIAGE_INSTRUCTIONS,
            system_prompt=TRIAGE_SYSTEM_PROMPT,
            input=[{"type": "text", "text": build_triage_prompt_input(sender, subject)}],
            json_mode=True,
            schema_name="lookout_mail_triage",
            temperature=0.0,
            max_tokens=512,
            timeout=25.0,
            purpose="lookout_mail_triage",
            task=TRIAGE_TASK_KEY if registered_aux_task else None,
        )

    def _llm_triage_batch_caller(items: Any) -> Any:
        llm = getattr(ctx, "llm", None)
        if llm is None or not hasattr(llm, "complete_structured"):
            raise RuntimeError("ctx.llm.complete_structured is unavailable")
        item_list = list(items)
        return llm.complete_structured(
            instructions=TRIAGE_BATCH_INSTRUCTIONS,
            system_prompt=TRIAGE_SYSTEM_PROMPT,
            input=[{"type": "text", "text": build_triage_batch_prompt_input(item_list)}],
            json_mode=True,
            schema_name="lookout_mail_triage_batch",
            temperature=0.0,
            max_tokens=min(2048, 280 * max(1, len(item_list)) + 128),
            timeout=35.0,
            purpose="lookout_mail_triage",
            task=TRIAGE_TASK_KEY if registered_aux_task else None,
        )

    controller = CommsController(
        store=store,
        get_config=_get_config,
        set_config=_set_config,
        profile_name_provider=_profile_name,
        emit_finding=_emit_finding,
        emit_resolve=_emit_resolve,
        has_proactive_core=_has_proactive_core,
        sync_realtime=_sync_realtime,
        idle_snapshot_provider=idle_manager.snapshot,
        idle_snapshots_provider=idle_manager.snapshots,
        llm_triage_caller=_llm_triage_caller,
        llm_triage_batch_caller=_llm_triage_batch_caller,
        has_llm_provider=_has_llm_provider,
        scope_runner=_in_scope,
    )
    controller_holder.append(controller)

    if hasattr(ctx, "register_tool"):
        ctx.register_tool(
            name=COMMS_RULES_TOOL_NAME,
            toolset=COMMS_TOOLSET_NAME,
            schema=COMMS_RULES_SCHEMA,
            handler=build_comms_rules_handler(controller),
            description=COMMS_RULES_SCHEMA["description"],
        )

    if hasattr(ctx, "register_system_prompt_section"):
        def _render_prompt_section(session_info: Any = None) -> str:
            try:
                return build_comms_prompt_section(session_info, _get_config())
            except Exception:
                return ""

        ctx.register_system_prompt_section(
            COMMS_GUIDANCE_SECTION_ID,
            _render_prompt_section,
            position="after_memory",
            max_chars=1200,
        )

    ctx.register_command(
        "comms",
        controller.handle_slash,
        description="Control read-only Mail & Calendar scanner (status, mode, scan, inbox, warmup, vip, ignore, watch, mail, calendar, realtime, triage, doctor)",
        args_hint="[status|mode|scan|inbox|warmup|vip|ignore|watch|mail|calendar|realtime|triage|doctor]",
    )
    ctx.register_cli_command(
        "comms",
        help="Manage hermes-lookout-comms (status, mode, scan, inbox, warmup, vip, ignore, watch, mail, calendar, realtime, triage, doctor, teardown)",
        setup_fn=controller.setup_cli,
        handler_fn=controller.handle_cli,
    )

    stop_event = threading.Event()
    poller_thread: threading.Thread | None = None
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
        poller_thread = _start_periodic_poller(controller, _get_config, stop_event)
        _sync_realtime()

    def _cleanup() -> None:
        stop_event.set()
        idle_manager.stop(join_timeout=2.0)
        if poller_thread is not None and poller_thread.is_alive():
            poller_thread.join(timeout=2.0)
        store.close()

    ctx.on_unload(_cleanup)
