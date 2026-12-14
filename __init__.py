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

__version__ = "1.3.2"


def _uses_native_idle_task(interval_hours: float) -> bool:
    """Return True for whole-hour intervals >= 1.0h that Hermes's hourly idle_task can schedule accurately (A13/A14).

    Sub-hour intervals (< 1.0h) and fractional-hour intervals (e.g. 1.5h, 2.5h) run via the exact
    background poller because Hermes's native ``register_idle_task`` has a 1.0h floor and no public
    sub-hour idle-time API.
    """
    h = float(interval_hours)
    return h >= 1.0 and abs(h - round(h)) < 1e-6


class _PeriodicCadenceGate:
    """Reconciles native idle-task ticks and the periodic poller against live ``interval_hours`` (M07).

    Guarantees live changes both below and above 1h (e.g. 0.5h -> 6h, 6h -> 1h -> 0.5h) are
    honored promptly without duplicate scans, while IMAP IDLE wakes remain independent.
    """

    def __init__(
        self,
        *,
        get_config: Any,
        run_scan: Any,
        monotonic: Any = time.monotonic,
    ) -> None:
        self._get_config = get_config
        self._run_scan = run_scan
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._last_scan_mono: float = float(self._monotonic())

    def seconds_until_due(self) -> float:
        try:
            cfg = self._get_config()
            target_sec = max(300.0, float(cfg.interval_hours) * 3600.0)
        except Exception:
            target_sec = 1800.0
        with self._lock:
            elapsed = float(self._monotonic()) - self._last_scan_mono
        return max(0.0, target_sec - elapsed)

    def maybe_run(self, _run: Any = None, *, source: str = "poller") -> Any:
        try:
            cfg = self._get_config()
        except Exception:
            return None
        if cfg.is_off:
            return None
        # R13/A13/A14: Whole-hour intervals >= 1.0h belong to Hermes's native idle_task so min_idle_hours
        # is honored; sub-hour (< 1.0h) and fractional-hour (e.g. 1.5h, 2.5h) intervals run on exact
        # wall-clock cadence via the background poller while sharing this lock to prevent duplicates.
        if source == "poller" and _uses_native_idle_task(float(cfg.interval_hours)):
            return None
        target_sec = max(300.0, float(cfg.interval_hours) * 3600.0)
        now = float(self._monotonic())
        with self._lock:
            elapsed = now - self._last_scan_mono
            if elapsed < (target_sec - 0.5):
                return None
            self._last_scan_mono = now
        return self._run_scan(_run)

    def poll_wait_hint(self, *, idle_poll_seconds: float = 60.0) -> tuple[str, float]:
        """Return ``(action, sleep_seconds)`` for the poller loop without ever busy-looping (R02/R13/A14).

        ``action`` is one of ``'run'``, ``'sleep'``, ``'off'``, ``'defer_idle'``, or ``'error'``.
        """
        try:
            cfg = self._get_config()
        except Exception:
            return "error", 0.0
        if cfg.is_off:
            return "off", max(1.0, float(idle_poll_seconds))
        if _uses_native_idle_task(float(cfg.interval_hours)):
            return "defer_idle", max(1.0, float(idle_poll_seconds))
        target_sec = max(300.0, float(cfg.interval_hours) * 3600.0)
        with self._lock:
            elapsed = float(self._monotonic()) - self._last_scan_mono
        remaining = max(0.0, target_sec - elapsed)
        if remaining > 0.5:
            return "sleep", remaining
        return "run", 0.0


def _run_periodic_poller_loop(
    cadence_gate: _PeriodicCadenceGate,
    stop_event: Any,
    *,
    max_sleep_seconds: float = 300.0,
    idle_poll_seconds: float = 60.0,
    initial_error_backoff: float = 5.0,
    max_error_backoff: float = 300.0,
) -> None:
    """Interruptible sub-hour poller loop with bounded error backoff and zero busy-looping (R02/R13)."""
    err_backoff = max(1.0, float(initial_error_backoff))
    max_err = max(err_backoff, float(max_error_backoff))
    while not stop_event.is_set():
        action, hint = cadence_gate.poll_wait_hint(idle_poll_seconds=idle_poll_seconds)
        if action == "error":
            if stop_event.wait(err_backoff):
                return
            err_backoff = min(max_err, err_backoff * 2.0)
            continue
        if action in {"off", "defer_idle", "sleep"}:
            err_backoff = max(1.0, float(initial_error_backoff))
            delay = min(max(0.5, float(hint)), max(1.0, float(max_sleep_seconds)))
            if stop_event.wait(delay):
                return
            continue
        if stop_event.is_set():
            return
        try:
            ran = cadence_gate.maybe_run(source="poller")
            err_backoff = max(1.0, float(initial_error_backoff))
            if ran is None:
                # Defensive guard: if config flipped to off/>=1h right between hint & run, never spin.
                if stop_event.wait(min(max(1.0, float(idle_poll_seconds)), max(1.0, float(max_sleep_seconds)))):
                    return
        except Exception:
            if stop_event.wait(err_backoff):
                return
            err_backoff = min(max_err, err_backoff * 2.0)


def _start_periodic_poller(
    cadence_gate: _PeriodicCadenceGate,
    stop_event: threading.Event,
) -> threading.Thread:
    """Lightweight daemon poller for sub-hour intervals (< 1h) with zero busy-looping (M07/R02/R13)."""
    t = threading.Thread(
        target=_run_periodic_poller_loop,
        args=(cadence_gate, stop_event),
        name="hermes-lookout-comms-poller",
        daemon=True,
    )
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

    def _in_scope_cfg(fn: Any) -> Any:
        return run_in_profile_secret_scope(fn, profile_home=profile_home, require_secret_scope=False)

    def _in_scope_cred(fn: Any) -> Any:
        return run_in_profile_secret_scope(fn, profile_home=profile_home, require_secret_scope=True)

    def _get_config() -> CommsConfig:
        return _in_scope_cfg(lambda: read_comms_config_from_ctx(ctx))

    def _set_config(key: str, value: Any) -> None:
        _in_scope_cfg(lambda: ctx.set_config(key, value))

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

    stop_event = threading.Event()

    def _emit_finding(payload: dict[str, Any]) -> int:
        if stop_event.is_set():
            return 0
        if hasattr(ctx, "emit"):
            return _coerce_emit_count(ctx.emit("finding", payload))
        return 0

    def _emit_resolve(payload: dict[str, Any]) -> int:
        if stop_event.is_set():
            return 0
        if hasattr(ctx, "emit"):
            return _coerce_emit_count(ctx.emit("resolve", payload))
        return 0

    controller_holder: list[CommsController] = []

    def _on_realtime_new_mail() -> None:
        if stop_event.is_set():
            return
        if controller_holder:
            _in_scope_cred(controller_holder[0].run_idle_tick)

    idle_manager = MultiImapIdleManager(
        get_mail_config=lambda: _get_config().mail,
        on_new_mail=_on_realtime_new_mail,
        cred_resolver=lambda mcfg: _in_scope_cred(lambda: resolve_imap_credentials(mcfg)),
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
        scope_runner=_in_scope_cfg,
        cred_scope_runner=_in_scope_cred,
        stop_background=lambda: (stop_event.set(), idle_manager.stop(join_timeout=2.0)),
        ack_required=hasattr(ctx, "subscribe"),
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

    if hasattr(ctx, "subscribe"):
        def _on_core_ack(*args: Any, **kwargs: Any) -> None:
            if stop_event.is_set():
                return
            payload: Any = None
            if kwargs and any(k in kwargs for k in ("kind", "status", "fingerprint", "fingerprints")):
                payload = dict(kwargs)
            elif isinstance(kwargs.get("payload"), dict):
                payload = kwargs["payload"]
            else:
                for arg in reversed(args):
                    if isinstance(arg, dict):
                        payload = arg
                        break
            if isinstance(payload, dict):
                controller.handle_core_ack(payload)

        try:
            ctx.subscribe("hermes-lookout:ack", _on_core_ack)
        except Exception:
            pass

    poller_thread: threading.Thread | None = None

    if hasattr(ctx, "register_idle_task"):
        cadence_gate = _PeriodicCadenceGate(
            get_config=_get_config,
            run_scan=controller.run_idle_tick,
        )

        def _idle_tick(_run: Any = None) -> Any:
            if stop_event.is_set():
                return None
            return cadence_gate.maybe_run(_run, source="idle_task")

        # Register native idle task at 1.0h floor; shared _PeriodicCadenceGate enforces exact live
        # interval_hours both < 1h and >= 1h without duplicate scans (M07).
        ctx.register_idle_task(
            "comms_scan",
            _idle_tick,
            interval_hours=1.0,
            min_idle_hours=max(0.05, float(_get_config().min_idle_hours)),
            first_run="defer",
        )
        poller_thread = _start_periodic_poller(cadence_gate, stop_event)
        _sync_realtime()

    def _cleanup() -> None:
        stop_event.set()
        controller.shutdown()
        idle_manager.stop(join_timeout=2.0)
        if poller_thread is not None and poller_thread.is_alive():
            poller_thread.join(timeout=2.0)
        store.shutdown()

    ctx.on_unload(_cleanup)
