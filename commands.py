"""Slash command (/comms) and CLI subcommand (hermes comms) + scan orchestration."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import hashlib
import threading
from typing import Any, Callable, Optional
import uuid

from .analyzer import CommsFinding, analyze_comms_with_stats, suggest_vip_candidates
from .calendar_reader import list_google_calendars, read_upcoming_events
from .config import (
    VALID_MODES,
    CommsConfig,
    resolve_env_value,
    resolve_imap_account_secrets,
    run_in_profile_secret_scope,
    sanitize_error_message,
)
from .imap_idle import IdleWatcherSnapshot
from .llm_triage import run_stage2_llm_triage
from .mail_reader import (
    MailAccountSnapshot,
    find_binary,
    read_recent_headers_for_warmup,
    read_unread_mail,
    read_unread_mail_detailed,
    read_unread_mail_snapshot,
)
from .store import CommsStore, StoreClosedError, format_timestamp


@dataclass(frozen=True)
class CommsScanResult:
    mail_backend: str
    mail_count: int
    calendar_backend: str
    calendar_count: int
    new_findings: tuple[CommsFinding, ...]
    emitted_count: int
    skipped_duplicates: int
    errors: tuple[str, ...]
    resolved_count: int = 0
    filter_summary: str = ""
    triage_calls: int = 0
    triage_cache_hits: int = 0
    triage_promoted: int = 0
    triage_skipped_cap: int = 0
    triage_skipped_privacy: int = 0
    degraded_sources: tuple[str, ...] = ()


_UNCONFIGURED_ERROR_MARKERS = (
    "not signed in",
    "no email backend configured",
    "no calendar backend configured",
    "missing profile secrets",
    "no ics files",
    "binary not found",
    "not configured",
    "unavailable in this context",
)

_PRIORITY_RANK: dict[str, int] = {"high": 0, "normal": 1, "low": 2}

_SOURCE_HEALTH_META: dict[str, tuple[str, str]] = {
    "mail": (
        "Email",
        "Run `/comms doctor` to verify IMAP credentials (`LOOKOUT_IMAP_*`) or mail backend connectivity.",
    ),
    "calendar": (
        "Calendar",
        "Run `/comms doctor` or re-authenticate via `hermes auth add hermes-lookout-comms:google-calendar`.",
    ),
    "ai_triage": (
        "AI Header Triage",
        "Check `auxiliary.lookout_mail_triage` model configuration or run `/comms triage status`.",
    ),
}


def _is_unconfigured_source_error(backend: str, error: Optional[str], *, ever_succeeded: bool) -> bool:
    if backend in {"none", "disabled"}:
        return True
    if not error or ever_succeeded:
        return False
    segments = [seg.strip().lower() for seg in str(error).split(" | ") if seg.strip()]
    if not segments:
        return False
    return all(any(marker in seg for marker in _UNCONFIGURED_ERROR_MARKERS) for seg in segments)


def _emission_delivered(result: Any) -> bool:
    if isinstance(result, bool):
        return result
    if isinstance(result, int):
        return result > 0
    return bool(result)


class CommsController:
    """Orchestrates strictly read-only mail & calendar scans, event emission, and teardown."""

    def __init__(
        self,
        *,
        store: CommsStore,
        get_config: Callable[[], CommsConfig],
        set_config: Callable[[str, Any], None],
        profile_name_provider: Callable[[], str],
        emit_finding: Optional[Callable[[dict[str, Any]], int]] = None,
        emit_resolve: Optional[Callable[[dict[str, Any]], int]] = None,
        has_proactive_core: Optional[Callable[[], bool]] = None,
        mail_reader: Callable[..., Any] = read_unread_mail,
        warmup_reader: Callable[..., Any] = read_recent_headers_for_warmup,
        calendar_reader: Callable[..., Any] = read_upcoming_events,
        calendar_lister: Callable[..., Any] = list_google_calendars,
        now_provider: Optional[Callable[[], datetime]] = None,
        sync_realtime: Optional[Callable[[], None]] = None,
        idle_snapshot_provider: Optional[Callable[[], IdleWatcherSnapshot]] = None,
        idle_snapshots_provider: Optional[Callable[[], dict[str, IdleWatcherSnapshot]]] = None,
        llm_triage_caller: Optional[Callable[[str, str], Any]] = None,
        llm_triage_batch_caller: Optional[Callable[[Any], Any]] = None,
        has_llm_provider: Optional[Callable[[], bool]] = None,
        scope_runner: Optional[Callable[[Callable[[], Any]], Any]] = None,
        cred_scope_runner: Optional[Callable[[Callable[[], Any]], Any]] = None,
        stop_background: Optional[Callable[[], None]] = None,
        ack_required: bool = False,
    ) -> None:
        self._store = store
        self._get_config = get_config
        self._set_config = set_config
        self._profile_name_provider = profile_name_provider
        self._emit_finding = emit_finding
        self._emit_resolve = emit_resolve
        self._has_proactive_core = has_proactive_core or (lambda: False)
        self._mail_reader = mail_reader
        self._warmup_reader = warmup_reader
        self._calendar_reader = calendar_reader
        self._calendar_lister = calendar_lister
        self._now_provider = now_provider or (lambda: datetime.now().astimezone())
        self._sync_realtime = sync_realtime
        self._idle_snapshot_provider = idle_snapshot_provider
        self._idle_snapshots_provider = idle_snapshots_provider
        self._llm_triage_caller = llm_triage_caller
        self._llm_triage_batch_caller = llm_triage_batch_caller
        self._has_llm_provider = has_llm_provider or (lambda: llm_triage_caller is not None)
        self._scope_runner = scope_runner
        self._cred_scope_runner = cred_scope_runner
        self._stop_background = stop_background
        self._ack_required = bool(ack_required)
        self._scan_lock = threading.Lock()
        self._stopped = threading.Event()
        self._ack_lock = threading.Lock()
        self._deferred_finding_fps: set[str] = set()
        self._deferred_resolve_fps: set[str] = set()

    @property
    def is_stopped(self) -> bool:
        return self._stopped.is_set() or self._store.is_shutdown

    def shutdown(self) -> None:
        """Mark controller shut down so blocked scans outliving unload perform no late writes/emits (H11)."""
        self._stopped.set()

    def handle_core_ack(self, payload: Any) -> None:
        """Handle asynchronous ``hermes-lookout:ack`` events (positive, terminal, or negative) (R01/R07)."""
        if self.is_stopped or not isinstance(payload, dict):
            return
        kind = str(payload.get("kind") or "").strip().lower()
        status = str(payload.get("status") or "").strip().lower()
        delivery_id = str(payload.get("delivery_id") or "").strip()
        if not kind or not status:
            return
        now_ts = int(self._now_provider().timestamp())
        try:
            if kind == "finding":
                fp = str(payload.get("fingerprint") or "").strip()
                if fp:
                    outcome = self._store.apply_finding_ack(
                        fp,
                        status=status,
                        delivery_id=delivery_id,
                        now_ts=now_ts,
                    )
                    if outcome == "pending":
                        with self._ack_lock:
                            self._deferred_finding_fps.add(fp)
            elif kind == "resolve":
                fps = [str(x).strip() for x in (payload.get("fingerprints") or ()) if str(x or "").strip()]
                if fps:
                    updated = self._store.apply_resolve_ack(
                        fps,
                        status=status,
                        delivery_id=delivery_id,
                        now_ts=now_ts,
                    )
                    if updated > 0 and status in {"deferred_off", "error", "stopped"}:
                        with self._ack_lock:
                            self._deferred_resolve_fps.update(fps)
        except StoreClosedError:
            return
        except Exception:
            return

    def _in_scope(self, fn: Callable[[], Any], *, require_secret_scope: bool = False) -> Any:
        if require_secret_scope:
            if self._cred_scope_runner is not None:
                return self._cred_scope_runner(fn)
            if self._scope_runner is not None:
                return self._scope_runner(fn)
            return run_in_profile_secret_scope(fn, require_secret_scope=True)
        if self._scope_runner is not None:
            return self._scope_runner(fn)
        return run_in_profile_secret_scope(fn, require_secret_scope=False)

    def _scan_requires_secret_scope(self, cfg: CommsConfig, *, for_warmup: bool = False) -> bool:
        """Return True when live mail/calendar/warmup work depends on Hermes profile secrets (R16/A15)."""
        if for_warmup:
            return bool(
                cfg.mail.enabled
                and self._warmup_reader is read_recent_headers_for_warmup
                and cfg.mail.backend in {"imap", "auto"}
            )
        mail_needs = bool(
            cfg.mail.enabled
            and self._mail_reader is read_unread_mail
            and cfg.mail.backend in {"imap", "auto"}
        )
        cal_needs = bool(
            cfg.calendar.enabled
            and self._calendar_reader is read_upcoming_events
            and cfg.calendar.backend in {"ics", "auto"}
            and not cfg.calendar.ics_paths
        )
        return mail_needs or cal_needs

    def run_idle_tick(self, _run: Any = None) -> Optional[str]:
        if self.is_stopped:
            return None
        cfg = self._get_config()
        if cfg.is_off:
            return None
        need_sec = self._scan_requires_secret_scope(cfg)

        def _tick() -> Optional[str]:
            if self.is_stopped:
                return None
            live_cfg = self._get_config()
            if live_cfg.is_off:
                return None
            res = self._run_scan_scoped(force=False)
            if not res.new_findings:
                return f"0 new findings (mail={res.mail_backend}, cal={res.calendar_backend})"
            return f"{len(res.new_findings)} new finding(s), emitted={res.emitted_count}"

        return self._in_scope(_tick, require_secret_scope=need_sec)

    def run_scan(self, *, force: bool = False) -> CommsScanResult:
        if self.is_stopped:
            return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
        cfg = self._get_config()
        need_sec = self._scan_requires_secret_scope(cfg)
        return self._in_scope(lambda: self._run_scan_scoped(force=force), require_secret_scope=need_sec)

    def _run_scan_scoped(self, *, force: bool = False) -> CommsScanResult:
        with self._scan_lock:
            try:
                return self._run_scan_locked(force=force)
            except StoreClosedError:
                return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())

    def _run_scan_locked(self, *, force: bool = False) -> CommsScanResult:
        if self.is_stopped:
            return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
        cfg = self._get_config()
        if cfg.is_off and not force:
            return CommsScanResult("off", 0, "off", 0, (), 0, 0, ())

        now_dt = self._now_provider()
        now_ts = int(now_dt.timestamp())
        errors: list[str] = []

        truncated_accounts: set[str] = set()
        account_coverage: dict[str, MailAccountSnapshot] = {}
        if self._mail_reader is read_unread_mail:
            mails, mail_backend, mail_err, truncated_accounts, account_coverage = read_unread_mail_snapshot(
                cfg.mail,
                now_dt=now_dt,
            )
        else:
            raw_mail_res = self._mail_reader(cfg.mail, now_dt=now_dt)
            if isinstance(raw_mail_res, tuple) and len(raw_mail_res) == 5:
                mails, mail_backend, mail_err, raw_trunc, raw_cov = raw_mail_res
                truncated_accounts = set(raw_trunc or ())
                account_coverage = dict(raw_cov or {})
            elif isinstance(raw_mail_res, tuple) and len(raw_mail_res) == 4:
                mails, mail_backend, mail_err, raw_trunc = raw_mail_res
                truncated_accounts = set(raw_trunc or ())
            else:
                mails, mail_backend, mail_err = raw_mail_res
            # Build conservative per-account provenance snapshot for custom/mock readers.
            if cfg.mail.enabled and not account_coverage:
                folder = cfg.mail.folder or "INBOX"
                for acct in cfg.mail.effective_accounts():
                    label = acct.strip() or "default"
                    acct_complete = (mail_err is None) and (label not in truncated_accounts)
                    account_coverage[label] = MailAccountSnapshot(
                        account_label=label,
                        backend=mail_backend,
                        folder=folder,
                        complete=acct_complete,
                        authoritative_unseen_ids=None,
                    )
        if self.is_stopped:
            return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
        if mail_err:
            mail_err = sanitize_error_message(mail_err, max_len=220)
            errors.append(f"Mail: {mail_err}")

        events, cal_backend, cal_err = self._calendar_reader(cfg.calendar, now_dt=now_dt)
        if self.is_stopped:
            return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
        if cal_err:
            cal_err = sanitize_error_message(cal_err, max_len=220)
            errors.append(f"Calendar: {cal_err}")

        accounts = cfg.mail.effective_accounts()
        multi_account = len(accounts) > 1
        try:
            self._store.prune_expired_watch_items(now_ts=now_ts)
        except StoreClosedError:
            return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
        except Exception:
            pass
        active_watches = self._store.list_watch_items(include_expired=False, now_ts=now_ts)
        findings, analyze_stats = analyze_comms_with_stats(
            mails=mails,
            events=events,
            min_buffer_minutes=cfg.calendar.min_buffer_minutes,
            ignore_senders=cfg.mail.ignore_senders,
            vip_senders=cfg.mail.vip_senders,
            watch_items=active_watches,
            multi_account=multi_account,
            now_dt=now_dt,
        )
        if self.is_stopped:
            return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
        for wid, mfp in analyze_stats.matched_watch_hits:
            try:
                self._store.record_watch_match(wid, message_fp=mfp, now_ts=now_ts)
            except StoreClosedError:
                return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
            except Exception:
                pass

        triage_calls = 0
        triage_succeeded = 0
        triage_provider_errors = 0
        triage_parse_errors = 0
        triage_cache_hits = 0
        triage_promoted = 0
        triage_skipped_cap = 0
        triage_skipped_privacy = 0
        triage_errors: list[str] = []
        if cfg.mail.llm_triage and analyze_stats.ambiguous_human_mails:
            if self._llm_triage_caller is not None and self._has_llm_provider():
                triage_res = run_stage2_llm_triage(
                    analyze_stats.ambiguous_human_mails,
                    store=self._store,
                    llm_caller=self._llm_triage_caller,
                    batch_llm_caller=self._llm_triage_batch_caller,
                    max_calls=cfg.mail.max_llm_triage_per_scan,
                    privacy_gate=cfg.mail.triage_privacy_gate,
                    multi_account=multi_account,
                    now_ts=now_ts,
                    is_cancelled=lambda: self.is_stopped,
                )
                if self.is_stopped:
                    return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
                triage_calls = triage_res.llm_calls
                triage_succeeded = triage_res.succeeded_calls
                triage_provider_errors = triage_res.provider_errors
                triage_parse_errors = triage_res.parse_errors
                triage_cache_hits = triage_res.cache_hits
                triage_promoted = len(triage_res.findings)
                triage_skipped_cap = triage_res.skipped_cap
                triage_skipped_privacy = triage_res.skipped_privacy
                findings.extend(triage_res.findings)
                triage_errors.extend(triage_res.errors)
                errors.extend(triage_res.errors)
            else:
                msg = "AI triage enabled, but host ctx.llm is unavailable in this context."
                triage_errors.append(msg)
                errors.append(msg)

        # Stable priority sort before per-scan cap so high-priority alerts (VIP Mail, overlaps, clashes)
        # are never bumped past max_findings_per_scan by lower-priority items.
        findings.sort(key=lambda item: _PRIORITY_RANK.get(str(item.priority or "normal").lower(), 1))

        new_items: list[CommsFinding] = []
        emitted_count = 0
        skipped_dups = 0
        new_budget = 0
        retry_candidates: list[tuple[int, int, str, CommsFinding]] = []
        should_emit = cfg.is_active and self._emit_finding is not None

        def _dispatch_finding_row(row_id_val: int, emit_fp: str, finding_obj: CommsFinding) -> bool:
            """Persistent, ACK-aware finding emit helper shared across mail/calendar/health (R01/R07)."""
            if not should_emit or self._emit_finding is None or self.is_stopped:
                return False
            did = uuid.uuid4().hex[:16]
            if not self._store.begin_finding_delivery(row_id_val, delivery_id=did, now_ts=now_ts):
                return False
            payload = finding_obj.to_event_payload()
            payload["fingerprint"] = emit_fp
            payload["delivery_id"] = did
            with self._ack_lock:
                self._deferred_finding_fps.discard(emit_fp)
            try:
                delivered = _emission_delivered(self._emit_finding(payload))
            except Exception:
                self._store.revert_finding_delivery_to_pending(row_id_val, delivery_id=did)
                return False
            with self._ack_lock:
                was_deferred = emit_fp in self._deferred_finding_fps
                self._deferred_finding_fps.discard(emit_fp)
            if not delivered or was_deferred:
                self._store.revert_finding_delivery_to_pending(row_id_val, delivery_id=did)
                return False
            # A01: Persistently record that Core was notified (monotonic — survives later failed retries).
            self._store.mark_finding_dispatched(row_id_val, delivery_id=did)
            if not self._ack_required:
                self._store.mark_emitted(row_id_val, now_ts=now_ts)
            return True

        # Phase 1: Always ingest & deliver brand-new findings first so pending retries can NEVER starve
        # new urgent findings (R14).
        for f in findings:
            if self.is_stopped:
                return CommsScanResult("stopped", 0, "stopped", 0, (), 0, 0, ())
            row_id, is_new, existing_row = self._store.upsert_for_delivery(
                fingerprint=f.fingerprint,
                source=f.source,
                title=f.title,
                reason=f.reason,
                suggested_action=f.suggested_action,
                emitted=False,
                source_key=f.source_key,
                expires_at=f.expires_at,
                now_ts=now_ts,
                delivery_state="pending" if cfg.is_active else "recorded",
                message_ts=f.message_ts,
                source_backend=f.source_backend,
                source_account=f.source_account,
                source_folder=f.source_folder,
                source_event_id=f.source_event_id,
                sensitive=f.sensitive,
                legacy_fingerprints=f.legacy_fingerprints,
                insert_if_missing=(new_budget < cfg.max_findings_per_scan),
            )
            if row_id is None:
                continue

            if not is_new:
                assert existing_row is not None
                dstate = str(existing_row.get("delivery_state") or "")
                already_acked = (
                    dstate in {"acked", "terminal_declined"}
                    or (bool(int(existing_row.get("emitted") or 0)) and dstate != "in_flight")
                )
                already_resolved = existing_row.get("resolved_at") is not None
                if already_acked or already_resolved or not should_emit:
                    skipped_dups += 1
                    continue
                if f.expires_at is not None and int(f.expires_at) <= now_ts:
                    skipped_dups += 1
                    continue
                next_retry = int(existing_row.get("next_retry_at") or 0)
                is_due = (next_retry <= now_ts) or (force and not self._ack_required and dstate in {"recorded", "pending"})
                if not is_due:
                    skipped_dups += 1
                    continue
                emit_fp = str(existing_row.get("fingerprint") or f.fingerprint)
                retry_candidates.append((next_retry, row_id, emit_fp, f))
                continue

            if new_budget >= cfg.max_findings_per_scan:
                # Recorded locally as pending; eligible for delivery on the next scan without loss.
                continue
            new_items.append(f)
            new_budget += 1
            if _dispatch_finding_row(row_id, f.fingerprint, f):
                emitted_count += 1

        # Phase 2: Bounded retry pass for due pending / unacknowledged in_flight findings (R01/R14).
        if retry_candidates and should_emit and not self.is_stopped:
            retry_candidates.sort(key=lambda item: (item[0], item[1]))
            retried = 0
            for _next_r, row_id, emit_fp, f in retry_candidates:
                if self.is_stopped or retried >= cfg.max_findings_per_scan:
                    break
                retried += 1
                if _dispatch_finding_row(row_id, emit_fp, f):
                    emitted_count += 1

        resolved_count = 0
        if cfg.is_active and not self.is_stopped:
            self._auto_resolve_completed(
                cfg=cfg,
                mails=mails,
                mail_err=mail_err,
                truncated_accounts=truncated_accounts,
                account_coverage=account_coverage,
                now_ts=now_ts,
            )

        # ── Per-source degraded health tracking & auto-heal (v1.1 / R07) ──
        health_new, health_emitted, degraded_sources = self._update_source_health(
            cfg=cfg,
            mail_backend=mail_backend,
            mail_err=mail_err,
            cal_backend=cal_backend,
            cal_err=cal_err,
            triage_attempted=bool(cfg.mail.llm_triage and analyze_stats.ambiguous_human_mails),
            triage_calls=triage_calls,
            triage_succeeded=triage_succeeded,
            triage_provider_errors=triage_provider_errors,
            triage_parse_errors=triage_parse_errors,
            triage_errors=triage_errors,
            force=force,
            now_ts=now_ts,
        )
        new_items.extend(health_new)
        emitted_count += health_emitted

        if cfg.is_active and not self.is_stopped:
            resolved_count = self._flush_pending_resolves(now_ts=now_ts, force=force)

        return CommsScanResult(
            mail_backend=mail_backend,
            mail_count=len(mails),
            calendar_backend=cal_backend,
            calendar_count=len(events),
            new_findings=tuple(new_items),
            emitted_count=emitted_count,
            skipped_duplicates=skipped_dups,
            errors=tuple(errors),
            resolved_count=resolved_count,
            filter_summary=analyze_stats.format_summary(),
            triage_calls=triage_calls,
            triage_cache_hits=triage_cache_hits,
            triage_promoted=triage_promoted,
            triage_skipped_cap=triage_skipped_cap,
            triage_skipped_privacy=triage_skipped_privacy,
            degraded_sources=tuple(degraded_sources),
        )

    def _flush_pending_resolves(self, *, now_ts: int, force: bool = False) -> int:
        """Flush durably queued resolve events with ACK-aware state transitions and backoff (H07/R01/R14)."""
        if self.is_stopped:
            return 0
        pending = self._store.list_pending_resolves(
            now_ts=now_ts,
            include_not_due=(force and not self._ack_required),
        )
        if not pending:
            return 0
        if self._emit_resolve is None:
            fps_all = [str(r["fingerprint"]) for r in pending]
            self._store.complete_pending_resolves(fps_all)
            return len(fps_all)
        by_reason: dict[str, list[str]] = {}
        for row in pending:
            # Skip in_flight entries that are not yet due (prevents duplicate resolve bursts)
            if str(row.get("state") or "") == "in_flight" and int(row.get("next_retry_at") or 0) > now_ts:
                continue
            rsn = str(row.get("reason") or "read_or_past")
            by_reason.setdefault(rsn, []).append(str(row["fingerprint"]))
        flushed = 0
        for reason, fps in by_reason.items():
            if self.is_stopped or not fps:
                break
            did = uuid.uuid4().hex[:16]
            self._store.begin_pending_resolves_delivery(fps, delivery_id=did, now_ts=now_ts)
            with self._ack_lock:
                for fp in fps:
                    self._deferred_resolve_fps.discard(fp)
            try:
                res = self._emit_resolve({"fingerprints": fps, "reason": reason, "delivery_id": did})
            except Exception:
                self._store.revert_pending_resolves_to_pending(fps, delivery_id=did)
                continue
            with self._ack_lock:
                deferred_now = {fp for fp in fps if fp in self._deferred_resolve_fps}
                for fp in deferred_now:
                    self._deferred_resolve_fps.discard(fp)
            if not _emission_delivered(res):
                self._store.revert_pending_resolves_to_pending(fps, delivery_id=did)
                continue
            accepted = [fp for fp in fps if fp not in deferred_now]
            requeued = [fp for fp in fps if fp in deferred_now]
            if requeued:
                self._store.revert_pending_resolves_to_pending(requeued, delivery_id=did)
            if accepted:
                if not self._ack_required:
                    self._store.complete_pending_resolves(accepted)
                flushed += len(accepted)
        return flushed

    def _update_source_health(
        self,
        *,
        cfg: CommsConfig,
        mail_backend: str,
        mail_err: Optional[str],
        cal_backend: str,
        cal_err: Optional[str],
        triage_attempted: bool,
        triage_calls: int,
        triage_succeeded: int,
        triage_provider_errors: int,
        triage_parse_errors: int,
        triage_errors: list[str],
        force: bool = False,
        now_ts: int,
    ) -> tuple[list[CommsFinding], int, list[str]]:
        """Track consecutive per-source failures, alert once at threshold, auto-heal on clean recovery (R07)."""
        threshold = int(cfg.degraded_alert_threshold)
        checks: list[tuple[str, str, Optional[str]]] = []
        if cfg.mail.enabled and mail_backend not in {"disabled", "none"}:
            checks.append(("mail", mail_backend, mail_err))
        if cfg.calendar.enabled and cal_backend not in {"disabled", "none"}:
            checks.append(("calendar", cal_backend, cal_err))
        if cfg.mail.llm_triage and triage_attempted:
            # M05: Partial parse failure must NOT clear degraded health; only a clean error-free live
            # call recovers ai_triage. Cache-only / privacy-only scans leave health untouched.
            triage_failed = bool(
                triage_provider_errors > 0
                or triage_parse_errors > 0
                or (triage_errors and (triage_calls == 0 or triage_succeeded == 0))
            )
            if triage_failed:
                checks.append(("ai_triage", "llm", "; ".join(triage_errors) or "AI triage failed"))
            elif triage_calls > 0 and triage_succeeded > 0 and not triage_errors:
                checks.append(("ai_triage", "llm", None))

        alert_findings: list[CommsFinding] = []
        emitted = 0
        degraded_labels: list[str] = []

        for source_name, backend, err in checks:
            if self.is_stopped:
                break
            if err is None:
                # R07: Always enqueue recovery resolve atomically if the previous alert was ever handed
                # off to Core — even during shadow mode (actual emit waits until mode == active!).
                self._store.record_source_ok(
                    source_name,
                    now_ts=now_ts,
                    enqueue_resolve=True,
                )
                continue

            existing = self._store.get_source_health(source_name)
            ever_ok = bool(existing and existing.get("last_ok_at"))
            if _is_unconfigured_source_error(backend, err, ever_succeeded=ever_ok):
                continue

            safe_err = sanitize_error_message(err, max_len=160)
            row = self._store.record_source_failure(source_name, safe_err, now_ts=now_ts)
            failures = int(row.get("consecutive_failures") or 0)
            existing_alert_fp = str(row.get("alert_fingerprint") or "").strip()
            if threshold > 0:
                suffix = ", alerted" if existing_alert_fp else ""
                degraded_labels.append(f"{source_name} ({failures}/{threshold}{suffix})")
            else:
                degraded_labels.append(f"{source_name} ({failures}× failed)")

            if threshold <= 0 or failures < threshold:
                continue

            label, hint = _SOURCE_HEALTH_META.get(
                source_name,
                (source_name, "Run `/comms doctor` to inspect the degraded source."),
            )
            first_failed_at = int(row.get("first_failed_at") or now_ts)
            since_str = format_timestamp(first_failed_at)
            fp = existing_alert_fp or hashlib.sha256(
                f"source_health:{source_name}:{first_failed_at}".encode("utf-8")
            ).hexdigest()[:32]
            err_short = safe_err
            finding = CommsFinding(
                fingerprint=fp,
                source="source_health",
                title=f"Source degraded: {label} ({failures}× failed since {since_str})",
                reason=f"{label} check failed {failures} consecutive time(s) since {since_str}. Last error: {err_short}",
                suggested_action=hint,
                match_text=f"source degraded {source_name} {label} {since_str} {err_short}",
                priority="high",
                source_key=f"health:{source_name}",
            )
            core_online = bool(self._has_proactive_core())
            init_state = "pending" if (cfg.is_active and core_online) else ("standalone" if cfg.is_active else "recorded")
            row_id, is_new, existing_f = self._store.upsert_for_delivery(
                fingerprint=finding.fingerprint,
                source=finding.source,
                title=finding.title,
                reason=finding.reason,
                suggested_action=finding.suggested_action,
                emitted=False,
                source_key=finding.source_key,
                expires_at=None,
                now_ts=now_ts,
                delivery_state=init_state,
            )
            if row_id is None:
                continue
            if is_new:
                alert_findings.append(finding)
            if not existing_alert_fp:
                self._store.mark_source_alerted(source_name, alert_fingerprint=fp, now_ts=now_ts)
                degraded_labels[-1] = f"{source_name} ({failures}/{threshold}, alerted)"

            if not cfg.is_active or self._emit_finding is None:
                continue
            if not core_online:
                # A06: Keep standalone health alerts distinct from acked deliveries so enabling Core
                # later while degradation persists immediately forwards the active alert!
                self._store.mark_finding_standalone(row_id)
                continue
            if not is_new and existing_f is not None:
                dstate = str(existing_f.get("delivery_state") or "")
                already_acked = (
                    dstate in {"acked", "terminal_declined"}
                    or (bool(int(existing_f.get("emitted") or 0)) and dstate != "in_flight")
                )
                if already_acked or existing_f.get("resolved_at") is not None:
                    continue
                next_r = int(existing_f.get("next_retry_at") or 0)
                if next_r > now_ts and dstate != "standalone" and not (
                    force and not self._ack_required and dstate in {"recorded", "pending"}
                ):
                    continue
            did = uuid.uuid4().hex[:16]
            if not self._store.begin_finding_delivery(row_id, delivery_id=did, now_ts=now_ts):
                continue
            payload = finding.to_event_payload()
            payload["delivery_id"] = did
            with self._ack_lock:
                self._deferred_finding_fps.discard(fp)
            try:
                delivered = _emission_delivered(self._emit_finding(payload))
            except Exception:
                delivered = False
            with self._ack_lock:
                was_deferred = fp in self._deferred_finding_fps
                self._deferred_finding_fps.discard(fp)
            if delivered and not was_deferred:
                # A01: Mark monotonic ever_dispatched so later failed retries never break recovery resolve!
                self._store.mark_finding_dispatched(row_id, delivery_id=did)
                if not self._ack_required:
                    self._store.mark_emitted(row_id, now_ts=now_ts)
                emitted += 1
            else:
                self._store.revert_finding_delivery_to_pending(row_id, delivery_id=did)
                if not self._has_proactive_core():
                    self._store.mark_finding_standalone(row_id, delivery_id=did)

        return alert_findings, emitted, degraded_labels

    @staticmethod
    def _folders_match(a: str, b: str) -> bool:
        fa = str(a or "").strip()
        fb = str(b or "").strip()
        if not fa or not fb:
            return False
        if fa.upper() == "INBOX" and fb.upper() == "INBOX":
            return True
        return fa == fb

    def _auto_resolve_completed(
        self,
        *,
        cfg: CommsConfig,
        mails: list[Any],
        mail_err: Optional[str],
        truncated_accounts: set[str],
        account_coverage: Mapping[str, MailAccountSnapshot],
        now_ts: int,
    ) -> int:
        """Auto-resolve findings whose mail was read or whose calendar event has ended.

        Fail-safe (H04/H05/M11/M12):
        - Keyset-paginates ALL unresolved rows so >200 old unresolvable rows never starve newer items.
        - Requires per-account complete scan provenance (matching backend + folder, no truncation/error).
        - Uses authoritative IMAP UNSEEN IDs when available, otherwise original message timestamp
          (``message_ts``) inside the lookback window — never discovery age ``created_at``.
        - Durably enqueues resolves in ``pending_resolves`` so transient bus failures never lose them.
        """
        active_mail_keys: set[str] = set()
        acct_unread_counts: dict[str, int] = {}
        if cfg.mail.enabled:
            for m in mails:
                if not getattr(m, "unread", False):
                    continue
                acct = (getattr(m, "account_label", "") or "").strip() or "default"
                acct_unread_counts[acct] = acct_unread_counts.get(acct, 0) + 1
                mid = str(getattr(m, "msg_id", "") or "").strip()
                if mid:
                    active_mail_keys.add(f"{acct}:{mid}")

        lookback_secs = max(1, cfg.mail.lookback_hours) * 3600
        safe_lookback_window = max(0, lookback_secs - 1800)

        resolve_ids: list[int] = []
        resolve_fps: list[str] = []
        after_id = 0
        page_size = 200
        while not self.is_stopped:
            batch = self._store.list_unresolved_emitted_findings(limit=page_size, after_id=after_id)
            if not batch:
                break
            after_id = int(batch[-1]["id"])
            for row in batch:
                src = str(row.get("source") or "")
                exp = row.get("expires_at")
                is_done = False

                # Past calendar event (or mail_calendar clash whose event already ended)
                if exp is not None and int(exp) < now_ts:
                    is_done = True

                # Mail read/archived (strict per-account provenance + completeness + message age!)
                if not is_done and cfg.mail.enabled and src in {"mail", "mail_calendar"}:
                    skey = str(row.get("source_key") or "").strip()
                    if skey:
                        acct = str(row.get("source_account") or "").strip() or (
                            skey.split(":", 1)[0] if ":" in skey else "default"
                        )
                        mid = skey.split(":", 1)[1] if ":" in skey else skey
                        cov = account_coverage.get(acct)
                        row_backend = str(row.get("source_backend") or "").strip()
                        row_folder = str(row.get("source_folder") or "").strip()
                        if (
                            cov is not None
                            and cov.complete
                            and acct not in truncated_accounts
                            and row_backend
                            and cov.backend == row_backend
                            and self._folders_match(row_folder, cov.folder)
                        ):
                            if cov.authoritative_unseen_ids is not None:
                                # R12: Treat missing or changed UIDVALIDITY epochs conservatively so
                                # an incomparable UID set can never cause false auto-resolves.
                                row_uv, _row_uid = mid.split(":", 1) if ":" in mid else ("", mid)
                                if row_uv:
                                    if cov.uidvalidity is not None and cov.uidvalidity == row_uv:
                                        if mid not in cov.authoritative_unseen_ids:
                                            is_done = True
                                else:
                                    if cov.uidvalidity is None:
                                        raw_msg_ts = row.get("message_ts")
                                        if raw_msg_ts is not None:
                                            msg_age_secs = now_ts - int(raw_msg_ts)
                                            if (-300 <= msg_age_secs < safe_lookback_window) and (mid not in cov.authoritative_unseen_ids):
                                                is_done = True
                            else:
                                not_at_page_cap = acct_unread_counts.get(acct, 0) < cfg.mail.max_messages
                                raw_msg_ts = row.get("message_ts")
                                if not_at_page_cap and raw_msg_ts is not None:
                                    msg_age_secs = now_ts - int(raw_msg_ts)
                                    within_lookback = (-300 <= msg_age_secs < safe_lookback_window)
                                    if within_lookback and skey not in active_mail_keys:
                                        is_done = True

                if is_done:
                    resolve_ids.append(int(row["id"]))

            if len(batch) < page_size:
                break

        if not resolve_ids:
            return 0
        # R06: Mark findings resolved AND enqueue pending_resolves in ONE atomic SQLite transaction!
        resolved_n, _fps = self._store.mark_resolved_and_enqueue(
            resolve_ids,
            reason="read_or_past",
            enqueue_resolve=True,
            now_ts=now_ts,
        )
        return resolved_n

    # ── Slash command (/comms) ────────────────────────────────────────────

    def handle_slash(self, raw_args: str = "", **_kwargs: Any) -> str:
        tokens = [t for t in (raw_args or "").strip().split() if t]
        sub = tokens[0].lower() if tokens else "status"

        if sub == "status":
            return self.format_status()
        if sub in {"off", "shadow", "active"}:
            return self._switch_mode(sub)
        if sub == "mode":
            if len(tokens) < 2:
                return f"Current mode: `{self._get_config().mode}` (allowed: `off | shadow | active`)"
            return self._switch_mode(tokens[1].lower())
        if sub == "scan":
            return self.format_scan(self.run_scan(force=True))
        if sub == "inbox":
            if len(tokens) >= 2 and tokens[1].lower() == "clear":
                count = self._store.clear_findings()
                return f"Cleared {count} recorded mail/calendar finding(s)."
            return self.format_inbox()
        if sub == "mail":
            return self._handle_mail(tokens[1:])
        if sub == "vip":
            return self._handle_sender_list("vip", tokens[1:])
        if sub == "ignore":
            return self._handle_sender_list("ignore", tokens[1:])
        if sub == "watch":
            return self._handle_watch(tokens[1:])
        if sub == "warmup":
            return self._handle_warmup(tokens[1:])
        if sub == "realtime":
            return self._handle_realtime(tokens[1:])
        if sub == "triage":
            return self._handle_triage(tokens[1:])
        if sub == "calendar":
            return self._handle_calendar(tokens[1:])
        if sub == "interval":
            if len(tokens) < 2:
                cur_h = float(self._get_config().interval_hours)
                whole_idle = cur_h >= 1.0 and abs(cur_h - round(cur_h)) < 1e-6
                sched_note = (
                    "native `idle_task` (honors `min_idle_hours`)"
                    if whole_idle
                    else "exact background poller (Hermes exposes no sub-hour idle API; `min_idle_hours` applies to whole-hour intervals >= 1h)"
                )
                return f"Current fallback scan interval: `{cur_h}h` ({sched_note}; e.g. `/comms interval 0.5`)."
            try:
                hours = float(tokens[1].replace(",", "."))
            except ValueError:
                return "Please provide hours as a number (e.g. `/comms interval 0.5` for 30 min)."
            if hours < 0.25 or hours > 168.0:
                return "Allowed range: `0.25` (15 min) to `168` hours."
            self._set_config("interval_hours", hours)
            mins = int(round(hours * 60))
            whole_idle = hours >= 1.0 and abs(hours - round(hours)) < 1e-6
            mode_note = (
                "via native `idle_task` (honors `min_idle_hours`)"
                if whole_idle
                else "via exact background poller (`min_idle_hours` applies to whole-hour intervals >= 1h)"
            )
            return f"Scan interval set to **`{hours}h`** ({mins} min, {mode_note})."
        if sub == "doctor":
            return self.format_doctor()
        if sub == "health":
            return self._handle_health(tokens[1:])
        return self._format_help()

    def _handle_health(self, args: list[str]) -> str:
        cfg = self._get_config()
        if not args or args[0].lower() in {"status", "show", "list"}:
            return self._format_health_detail(cfg)
        sub = args[0].lower()
        if sub == "reset":
            cleared = self._store.clear_source_health()
            return f"Reset source health counters ({cleared} tracked source(s) cleared)."
        if sub == "threshold":
            if len(args) < 2:
                cur = "off" if cfg.degraded_alert_threshold == 0 else f"{cfg.degraded_alert_threshold} consecutive failure(s)"
                return f"Current degraded alert threshold: `{cur}` (usage: `/comms health threshold <0..50>`)."
            raw = args[1].strip().lower()
            if raw in {"off", "0", "none"}:
                self._set_config("degraded_alert_threshold", 0)
                return "Degraded source health alerts are now **disabled** (`0`)."
            if not raw.isdigit() or not (1 <= int(raw) <= 50):
                return "Please provide an integer between `0` (disabled) and `50`."
            val = int(raw)
            self._set_config("degraded_alert_threshold", val)
            return f"Degraded source health alert threshold set to **`{val}` consecutive failure(s)**."
        return "Usage: `/comms health [status | threshold <0..50> | reset]`"

    def _format_health_summary(self, cfg: CommsConfig) -> str:
        rows = self._store.list_source_health()
        thr = cfg.degraded_alert_threshold
        if not rows:
            return f"ok (no failures; alert threshold={thr if thr else 'off'})"
        degraded = [r for r in rows if int(r.get("consecutive_failures") or 0) > 0]
        if not degraded:
            names = ", ".join(str(r["source_name"]) for r in rows)
            return f"all ok ({names}; alert threshold={thr if thr else 'off'})"
        parts = []
        for r in degraded:
            fails = int(r["consecutive_failures"])
            alerted = ", alerted" if str(r.get("alert_fingerprint") or "").strip() else ""
            ratio = f"{fails}/{thr}" if thr > 0 else f"{fails}×"
            parts.append(f"{r['source_name']}=degraded ({ratio}{alerted})")
        return ", ".join(parts)

    def _format_health_detail(self, cfg: CommsConfig) -> str:
        rows = self._store.list_source_health()
        thr = cfg.degraded_alert_threshold
        lines = [
            f"**Source Health** (alert threshold: `{'off' if thr == 0 else f'{thr} consecutive failures'}`)",
        ]
        if not rows:
            lines.append("- No scans recorded yet. Run `/comms scan` to initialize source health.")
            return "\n".join(lines)
        for r in rows:
            src = str(r["source_name"])
            fails = int(r.get("consecutive_failures") or 0)
            last_ok = format_timestamp(int(r["last_ok_at"])) if r.get("last_ok_at") else "never"
            if fails == 0:
                lines.append(f"- `{src}`: **ok** (last clean scan: {last_ok})")
            else:
                alerted = " · **alert active**" if str(r.get("alert_fingerprint") or "").strip() else ""
                err = str(r.get("last_error") or "unknown error")
                lines.append(f"- `{src}`: **degraded** ({fails}× failed{alerted}, last ok: {last_ok}) — `{err}`")
        return "\n".join(lines)

    def _trigger_realtime_sync(self) -> None:
        if self._sync_realtime is not None:
            try:
                self._sync_realtime()
            except Exception:
                pass

    def _handle_sender_list(self, kind: str, args: list[str]) -> str:
        cfg = self._get_config().mail
        is_vip = kind == "vip"
        config_key = "mail.vip_senders" if is_vip else "mail.ignore_senders"
        current = list(cfg.vip_senders if is_vip else cfg.ignore_senders)
        label = "VIP Senders" if is_vip else "Ignored Senders"
        hint = (
            "always pass through even without subject keywords"
            if is_vip
            else "are always dropped even with urgent subjects"
        )

        if not args or args[0].lower() == "list":
            if not current:
                return (
                    f"No {label} configured (entries {hint}).\n"
                    f"Usage: `/comms {kind} [list | add <address/domain> | remove <address/domain> | clear]`"
                )
            lines = [f"**{label} ({len(current)}):** *(entries {hint})*"]
            for entry in current:
                lines.append(f"- `{entry}`")
            return "\n".join(lines)

        action = args[0].lower()
        if action == "clear":
            self._set_config(config_key, [])
            return f"Cleared all {label}."
        if action == "add" and len(args) >= 2:
            pattern = " ".join(args[1:]).strip().lower()
            if not pattern:
                return f"Usage: `/comms {kind} add <address/domain>`"
            if pattern not in current:
                current.append(pattern)
                self._set_config(config_key, current)
            return f"Added `{pattern}` to **{label}** (active: `{len(current)}`)."
        if action == "remove" and len(args) >= 2:
            pattern = " ".join(args[1:]).strip().lower()
            if pattern not in current:
                return f"`{pattern}` was not in {label}."
            updated = [x for x in current if x != pattern]
            self._set_config(config_key, updated)
            return f"Removed `{pattern}` from **{label}**."
        return f"Usage: `/comms {kind} [list | add <address/domain> | remove <address/domain> | clear]`"

    def _handle_mail(self, args: list[str]) -> str:
        cfg = self._get_config().mail
        if not args:
            accts = ", ".join(a or "default" for a in cfg.effective_accounts())
            return (
                f"Read-only email scan: `{'on' if cfg.enabled else 'off'}` "
                f"(backend=`{cfg.backend}`, accounts=`{accts}`).\n"
                "Usage: `/comms mail <on|off|account <name>|accounts [list|add <name>|remove <name>|clear]>`"
            )
        action = args[0].lower()
        if action in {"on", "off"}:
            val = action == "on"
            self._set_config("mail.enabled", val)
            self._trigger_realtime_sync()
            return f"Read-only email scan is now **`{'on' if val else 'off'}`**."
        if action == "account" and len(args) >= 2:
            acct = args[1].strip()
            self._set_config("mail.accounts", [])
            self._set_config("mail.account", "" if acct.lower() == "default" else acct)
            self._trigger_realtime_sync()
            return f"Email account set to **`{acct}`**."
        if action == "accounts":
            return self._handle_mail_accounts(args[1:])
        return "Usage: `/comms mail <on|off|account <name>|accounts [list|add <name>|remove <name>|clear]>`"

    def _handle_mail_accounts(self, args: list[str]) -> str:
        cfg = self._get_config().mail
        effective = [a for a in cfg.effective_accounts() if a]
        if not args or args[0].lower() == "list":
            shown = effective if effective else ["default"]
            return (
                f"**Active Email Accounts ({len(shown)}):** `{', '.join(shown)}`\n"
                "Usage: `/comms mail accounts [list | add <name> | remove <name> | clear]`"
            )
        sub = args[0].lower()
        if sub == "clear":
            self._set_config("mail.accounts", [])
            self._trigger_realtime_sync()
            fallback = cfg.account or "default"
            return f"Cleared multi-account list (single account `{fallback}` remains active)."
        if sub == "add" and len(args) >= 2:
            name = args[1].strip()
            if not name:
                return "Usage: `/comms mail accounts add <name>`"
            if name.lower() == "default":
                self._set_config("mail.accounts", [])
                self._set_config("mail.account", "")
                self._trigger_realtime_sync()
                return "Reset to the single `default` email account."
            updated = list(effective)
            if name not in updated:
                updated.append(name)
            if len(updated) == 1:
                self._set_config("mail.account", updated[0])
                self._set_config("mail.accounts", [])
            else:
                self._set_config("mail.accounts", updated)
            self._trigger_realtime_sync()
            return f"Added email account **`{name}`** (active: `{', '.join(updated)}`)."
        if sub == "remove" and len(args) >= 2:
            name = args[1].strip()
            if name not in effective:
                return f"Account `{name}` was not in the active account list."
            updated = [a for a in effective if a != name]
            if len(updated) >= 2:
                self._set_config("mail.accounts", updated)
            elif len(updated) == 1:
                self._set_config("mail.accounts", [])
                self._set_config("mail.account", updated[0])
            else:
                self._set_config("mail.accounts", [])
                self._set_config("mail.account", "")
            self._trigger_realtime_sync()
            shown = ", ".join(updated) if updated else "default"
            return f"Removed email account **`{name}`** (active: `{shown}`)."
        return "Usage: `/comms mail accounts [list | add <name> | remove <name> | clear]`"

    def _handle_calendar(self, args: list[str]) -> str:
        cfg = self._get_config().calendar
        if not args or args[0].lower() == "list":
            lines = [
                f"**Calendars (read-only: `{'on' if cfg.enabled else 'off'}`, backend=`{cfg.backend}`):**",
                *[f"- `{cid}`" for cid in (cfg.calendar_ids or ("primary",))],
                "Usage: `/comms calendar <on|off|list|add <id>|remove <id>|discover>`",
            ]
            return "\n".join(lines)
        action = args[0].lower()
        if action in {"on", "off"}:
            val = action == "on"
            self._set_config("calendar.enabled", val)
            return f"Read-only calendar scan is now **`{'on' if val else 'off'}`**."
        if action == "add" and len(args) >= 2:
            cid = args[1].strip()
            if not cid:
                return "Usage: `/comms calendar add <calendar_id>`"
            current = list(cfg.calendar_ids or ("primary",))
            if cid not in current:
                current.append(cid)
                self._set_config("calendar.calendar_ids", current)
            return f"Added calendar **`{cid}`** (active: `{', '.join(current)}`)."
        if action == "remove" and len(args) >= 2:
            cid = args[1].strip()
            current = list(cfg.calendar_ids or ("primary",))
            if cid not in current:
                return f"Calendar `{cid}` was not in the active list."
            updated = [x for x in current if x != cid] or ["primary"]
            self._set_config("calendar.calendar_ids", updated)
            return f"Removed calendar **`{cid}`** (active: `{', '.join(updated)}`)."
        if action == "discover":
            cals, err = self._in_scope(lambda: self._calendar_lister(cfg, now_dt=self._now_provider()))
            if err:
                return f"Calendar discovery failed: {sanitize_error_message(err, max_len=180)}"
            if not cals:
                return "No readable Google Calendars found."
            active_set = set(cfg.calendar_ids)
            lines = [f"**Available Google Calendars ({len(cals)}, strictly read-only):**"]
            for c in cals:
                is_active = c["id"] in active_set or (c["primary"] == "true" and "primary" in active_set)
                badge = " *(active)*" if is_active else ""
                lines.append(f"- **{c['summary']}**{badge} — ID: `{c['id']}`")
            lines.append("Add via: `/comms calendar add <ID>`")
            return "\n".join(lines)
        return "Usage: `/comms calendar <on|off|list|add <id>|remove <id>|discover>`"

    def _handle_realtime(self, args: list[str]) -> str:
        cfg = self._get_config()
        if not args or args[0].lower() == "status":
            return f"Realtime email (`IMAP IDLE`, EXAMINE read-only): {self._format_realtime_summary(cfg)}"
        action = args[0].lower()
        if action not in {"on", "off"}:
            return "Usage: `/comms realtime on | off | status`"
        enabled = action == "on"
        self._set_config("mail.realtime_idle", enabled)
        self._trigger_realtime_sync()
        if enabled:
            return (
                "Realtime email watching (**`IMAP IDLE`**, strictly read-only via `EXAMINE INBOX`) is now **`on`**.\n"
                "New emails are detected within seconds (0 LLM tokens while idle; "
                "the periodic interval scan continues as a fallback for calendar & reconnects)."
            )
        return "Realtime email watching (`IMAP IDLE`) is now **`off`** (periodic interval scan continues)."

    def add_watch_item_validated(self, pattern: str, *, expire_days: Any = 30) -> tuple[bool, str]:
        """Validate and add a watch item with literal *pattern* separated from options (L01)."""
        clean_pattern = " ".join(str(pattern or "").strip().split())
        if not clean_pattern:
            return False, "Watch pattern must not be empty."
        if isinstance(expire_days, bool) or not isinstance(expire_days, int) or not (0 <= expire_days <= 365):
            return False, "Invalid --days value: must be an integer between 0 (no expiry) and 365."
        now_ts = int(self._now_provider().timestamp())
        self._store.prune_expired_watch_items(now_ts=now_ts)
        try:
            wid, created = self._store.add_watch_item(clean_pattern, expire_days=expire_days, now_ts=now_ts)
        except ValueError as exc:
            return False, str(exc)
        verb = "Added" if created else "Updated"
        exp_desc = f"for `{expire_days}d`" if expire_days > 0 else "without expiry"
        return (
            True,
            f"{verb} mail watch item `#{wid}`: **`{clean_pattern}`** ({exp_desc}, `[HIGH]` priority, 0 tokens).",
        )

    @staticmethod
    def _parse_days_int(raw: str) -> Optional[int]:
        text = str(raw or "").strip()
        if not text:
            return None
        try:
            val = int(text)
        except ValueError:
            return None
        if 0 <= val <= 365:
            return val
        return None

    def _handle_watch(self, args: list[str]) -> str:
        now_ts = int(self._now_provider().timestamp())
        self._store.prune_expired_watch_items(now_ts=now_ts)
        if not args or args[0].lower() == "list":
            items = self._store.list_watch_items(include_expired=False, now_ts=now_ts)
            if not items:
                return (
                    "No active mail watch items configured (0-token alerts when a matching email arrives).\n"
                    "Usage: `/comms watch [list | add <keywords/sender> [--days N] | remove <id|pattern> | clear]`"
                )
            lines = [f"**Active Mail Watch Items ({len(items)}):** *(always pass as `[HIGH]`, 0 LLM tokens)*"]
            for it in items:
                exp = format_timestamp(int(it["expires_at"])) if it.get("expires_at") else "no expiry"
                hits = int(it.get("matched_count") or 0)
                hit_note = f", matched {hits}×" if hits else ""
                lines.append(f"- `#{it['id']}` `{it['pattern']}` (expires: {exp}{hit_note})")
            return "\n".join(lines)

        action = args[0].lower()
        if action == "clear":
            cleared = self._store.clear_watch_items()
            return f"Cleared `{cleared}` active mail watch item(s)."
        if action == "add" and len(args) >= 2:
            expire_days = 30
            pattern_parts: list[str] = []
            literal_mode = False
            idx = 1
            while idx < len(args):
                tok = args[idx]
                if not literal_mode and tok == "--":
                    literal_mode = True
                    idx += 1
                    continue
                if not literal_mode and tok in {"--days", "-d"}:
                    if idx + 1 >= len(args):
                        return "Invalid --days option: missing integer value (allowed range: 0..365)."
                    parsed = self._parse_days_int(args[idx + 1])
                    if parsed is None:
                        return f"Invalid --days value `{args[idx + 1]}` (allowed range: 0..365)."
                    expire_days = parsed
                    idx += 2
                    continue
                if not literal_mode and (tok.lower().startswith("--days=") or tok.lower().startswith("-d=") or tok.lower().startswith("days=")):
                    raw_val = tok.split("=", 1)[1]
                    parsed = self._parse_days_int(raw_val)
                    if parsed is None:
                        return f"Invalid --days value `{raw_val}` (allowed range: 0..365)."
                    expire_days = parsed
                    idx += 1
                    continue
                pattern_parts.append(tok)
                idx += 1
            pattern = " ".join(pattern_parts).strip()
            if not pattern:
                return "Usage: `/comms watch add <keywords/sender> [--days N]`"
            _ok, msg = self.add_watch_item_validated(pattern, expire_days=expire_days)
            return msg
        if action in {"remove", "rm", "delete", "del"} and len(args) >= 2:
            ident = " ".join(args[1:]).strip()
            removed = self._store.remove_watch_item(ident)
            if removed <= 0:
                return f"Watch item `{ident}` was not found."
            return f"Removed watch item `{ident}`."
        return "Usage: `/comms watch [list | add <keywords/sender> [--days N] | remove <id|pattern> | clear]`"

    def _handle_triage(self, args: list[str]) -> str:
        cfg = self._get_config().mail
        cached = self._store.count_triage_cache()
        llm_ready = "ready (`ctx.llm`)" if self._has_llm_provider() else "unavailable in this context"
        privacy_state = "on (skips banking/PIN/password/medical headers)" if cfg.triage_privacy_gate else "off (local/trusted model)"
        if not args or args[0].lower() == "status":
            state = "on" if cfg.llm_triage else "off (0 tokens)"
            return "\n".join([
                f"**Optional Stage 2 AI Header Triage:** `{state}`",
                f"- Per-scan cap: `{cfg.max_llm_triage_per_scan}` uncached ambiguous mail(s) & provider call(s) (batched 1 call/scan) | Cached decisions: `{cached}` | Host LLM: {llm_ready}",
                f"- Privacy gate: `{privacy_state}`",
                "- Scope: strictly headers-only (`From` + `Subject`, never bodies); bulk, promo, OTP codes, VIP, Watch & Stage 1 matches never hit the LLM.",
                "- Model routing: follows Hermes default unless pinned under `auxiliary.lookout_mail_triage` in `config.yaml`.",
                "- Usage: `/comms triage <on|off|status|limit <1..20>|privacy <on|off>|clear-cache>`",
            ])

        action = args[0].lower()
        if action == "on":
            self._set_config("mail.llm_triage", True)
            return (
                "Optional Stage 2 **AI Header Triage** is now **`on`**.\n"
                f"- Strictly headers-only (`From` + `Subject`, never email bodies), batched into 1 LLM call/scan, cached per email in `comms.db`, "
                f"max `{cfg.max_llm_triage_per_scan}` uncached mail(s)/scan.\n"
                f"- Privacy gate: `{privacy_state}` (toggle with `/comms triage privacy on|off`).\n"
                "- Bulk/newsletters, promo subjects, routine OTP codes, VIPs, Watch items, and Stage 1 matches remain 0 tokens.\n"
                "- Run `/comms scan` to evaluate already-unread ambiguous emails right now (new arrivals are triaged automatically).\n"
                "- Tip: optionally pin a fast or local model under `auxiliary.lookout_mail_triage` in `config.yaml`."
            )
        if action == "off":
            self._set_config("mail.llm_triage", False)
            return "Optional Stage 2 **AI Header Triage** is now **`off`** (back to 100% 0-token Stage 1 deterministic rules)."
        if action == "privacy":
            if len(args) < 2 or args[1].lower() not in {"on", "off"}:
                return f"Current Stage 2 privacy gate: `{privacy_state}` (usage: `/comms triage privacy <on|off>`)."
            enabled = args[1].lower() == "on"
            self._set_config("mail.triage_privacy_gate", enabled)
            if enabled:
                return "Stage 2 AI triage **privacy gate** is now **`on`** (sensitive banking/PIN/password/medical headers stay local)."
            return "Stage 2 AI triage **privacy gate** is now **`off`** (all ambiguous headers may be sent to the configured triage model)."
        if action == "limit" and len(args) >= 2:
            try:
                val = int(args[1])
            except ValueError:
                return "Please provide an integer between `1` and `20` (e.g. `/comms triage limit 5`)."
            if val < 1 or val > 20:
                return "Allowed range for `max_llm_triage_per_scan`: `1` to `20`."
            self._set_config("mail.max_llm_triage_per_scan", val)
            return f"Stage 2 AI triage per-scan cap set to **`{val}`** uncached email(s)."
        if action in {"clear-cache", "clear_cache", "clear"}:
            cleared = self._store.clear_triage_cache()
            return f"Cleared `{cleared}` cached Stage 2 AI triage decision(s)."
        return "Usage: `/comms triage <on|off|status|limit <1..20>|privacy <on|off>|clear-cache>`"

    def _format_realtime_summary(self, cfg: CommsConfig) -> str:
        if not cfg.mail.realtime_idle:
            return "`off`"
        snaps = self._idle_snapshots_provider() if self._idle_snapshots_provider else None
        if snaps and len(snaps) > 1:
            parts: list[str] = []
            for acct, snap in snaps.items():
                label = acct or "default"
                if snap.connected:
                    parts.append(f"{label}: connected (`{snap.host}`, events={snap.events_seen})")
                elif snap.running:
                    err = f" ({snap.last_error[:60]})" if snap.last_error else ""
                    parts.append(f"{label}: connecting…{err}")
                else:
                    parts.append(f"{label}: inactive")
            return "`on` (" + "; ".join(parts) + ")"
        snap = self._idle_snapshot_provider() if self._idle_snapshot_provider else None
        if snap is None:
            return "`on` (configured)"
        if snap.connected:
            reconn = f", reconnects: `{snap.reconnects}`" if snap.reconnects else ""
            return f"`on` (connected: `{snap.host}` via `{snap.source}`, events: `{snap.events_seen}`{reconn})"
        if snap.running:
            err = f", note: {snap.last_error[:90]}" if snap.last_error else ""
            return f"`on` (connecting…{err})"
        return "`on` (waiting for `shadow`/`active` mode)"

    def _handle_warmup(self, args: list[str]) -> str:
        full_cfg = self._get_config()
        cfg = full_cfg.mail
        if not cfg.enabled:
            return "Email scanning is currently `off`. Enable it with `/comms mail on` first."
        limit = 100
        if args and args[0].isdigit():
            limit = max(10, min(int(args[0]), 200))
        need_sec = self._scan_requires_secret_scope(full_cfg, for_warmup=True)
        headers, backend, err = self._in_scope(
            lambda: self._warmup_reader(cfg, limit=limit, now_dt=self._now_provider()),
            require_secret_scope=need_sec,
        )
        safe_err = sanitize_error_message(err, max_len=180) if err else None
        if safe_err and not headers:
            return f"Warmup failed ({backend}): {safe_err}"
        candidates = suggest_vip_candidates(
            headers,
            existing_vips=cfg.vip_senders,
            existing_ignores=cfg.ignore_senders,
            min_count=2,
            limit=10,
        )
        if not candidates:
            note = f"\n*(Note: {safe_err})*" if safe_err else ""
            return (
                f"Scanned `{len(headers)}` recent envelope headers (`{backend}`, read-only, 0 LLM tokens) — "
                f"no new recurring human VIP candidates found (minimum 2 emails, excluding newsletters and existing rules).{note}"
            )
        lines = [
            f"**Suggested VIP Candidates (read-only header warmup, `{len(headers)}` envelopes via `{backend}`):**",
            "*(Strictly read-only — no bodies fetched, no read flags changed, nothing auto-added.)*",
        ]
        for idx, cand in enumerate(candidates, start=1):
            name_part = f"**{cand['name']}** — " if cand["name"] else ""
            lines.append(f"{idx}. {name_part}`{cand['email']}` ({cand['count']} emails)")
        lines.append("Promote any contact with `/comms vip add <email>` (or simply say: \"treat <email> as VIP\").")
        if safe_err:
            lines.append(f"*(Partial note: {safe_err})*")
        return "\n".join(lines)

    def _switch_mode(self, new_mode: str) -> str:
        if new_mode not in VALID_MODES:
            return f"Unknown mode `{new_mode}`. Allowed: `off`, `shadow`, `active`."
        self._set_config("mode", new_mode)
        self._trigger_realtime_sync()
        if new_mode == "active":
            bridge = "connected to `hermes-lookout`" if self._has_proactive_core() else "standalone (`/comms inbox`)"
            return f"hermes-lookout-comms is now **`active`** ({bridge})."
        return f"hermes-lookout-comms mode set to: **`{new_mode}`**."

    def format_status(self) -> str:
        cfg = self._get_config()
        bridge = "active (`hermes-lookout` loaded)" if self._has_proactive_core() else "standalone"
        accts = ", ".join(a or "default" for a in cfg.mail.effective_accounts())
        cal_ids = ", ".join(cfg.calendar.calendar_ids)
        triage_desc = (
            f"on (batched headers-only, max={cfg.mail.max_llm_triage_per_scan}/scan, privacy={'on' if cfg.mail.triage_privacy_gate else 'off'}, cached={self._store.count_triage_cache()})"
            if cfg.mail.llm_triage
            else "off (0 tokens)"
        )
        watch_count = self._store.count_watch_items(now_ts=int(self._now_provider().timestamp()))
        pending_res = self._store.count_pending_resolves()
        res_note = f" | Pending resolves: `{pending_res}`" if pending_res else ""
        return "\n".join([
            f"**hermes-lookout-comms** (profile `{self._profile_name_provider()}`)",
            f"- Mode: `{cfg.mode}` | Event bridge: {bridge}",
            f"- Email (read-only): `{'on' if cfg.mail.enabled else 'off'}` (backend={cfg.mail.backend}, accounts={accts}, vip={len(cfg.mail.vip_senders)}, ignore={len(cfg.mail.ignore_senders)}, watch={watch_count})",
            f"- Stage 2 AI header triage (opt-in): `{triage_desc}`",
            f"- Realtime email (`IMAP IDLE`): {self._format_realtime_summary(cfg)}",
            f"- Calendar (read-only): `{'on' if cfg.calendar.enabled else 'off'}` (backend={cfg.calendar.backend}, calendars=[{cal_ids}], lookahead={cfg.calendar.lookahead_hours}h)",
            f"- Source health: `{self._format_health_summary(cfg)}`",
            f"- Recorded findings: `{self._store.count_findings()}`{res_note} | Fallback interval: `{cfg.interval_hours}h`",
        ])

    def format_scan(self, res: CommsScanResult) -> str:
        # A18: Distinguish asynchronous scheduled dispatches (awaiting ack) from confirmed deliveries.
        if self._ack_required:
            emit_label = f"Dispatched to `hermes-lookout` (awaiting ack): `{res.emitted_count}`"
            resolved_part = (
                f" | Auto-resolves dispatched (awaiting ack): `{res.resolved_count}`"
                if res.resolved_count
                else ""
            )
        else:
            emit_label = f"Emitted to `hermes-lookout`: `{res.emitted_count}`"
            resolved_part = f" | Auto-resolved: `{res.resolved_count}`" if res.resolved_count else ""
        filtered_part = f" | Filtered: `{res.filter_summary}`" if res.filter_summary else ""
        triage_part = ""
        if (
            res.triage_calls
            or res.triage_cache_hits
            or res.triage_promoted
            or res.triage_skipped_cap
            or res.triage_skipped_privacy
        ):
            extra_notes: list[str] = []
            if res.triage_skipped_cap:
                extra_notes.append(f"{res.triage_skipped_cap} deferred")
            if res.triage_skipped_privacy:
                extra_notes.append(f"{res.triage_skipped_privacy} privacy-skipped")
            extra_str = (", " + ", ".join(extra_notes)) if extra_notes else ""
            triage_part = (
                f" | AI triage: `{res.triage_calls} call(s), {res.triage_cache_hits} cached, "
                f"{res.triage_promoted} promoted{extra_str}`"
            )
        lines = [
            "**Read-Only Mail & Calendar Scan complete**",
            f"- Email: checked `{res.mail_count}` unread (`{res.mail_backend}`) | "
            f"Calendar: checked `{res.calendar_count}` events (`{res.calendar_backend}`)",
            f"- New findings: `{len(res.new_findings)}` | {emit_label} "
            f"| Duplicates skipped: `{res.skipped_duplicates}`{resolved_part}{filtered_part}{triage_part}",
        ]
        if res.degraded_sources:
            lines.append("- Source health (degraded): `" + ", ".join(res.degraded_sources) + "`")
        if res.errors:
            lines.append("- Notes: " + " | ".join(res.errors))
        for f in res.new_findings:
            lines.append(f"- [{f.source}] **{f.title}** — {f.reason}")
        return "\n".join(lines)

    def format_inbox(self) -> str:
        rows = self._store.list_findings(limit=20)
        if not rows:
            return "No mail/calendar findings recorded yet. Run `/comms scan` to start a read-only scan."
        lines = [f"**Mail & Calendar Findings ({len(rows)}):**"]
        for r in rows:
            ts = format_timestamp(int(r["created_at"]))
            dstate = str(r.get("delivery_state") or "").strip().lower()
            if r.get("resolved_at"):
                sent_tag = " ✓ resolved"
            elif dstate == "terminal_declined":
                sent_tag = " ✗ declined in /lookout"
            elif dstate == "acked" or (r.get("emitted") and dstate not in {"in_flight", "pending", "standalone", "recorded"}):
                sent_tag = " → sent to /lookout"
            elif dstate == "in_flight":
                sent_tag = " ⏳ in-flight to /lookout (awaiting ack)"
            elif dstate == "pending":
                sent_tag = " ↻ pending retry to /lookout"
            elif dstate == "standalone":
                sent_tag = " (standalone — Core offline)"
            else:
                sent_tag = " (local/shadow only)"
            lines.append(f"- `#{r['id']}` [{r['source']}, {ts}]{sent_tag} **{r['title']}**\n  *Why:* {r['reason']}")
        return "\n".join(lines)

    def format_doctor(self) -> str:
        return self._in_scope(self._format_doctor_scoped)

    def _format_doctor_scoped(self) -> str:
        cfg = self._get_config()
        has_him = bool(find_binary("himalaya"))
        has_gog = bool(find_binary("gog"))
        eff_accounts = cfg.mail.effective_accounts()
        is_multi = len(eff_accounts) > 1
        imap_acct_status: list[str] = []
        imap_ready_count = 0
        for acct in eff_accounts:
            h, u, p, _port = resolve_imap_account_secrets(cfg.mail, acct, environ=None, multi_account=is_multi)
            ready = bool(h and u and p)
            if ready:
                imap_ready_count += 1
            imap_acct_status.append(f"{acct or 'default'}={'ok' if ready else 'missing'}")
        imap_summary = (
            f"{imap_ready_count}/{len(eff_accounts)} ({', '.join(imap_acct_status)})"
            if is_multi
            else str(imap_ready_count > 0)
        )
        has_ics_url = bool(resolve_env_value(None, cfg.calendar.ics_url_env))
        accts = ", ".join(a or "default" for a in eff_accounts)
        watch_count = self._store.count_watch_items(now_ts=int(self._now_provider().timestamp()))
        return "\n".join([
            f"hermes-lookout-comms doctor (profile: {self._profile_name_provider()})",
            f"  mode:                  {cfg.mode}",
            f"  data_dir:              {self._store.data_dir} (isolated plugin-data)",
            f"  lookout_core_bridge:   {'connected' if self._has_proactive_core() else 'standalone (hermes-lookout not loaded)'}",
            f"  mail_backends_found:   imap_secrets={imap_summary}, himalaya={has_him} (accounts=[{accts}]), gog={has_gog}",
            f"  sender_rules:          vip={len(cfg.mail.vip_senders)}, ignore={len(cfg.mail.ignore_senders)}, watch={watch_count}",
            f"  ai_header_triage:      {'on' if cfg.mail.llm_triage else 'off'} (batched From+Subject, max={cfg.mail.max_llm_triage_per_scan}/scan, privacy_gate={'on' if cfg.mail.triage_privacy_gate else 'off'}, cached={self._store.count_triage_cache()}, ctx.llm={'ready' if self._has_llm_provider() else 'unavailable'})",
            f"  cal_backends_found:    google_oauth=hermes-managed (`hermes auth add hermes-lookout-comms:google-calendar`, ids={list(cfg.calendar.calendar_ids)}), ics_url_secret={has_ics_url}, ics_paths={len(cfg.calendar.ics_paths)}, gog={has_gog}",
            f"  source_health:         {self._format_health_summary(cfg)}",
            f"  pending_resolves:      {self._store.count_pending_resolves()}",
            f"  write_permissions:     NONE (strictly read-only: never sends mail, never sets \\Seen, never edits events)",
            f"  credentials_boundary:  Hermes secret_scope & managed oauth only (zero direct token/keychain/config file reads)",
            f"  foreign_files_mutated: none (SOUL.md, MEMORY.md, cron/jobs.json, auth.json untouched)",
        ])

    def run_teardown(self, *, purge: bool = False) -> str:
        if self._stop_background is not None:
            try:
                self._stop_background()
            except Exception:
                pass
        self._store.close()
        lines = [f"Teardown hermes-lookout-comms for profile `{self._profile_name_provider()}`:"]
        if purge:
            self._stopped.set()
            removed = self._store.purge_data_dir()
            self._store.shutdown()
            lines.append(
                "- Isolated data directory `plugin-data/hermes-lookout-comms/` deleted completely."
                if removed
                else "- Data directory was already absent."
            )
        else:
            lines.append("- Data directory kept (pass `--purge` to delete it completely).")
        lines.append("- Next step if desired: `hermes plugins remove hermes-lookout-comms`")
        return "\n".join(lines)

    def _format_help(self) -> str:
        return "\n".join([
            "**`/comms` Commands (Read-Only Mail & Calendar):**",
            "- `/comms status` — status, backends, accounts, filters & IMAP IDLE",
            "- `/comms mode <off|shadow|active>` — switch mode (`active` forwards findings to `hermes-lookout`)",
            "- `/comms scan` — run a read-only scan immediately",
            "- `/comms inbox [clear]` — view or clear recorded findings",
            "- `/comms warmup [limit]` — read-only header scan suggesting recurring human VIP candidates (0 tokens)",
            "- `/comms vip [list|add <addr>|remove <addr>|clear]` — VIP senders (always pass through as `[HIGH]`)",
            "- `/comms ignore [list|add <addr>|remove <addr>|clear]` — ignored senders (always dropped)",
            "- `/comms watch [list|add <keywords/sender> [--days N]|remove <id|pattern>|clear]` — 0-token watch items (`[HIGH]` when matching mail arrives)",
            "- `/comms mail <on|off|account <name>|accounts [list|add|remove|clear]>` — manage email accounts",
            "- `/comms calendar <on|off|list|add <id>|remove <id>|discover>` — manage & discover calendars",
            "- `/comms realtime <on|off|status>` — realtime email via `IMAP IDLE` (`EXAMINE INBOX`, read-only)",
            "- `/comms triage <on|off|status|limit <1..20>|privacy <on|off>|clear-cache>` — optional Stage 2 batched AI header triage (`From` + `Subject` only, default `off`)",
            "- `/comms interval <hours>` — set fallback scan interval (e.g. `0.5` = 30 min)",
            "- `/comms health [status|threshold <0..50>|reset]` — inspect per-source degraded failure counters & alert threshold",
            "- `/comms doctor` — inspect detected backends & read-only guarantees",
        ])

    # ── CLI subcommand (hermes comms ...) ─────────────────────────────────

    def setup_cli(self, parser: argparse.ArgumentParser) -> None:
        sub = parser.add_subparsers(dest="comms_cmd")
        sub.add_parser("status", help="Show hermes-lookout-comms status")
        sub.add_parser("doctor", help="Inspect available read-only mail/calendar backends")
        p_hlth = sub.add_parser("health", help="Inspect/configure per-source degraded health alerts")
        p_hlth.add_argument("args", nargs="*")
        sub.add_parser("scan", help="Run a read-only mail & calendar scan immediately")
        p_inbox = sub.add_parser("inbox", help="Show or clear recorded mail/calendar findings")
        p_inbox.add_argument("action", nargs="?", default="", choices=["", "clear"])
        p_warm = sub.add_parser("warmup", help="Suggest VIP candidates from recent envelope headers (read-only, 0 tokens)")
        p_warm.add_argument("limit", nargs="?", default="100")
        p_mode = sub.add_parser("mode", help="Switch mode (off | shadow | active)")
        p_mode.add_argument("value", choices=sorted(VALID_MODES))
        p_iv = sub.add_parser("interval", help="Show or set fallback scan interval in hours (0.25..168)")
        p_iv.add_argument("hours", nargs="?", default="")
        p_vip = sub.add_parser("vip", help="Manage VIP senders (list | add | remove | clear)")
        p_vip.add_argument("args", nargs="*")
        p_ign = sub.add_parser("ignore", help="Manage ignored senders (list | add | remove | clear)")
        p_ign.add_argument("args", nargs="*")
        p_watch = sub.add_parser("watch", help="Manage 0-token mail watch items (list | add | remove | clear)")
        p_watch.add_argument("args", nargs=argparse.REMAINDER)
        p_mail = sub.add_parser("mail", help="Manage mail accounts (on | off | account | accounts)")
        p_mail.add_argument("args", nargs="*")
        p_cal = sub.add_parser("calendar", help="Manage calendars (on | off | list | add | remove | discover)")
        p_cal.add_argument("args", nargs="*")
        p_rt = sub.add_parser("realtime", help="Toggle read-only IMAP IDLE realtime watcher (on | off | status)")
        p_rt.add_argument("value", nargs="?", default="status", choices=["on", "off", "status"])
        p_tr = sub.add_parser("triage", help="Optional Stage 2 AI header triage (on | off | status | limit <N> | clear-cache)")
        p_tr.add_argument("args", nargs="*")
        p_td = sub.add_parser("teardown", help="Cleanly reset and optionally purge plugin data")
        p_td.add_argument("--purge", action="store_true", help="Delete plugin-data/hermes-lookout-comms/")

    def handle_cli(self, args: argparse.Namespace) -> int:
        cmd = getattr(args, "comms_cmd", None) or "status"
        if cmd == "status":
            print(self.format_status())
            return 0
        if cmd == "doctor":
            print(self.format_doctor())
            return 0
        if cmd == "health":
            print(self._handle_health([str(a) for a in getattr(args, "args", [])]))
            return 0
        if cmd == "scan":
            print(self.format_scan(self.run_scan(force=True)))
            return 0
        if cmd == "inbox":
            act = str(getattr(args, "action", "") or "").strip().lower()
            if act == "clear":
                print(self.handle_slash("inbox clear"))
            else:
                print(self.format_inbox())
            return 0
        if cmd == "interval":
            hrs = str(getattr(args, "hours", "") or "").strip()
            print(self.handle_slash(f"interval {hrs}" if hrs else "interval"))
            return 0
        if cmd == "warmup":
            print(self._handle_warmup([str(getattr(args, "limit", "100"))]))
            return 0
        if cmd == "mode":
            print(self._switch_mode(str(args.value)))
            return 0
        if cmd == "vip":
            print(self._handle_sender_list("vip", [str(a) for a in getattr(args, "args", [])]))
            return 0
        if cmd == "ignore":
            print(self._handle_sender_list("ignore", [str(a) for a in getattr(args, "args", [])]))
            return 0
        if cmd == "watch":
            print(self._handle_watch([str(a) for a in getattr(args, "args", [])]))
            return 0
        if cmd == "mail":
            print(self._handle_mail([str(a) for a in getattr(args, "args", [])]))
            return 0
        if cmd == "calendar":
            print(self._handle_calendar([str(a) for a in getattr(args, "args", [])]))
            return 0
        if cmd == "realtime":
            print(self._handle_realtime([str(getattr(args, "value", "status"))]))
            return 0
        if cmd == "triage":
            print(self._handle_triage([str(a) for a in getattr(args, "args", [])]))
            return 0
        if cmd == "teardown":
            print(self.run_teardown(purge=bool(getattr(args, "purge", False))))
            return 0
        print(self._format_help())
        return 0
