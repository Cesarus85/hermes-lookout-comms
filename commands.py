"""Slash command (/comms) and CLI subcommand (hermes comms) + scan orchestration."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import hashlib
import threading
from typing import Any, Callable, Optional

from .analyzer import CommsFinding, analyze_comms_with_stats, suggest_vip_candidates
from .calendar_reader import list_google_calendars, read_upcoming_events
from .config import (
    VALID_MODES,
    CommsConfig,
    resolve_env_value,
    resolve_imap_account_secrets,
    run_in_profile_secret_scope,
)
from .imap_idle import IdleWatcherSnapshot
from .llm_triage import run_stage2_llm_triage
from .mail_reader import (
    find_binary,
    read_recent_headers_for_warmup,
    read_unread_mail,
    read_unread_mail_detailed,
)
from .store import CommsStore, format_timestamp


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
        self._scope_runner = scope_runner or run_in_profile_secret_scope
        self._scan_lock = threading.Lock()

    def _in_scope(self, fn: Callable[[], Any]) -> Any:
        return self._scope_runner(fn)

    def run_idle_tick(self, _run: Any = None) -> Optional[str]:
        def _tick() -> Optional[str]:
            cfg = self._get_config()
            if cfg.is_off:
                return None
            res = self._run_scan_scoped(force=False)
            if not res.new_findings:
                return f"0 new findings (mail={res.mail_backend}, cal={res.calendar_backend})"
            return f"{len(res.new_findings)} new finding(s), emitted={res.emitted_count}"

        return self._in_scope(_tick)

    def run_scan(self, *, force: bool = False) -> CommsScanResult:
        return self._in_scope(lambda: self._run_scan_scoped(force=force))

    def _run_scan_scoped(self, *, force: bool = False) -> CommsScanResult:
        with self._scan_lock:
            return self._run_scan_locked(force=force)

    def _run_scan_locked(self, *, force: bool = False) -> CommsScanResult:
        cfg = self._get_config()
        if cfg.is_off and not force:
            return CommsScanResult("off", 0, "off", 0, (), 0, 0, ())

        now_dt = self._now_provider()
        now_ts = int(now_dt.timestamp())
        errors: list[str] = []

        truncated_accounts: set[str] = set()
        if self._mail_reader is read_unread_mail:
            mails, mail_backend, mail_err, truncated_accounts = read_unread_mail_detailed(
                cfg.mail,
                now_dt=now_dt,
            )
        else:
            raw_mail_res = self._mail_reader(cfg.mail, now_dt=now_dt)
            if isinstance(raw_mail_res, tuple) and len(raw_mail_res) == 4:
                mails, mail_backend, mail_err, raw_trunc = raw_mail_res
                truncated_accounts = set(raw_trunc or ())
            else:
                mails, mail_backend, mail_err = raw_mail_res
        if mail_err:
            errors.append(f"Mail: {mail_err}")

        events, cal_backend, cal_err = self._calendar_reader(cfg.calendar, now_dt=now_dt)
        if cal_err:
            errors.append(f"Calendar: {cal_err}")

        accounts = cfg.mail.effective_accounts()
        multi_account = len(accounts) > 1
        try:
            self._store.prune_expired_watch_items(now_ts=now_ts)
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
        for wid in analyze_stats.matched_watch_ids:
            try:
                self._store.record_watch_match(wid, now_ts=now_ts)
            except Exception:
                pass

        triage_calls = 0
        triage_succeeded = 0
        triage_provider_errors = 0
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
                )
                triage_calls = triage_res.llm_calls
                triage_succeeded = triage_res.succeeded_calls
                triage_provider_errors = triage_res.provider_errors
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

        for f in findings:
            if len(new_items) >= cfg.max_findings_per_scan:
                break
            should_emit = cfg.is_active and self._emit_finding is not None
            row_id = self._store.record_if_new(
                fingerprint=f.fingerprint,
                source=f.source,
                title=f.title,
                reason=f.reason,
                suggested_action=f.suggested_action,
                emitted=False,
                source_key=f.source_key,
                expires_at=f.expires_at,
                now_ts=now_ts,
            )
            if row_id is None:
                skipped_dups += 1
                continue
            new_items.append(f)
            if should_emit and self._emit_finding is not None:
                try:
                    delivered = self._emit_finding(f.to_event_payload())
                    if _emission_delivered(delivered):
                        self._store.mark_emitted(row_id)
                        emitted_count += 1
                except Exception:
                    pass

        resolved_count = 0
        if cfg.is_active:
            resolved_count = self._auto_resolve_completed(
                cfg=cfg,
                mails=mails,
                mail_err=mail_err,
                truncated_accounts=truncated_accounts,
                now_ts=now_ts,
            )

        # ── Per-source degraded health tracking & auto-heal (v1.1) ────────
        health_new, health_emitted, health_resolved, degraded_sources = self._update_source_health(
            cfg=cfg,
            mail_backend=mail_backend,
            mail_err=mail_err,
            cal_backend=cal_backend,
            cal_err=cal_err,
            triage_attempted=bool(cfg.mail.llm_triage and analyze_stats.ambiguous_human_mails),
            triage_calls=triage_calls,
            triage_succeeded=triage_succeeded,
            triage_provider_errors=triage_provider_errors,
            triage_errors=triage_errors,
            now_ts=now_ts,
        )
        new_items.extend(health_new)
        emitted_count += health_emitted
        resolved_count += health_resolved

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
        triage_errors: list[str],
        now_ts: int,
    ) -> tuple[list[CommsFinding], int, int, list[str]]:
        """Track consecutive per-source failures, alert once at threshold, auto-heal on recovery."""
        threshold = int(cfg.degraded_alert_threshold)
        checks: list[tuple[str, str, Optional[str]]] = []
        if cfg.mail.enabled and mail_backend not in {"disabled", "none"}:
            checks.append(("mail", mail_backend, mail_err))
        if cfg.calendar.enabled and cal_backend not in {"disabled", "none"}:
            checks.append(("calendar", cal_backend, cal_err))
        if cfg.mail.llm_triage and triage_attempted:
            triage_failed = bool(
                triage_errors
                and (
                    triage_provider_errors > 0
                    or triage_calls == 0
                    or triage_succeeded == 0
                )
            )
            if triage_failed:
                checks.append(("ai_triage", "llm", "; ".join(triage_errors)))
            elif triage_succeeded > 0:
                checks.append(("ai_triage", "llm", None))

        alert_findings: list[CommsFinding] = []
        emitted = 0
        resolved = 0
        degraded_labels: list[str] = []

        for source_name, backend, err in checks:
            if err is None:
                prev_fp = self._store.record_source_ok(source_name, now_ts=now_ts)
                if prev_fp:
                    self._store.mark_resolved_by_fingerprints([prev_fp], now_ts=now_ts)
                    if cfg.is_active and self._emit_resolve is not None:
                        try:
                            self._emit_resolve({
                                "fingerprints": [prev_fp],
                                "reason": f"source_recovered:{source_name}",
                            })
                        except Exception:
                            pass
                    resolved += 1
                continue

            existing = self._store.get_source_health(source_name)
            ever_ok = bool(existing and existing.get("last_ok_at"))
            if _is_unconfigured_source_error(backend, err, ever_succeeded=ever_ok):
                continue

            row = self._store.record_source_failure(source_name, err, now_ts=now_ts)
            failures = int(row.get("consecutive_failures") or 0)
            already_alerted = bool(str(row.get("alert_fingerprint") or "").strip())
            if threshold > 0:
                suffix = ", alerted" if already_alerted else ""
                degraded_labels.append(f"{source_name} ({failures}/{threshold}{suffix})")
            else:
                degraded_labels.append(f"{source_name} ({failures}× failed)")

            if threshold <= 0 or failures < threshold or already_alerted:
                continue

            label, hint = _SOURCE_HEALTH_META.get(
                source_name,
                (source_name, "Run `/comms doctor` to inspect the degraded source."),
            )
            first_failed_at = int(row.get("first_failed_at") or now_ts)
            since_str = format_timestamp(first_failed_at)
            fp = hashlib.sha256(
                f"source_health:{source_name}:{first_failed_at}".encode("utf-8")
            ).hexdigest()[:32]
            err_short = str(err).strip()[:160]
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
            row_id = self._store.record_if_new(
                fingerprint=finding.fingerprint,
                source=finding.source,
                title=finding.title,
                reason=finding.reason,
                suggested_action=finding.suggested_action,
                emitted=False,
                source_key=finding.source_key,
                expires_at=None,
                now_ts=now_ts,
            )
            if row_id is not None:
                alert_findings.append(finding)
            if cfg.is_active:
                delivered = False
                if self._emit_finding is not None:
                    try:
                        delivered = _emission_delivered(self._emit_finding(finding.to_event_payload()))
                    except Exception:
                        delivered = False
                if delivered:
                    if row_id is not None:
                        self._store.mark_emitted(row_id)
                    emitted += 1
                    self._store.mark_source_alerted(source_name, alert_fingerprint=fp, now_ts=now_ts)
                    degraded_labels[-1] = f"{source_name} ({failures}/{threshold}, alerted)"
                elif not self._has_proactive_core():
                    self._store.mark_source_alerted(source_name, alert_fingerprint=fp, now_ts=now_ts)
                    degraded_labels[-1] = f"{source_name} ({failures}/{threshold}, alerted)"
                else:
                    # Delivery failed while lookout core is present -> allow clean retry next scan
                    if row_id is not None:
                        self._store.delete_finding(row_id)
                    if alert_findings and alert_findings[-1].fingerprint == finding.fingerprint:
                        alert_findings.pop()

        return alert_findings, emitted, resolved, degraded_labels

    def _auto_resolve_completed(
        self,
        *,
        cfg: CommsConfig,
        mails: list[Any],
        mail_err: Optional[str],
        truncated_accounts: set[str],
        now_ts: int,
    ) -> int:
        """Auto-resolve findings whose mail was read or whose calendar event has ended.

        Fail-safe: mail auto-resolve runs ONLY when the mail scan finished with zero errors,
        guards against page-size overflow (``truncated_accounts`` / ``max_messages``), and
        NEVER assumes an unread email was read solely because it aged past ``lookback_hours``.
        """
        unresolved = self._store.list_unresolved_emitted_findings()
        if not unresolved:
            return 0

        mail_scan_clean = cfg.mail.enabled and mail_err is None
        active_mail_keys: set[str] = set()
        acct_unread_counts: dict[str, int] = {}
        if mail_scan_clean:
            for m in mails:
                if not getattr(m, "unread", False):
                    continue
                acct = (getattr(m, "account_label", "") or "").strip() or "default"
                acct_unread_counts[acct] = acct_unread_counts.get(acct, 0) + 1
                mid = str(getattr(m, "msg_id", "") or "").strip()
                if mid:
                    active_mail_keys.add(f"{acct}:{mid}")

        configured_acct_labels = {(a.strip() or "default") for a in cfg.mail.effective_accounts()}
        lookback_secs = max(1, cfg.mail.lookback_hours) * 3600
        safe_lookback_window = max(0, lookback_secs - 1800)

        resolve_ids: list[int] = []
        resolve_fps: list[str] = []
        for row in unresolved:
            src = str(row.get("source") or "")
            exp = row.get("expires_at")
            is_done = False

            # Past calendar event (or mail_calendar clash whose event already ended)
            if exp is not None and int(exp) < now_ts:
                is_done = True

            # Mail read/archived (only when mail scan succeeded cleanly, account was NOT truncated,
            # and finding is still comfortably inside the lookback window)
            if not is_done and mail_scan_clean and src in {"mail", "mail_calendar"}:
                skey = str(row.get("source_key") or "").strip()
                if skey:
                    acct = skey.split(":", 1)[0] if ":" in skey else "default"
                    if acct in configured_acct_labels:
                        not_truncated = (
                            acct not in truncated_accounts
                            and acct_unread_counts.get(acct, 0) < cfg.mail.max_messages
                        )
                        age_secs = now_ts - int(row.get("created_at") or now_ts)
                        within_lookback = age_secs < safe_lookback_window
                        if not_truncated and within_lookback and skey not in active_mail_keys:
                            is_done = True

            if is_done:
                resolve_ids.append(int(row["id"]))
                fp = str(row.get("fingerprint") or "").strip()
                if fp:
                    resolve_fps.append(fp)

        if not resolve_ids:
            return 0
        if resolve_fps and self._emit_resolve is not None:
            try:
                self._emit_resolve({"fingerprints": resolve_fps, "reason": "read_or_past"})
            except Exception:
                return 0
        self._store.mark_resolved(resolve_ids, now_ts=now_ts)
        return len(resolve_ids)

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
                return f"Current fallback scan interval: `{self._get_config().interval_hours}h` (e.g. `/comms interval 0.5`)."
            try:
                hours = float(tokens[1].replace(",", "."))
            except ValueError:
                return "Please provide hours as a number (e.g. `/comms interval 0.5` for 30 min)."
            if hours < 0.25 or hours > 168.0:
                return "Allowed range: `0.25` (15 min) to `168` hours."
            self._set_config("interval_hours", hours)
            mins = int(round(hours * 60))
            return f"Scan interval set to **`{hours}h`** ({mins} min)."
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
                return f"Calendar discovery failed: {err}"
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
            idx = 1
            while idx < len(args):
                tok = args[idx]
                if tok in {"--days", "-d"} and idx + 1 < len(args) and args[idx + 1].isdigit():
                    expire_days = max(0, min(int(args[idx + 1]), 365))
                    idx += 2
                    continue
                if tok.lower().startswith("days=") and tok.split("=", 1)[1].isdigit():
                    expire_days = max(0, min(int(tok.split("=", 1)[1]), 365))
                    idx += 1
                    continue
                pattern_parts.append(tok)
                idx += 1
            pattern = " ".join(pattern_parts).strip()
            if not pattern:
                return "Usage: `/comms watch add <keywords/sender> [--days N]`"
            wid, created = self._store.add_watch_item(pattern, expire_days=expire_days, now_ts=now_ts)
            verb = "Added" if created else "Updated"
            exp_desc = f"for `{expire_days}d`" if expire_days > 0 else "without expiry"
            return (
                f"{verb} mail watch item `#{wid}`: **`{pattern}`** ({exp_desc}, `[HIGH]` priority, 0 tokens)."
            )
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
                f"- Per-scan cap: `{cfg.max_llm_triage_per_scan}` uncached ambiguous human mail(s) (batched 1 call/scan) | Cached decisions: `{cached}` | Host LLM: {llm_ready}",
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
        cfg = self._get_config().mail
        if not cfg.enabled:
            return "Email scanning is currently `off`. Enable it with `/comms mail on` first."
        limit = 100
        if args and args[0].isdigit():
            limit = max(10, min(int(args[0]), 200))
        headers, backend, err = self._in_scope(lambda: self._warmup_reader(cfg, limit=limit, now_dt=self._now_provider()))
        if err and not headers:
            return f"Warmup failed ({backend}): {err}"
        candidates = suggest_vip_candidates(
            headers,
            existing_vips=cfg.vip_senders,
            existing_ignores=cfg.ignore_senders,
            min_count=2,
            limit=10,
        )
        if not candidates:
            note = f"\n*(Note: {err})*" if err else ""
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
        if err:
            lines.append(f"*(Partial note: {err})*")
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
        return "\n".join([
            f"**hermes-lookout-comms** (profile `{self._profile_name_provider()}`)",
            f"- Mode: `{cfg.mode}` | Event bridge: {bridge}",
            f"- Email (read-only): `{'on' if cfg.mail.enabled else 'off'}` (backend={cfg.mail.backend}, accounts={accts}, vip={len(cfg.mail.vip_senders)}, ignore={len(cfg.mail.ignore_senders)}, watch={watch_count})",
            f"- Stage 2 AI header triage (opt-in): `{triage_desc}`",
            f"- Realtime email (`IMAP IDLE`): {self._format_realtime_summary(cfg)}",
            f"- Calendar (read-only): `{'on' if cfg.calendar.enabled else 'off'}` (backend={cfg.calendar.backend}, calendars=[{cal_ids}], lookahead={cfg.calendar.lookahead_hours}h)",
            f"- Source health: `{self._format_health_summary(cfg)}`",
            f"- Recorded findings: `{self._store.count_findings()}` | Fallback interval: `{cfg.interval_hours}h`",
        ])

    def format_scan(self, res: CommsScanResult) -> str:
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
            f"- New findings: `{len(res.new_findings)}` | Emitted to `hermes-lookout`: `{res.emitted_count}` "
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
            if r.get("resolved_at"):
                sent_tag = " ✓ resolved"
            elif r["emitted"]:
                sent_tag = " → sent to /lookout"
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
            f"  write_permissions:     NONE (strictly read-only: never sends mail, never sets \\Seen, never edits events)",
            f"  credentials_boundary:  Hermes secret_scope & managed oauth only (zero direct token/keychain/config file reads)",
            f"  foreign_files_mutated: none (SOUL.md, MEMORY.md, cron/jobs.json, auth.json untouched)",
        ])

    def run_teardown(self, *, purge: bool = False) -> str:
        self._store.close()
        lines = [f"Teardown hermes-lookout-comms for profile `{self._profile_name_provider()}`:"]
        if purge:
            removed = self._store.purge_data_dir()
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
        p_watch.add_argument("args", nargs="*")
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
