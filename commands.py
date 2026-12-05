"""Slash command (/comms) and CLI subcommand (hermes comms) + scan orchestration."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import os
from typing import Any, Callable, Optional

from .analyzer import CommsFinding, analyze_comms
from .calendar_reader import read_upcoming_events, resolve_google_token_path
from .config import VALID_MODES, CommsConfig
from .imap_idle import IdleWatcherSnapshot
from .mail_reader import find_binary, read_unread_mail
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
        has_proactive_core: Optional[Callable[[], bool]] = None,
        mail_reader: Callable[..., Any] = read_unread_mail,
        calendar_reader: Callable[..., Any] = read_upcoming_events,
        now_provider: Optional[Callable[[], datetime]] = None,
        sync_realtime: Optional[Callable[[], None]] = None,
        idle_snapshot_provider: Optional[Callable[[], IdleWatcherSnapshot]] = None,
    ) -> None:
        self._store = store
        self._get_config = get_config
        self._set_config = set_config
        self._profile_name_provider = profile_name_provider
        self._emit_finding = emit_finding
        self._has_proactive_core = has_proactive_core or (lambda: False)
        self._mail_reader = mail_reader
        self._calendar_reader = calendar_reader
        self._now_provider = now_provider or (lambda: datetime.now().astimezone())
        self._sync_realtime = sync_realtime
        self._idle_snapshot_provider = idle_snapshot_provider

    def run_idle_tick(self, _run: Any = None) -> Optional[str]:
        cfg = self._get_config()
        if cfg.is_off:
            return None
        res = self.run_scan(force=False)
        if not res.new_findings:
            return f"0 new findings (mail={res.mail_backend}, cal={res.calendar_backend})"
        return f"{len(res.new_findings)} new finding(s), emitted={res.emitted_count}"

    def run_scan(self, *, force: bool = False) -> CommsScanResult:
        cfg = self._get_config()
        if cfg.is_off and not force:
            return CommsScanResult("off", 0, "off", 0, (), 0, 0, ())

        now_dt = self._now_provider()
        now_ts = int(now_dt.timestamp())
        errors: list[str] = []

        mails, mail_backend, mail_err = self._mail_reader(cfg.mail, now_dt=now_dt)
        if mail_err:
            errors.append(f"Mail: {mail_err}")

        events, cal_backend, cal_err = self._calendar_reader(cfg.calendar, now_dt=now_dt)
        if cal_err:
            errors.append(f"Kalender: {cal_err}")

        findings = analyze_comms(
            mails=mails,
            events=events,
            min_buffer_minutes=cfg.calendar.min_buffer_minutes,
            ignore_senders=cfg.mail.ignore_senders,
            now_dt=now_dt,
        )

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
                emitted=should_emit,
                now_ts=now_ts,
            )
            if row_id is None:
                skipped_dups += 1
                continue
            new_items.append(f)
            if should_emit and self._emit_finding is not None:
                try:
                    self._emit_finding(f.to_event_payload())
                    emitted_count += 1
                except Exception:
                    pass

        return CommsScanResult(
            mail_backend=mail_backend,
            mail_count=len(mails),
            calendar_backend=cal_backend,
            calendar_count=len(events),
            new_findings=tuple(new_items),
            emitted_count=emitted_count,
            skipped_duplicates=skipped_dups,
            errors=tuple(errors),
        )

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
                return f"Aktueller Modus: `{self._get_config().mode}` (erlaubt: `off | shadow | active`)"
            return self._switch_mode(tokens[1].lower())
        if sub == "scan":
            return self.format_scan(self.run_scan(force=True))
        if sub == "inbox":
            if len(tokens) >= 2 and tokens[1].lower() == "clear":
                count = self._store.clear_findings()
                return f"{count} gespeicherte(r) Mail-/Kalender-Eintrag/Einträge geleert."
            return self.format_inbox()
        if sub == "mail" and len(tokens) >= 2:
            action = tokens[1].lower()
            if action in {"on", "off"}:
                val = action == "on"
                self._set_config("mail.enabled", val)
                self._trigger_realtime_sync()
                return f"Read-Only E-Mail-Scan ist jetzt **`{'an' if val else 'aus'}`**."
            if action == "account" and len(tokens) >= 3:
                acct = tokens[2].strip()
                self._set_config("mail.account", "" if acct.lower() == "default" else acct)
                self._trigger_realtime_sync()
                return f"E-Mail-Account gesetzt auf **`{acct}`**."
        if sub == "realtime":
            return self._handle_realtime(tokens[1:])
        if sub == "calendar" and len(tokens) >= 2 and tokens[1].lower() in {"on", "off"}:
            val = tokens[1].lower() == "on"
            self._set_config("calendar.enabled", val)
            return f"Read-Only Kalender-Scan ist jetzt **`{'an' if val else 'aus'}`**."
        if sub == "interval":
            if len(tokens) < 2:
                return f"Aktuelles Scan-Intervall: `{self._get_config().interval_hours}h` (z. B. `/comms interval 0.5`)."
            try:
                hours = float(tokens[1].replace(",", "."))
            except ValueError:
                return "Bitte gib Stunden als Zahl an (z. B. `/comms interval 0.5` für 30 Min.)."
            if hours < 0.25 or hours > 168.0:
                return "Erlaubter Bereich: `0.25` (15 Min.) bis `168` Stunden."
            self._set_config("interval_hours", hours)
            mins = int(round(hours * 60))
            return f"Scan-Intervall gesetzt auf **`{hours}h`** ({mins} Min.)."
        if sub == "doctor":
            return self.format_doctor()
        return self._format_help()

    def _trigger_realtime_sync(self) -> None:
        if self._sync_realtime is not None:
            try:
                self._sync_realtime()
            except Exception:
                pass

    def _handle_realtime(self, args: list[str]) -> str:
        cfg = self._get_config()
        if not args or args[0].lower() == "status":
            return f"Echtzeit-Mail (`IMAP IDLE`, EXAMINE read-only): {self._format_realtime_summary(cfg)}"
        action = args[0].lower()
        if action not in {"on", "off"}:
            return "Nutzung: `/comms realtime on | off | status`"
        enabled = action == "on"
        self._set_config("mail.realtime_idle", enabled)
        self._trigger_realtime_sync()
        if enabled:
            return (
                "Echtzeit-Überwachung (**`IMAP IDLE`**, streng read-only via `EXAMINE INBOX`) ist jetzt **`an`**.\n"
                "Neue Mails werden innerhalb weniger Sekunden erkannt (0 LLM-Tokens im Ruhezustand; "
                "der reguläre Intervall-Scan läuft weiter als Fallback für Kalender & Reconnects)."
            )
        return "Echtzeit-Überwachung (`IMAP IDLE`) ist jetzt **`aus`** (regulärer Intervall-Scan läuft weiter)."

    def _format_realtime_summary(self, cfg: CommsConfig) -> str:
        if not cfg.mail.realtime_idle:
            return "`aus`"
        snap = self._idle_snapshot_provider() if self._idle_snapshot_provider else None
        if snap is None:
            return "`an` (konfiguriert)"
        if snap.connected:
            return f"`an` (verbunden: `{snap.host}` via `{snap.source}`, Events: `{snap.events_seen}`)"
        if snap.running:
            err = f", Hinweis: {snap.last_error[:90]}" if snap.last_error else ""
            return f"`an` (verbindet…{err})"
        return "`an` (wartet auf Modus `shadow`/`active`)"

    def _switch_mode(self, new_mode: str) -> str:
        if new_mode not in VALID_MODES:
            return f"Unbekannter Modus `{new_mode}`. Erlaubt: `off`, `shadow`, `active`."
        self._set_config("mode", new_mode)
        self._trigger_realtime_sync()
        if new_mode == "active":
            bridge = "verbunden mit `hermes-proactive`" if self._has_proactive_core() else "standalone (`/comms inbox`)"
            return f"hermes-proactive-comms ist jetzt **`active`** ({bridge})."
        return f"hermes-proactive-comms Modus gesetzt auf: **`{new_mode}`**."

    def format_status(self) -> str:
        cfg = self._get_config()
        bridge = "aktiv (`hermes-proactive` geladen)" if self._has_proactive_core() else "standalone"
        return "\n".join([
            f"**hermes-proactive-comms** (Profil `{self._profile_name_provider()}`)",
            f"- Modus: `{cfg.mode}` | Event-Bridge: {bridge}",
            f"- E-Mail (read-only): `{'an' if cfg.mail.enabled else 'aus'}` (Backend={cfg.mail.backend}, Account={cfg.mail.account or 'default'})",
            f"- Echtzeit-Mail (`IMAP IDLE`): {self._format_realtime_summary(cfg)}",
            f"- Kalender (read-only): `{'an' if cfg.calendar.enabled else 'aus'}` (Backend={cfg.calendar.backend}, Lookahead={cfg.calendar.lookahead_hours}h)",
            f"- Gespeicherte Funde: `{self._store.count_findings()}` | Fallback-Intervall: `{cfg.interval_hours}h`",
        ])

    def format_scan(self, res: CommsScanResult) -> str:
        lines = [
            "**Read-Only Mail & Kalender Scan abgeschlossen**",
            f"- E-Mail: `{res.mail_count}` ungelesene geprüft (`{res.mail_backend}`) | "
            f"Kalender: `{res.calendar_count}` Termine geprüft (`{res.calendar_backend}`)",
            f"- Neue Funde: `{len(res.new_findings)}` | An `hermes-proactive` gemeldet: `{res.emitted_count}` "
            f"| Duplikate übersprungen: `{res.skipped_duplicates}`",
        ]
        if res.errors:
            lines.append("- Hinweise: " + " | ".join(res.errors))
        for f in res.new_findings:
            lines.append(f"- [{f.source}] **{f.title}** — {f.reason}")
        return "\n".join(lines)

    def format_inbox(self) -> str:
        rows = self._store.list_findings(limit=20)
        if not rows:
            return "Noch keine Mail-/Kalender-Funde gespeichert. Starte einen Read-Only-Scan mit `/comms scan`."
        lines = [f"**Mail & Kalender Funde ({len(rows)}):**"]
        for r in rows:
            ts = format_timestamp(int(r["created_at"]))
            sent_tag = " → an /proact übergeben" if r["emitted"] else " (nur lokal/shadow)"
            lines.append(f"- `#{r['id']}` [{r['source']}, {ts}]{sent_tag} **{r['title']}**\n  *Warum:* {r['reason']}")
        return "\n".join(lines)

    def format_doctor(self) -> str:
        cfg = self._get_config()
        has_him = bool(find_binary("himalaya"))
        has_gog = bool(find_binary("gog"))
        has_imap = bool(os.environ.get(cfg.mail.imap_host_env) and os.environ.get(cfg.mail.imap_user_env))
        has_ics_url = bool((os.environ.get(cfg.calendar.ics_url_env) or "").strip())
        has_google_oauth = resolve_google_token_path(cfg.calendar) is not None
        return "\n".join([
            f"hermes-proactive-comms doctor (Profil: {self._profile_name_provider()})",
            f"  mode:                  {cfg.mode}",
            f"  data_dir:              {self._store.data_dir} (isolated plugin-data)",
            f"  proactive_core_bridge: {'connected' if self._has_proactive_core() else 'standalone (hermes-proactive not loaded)'}",
            f"  mail_backends_found:   himalaya={has_him} (account={cfg.mail.account or 'default'}), gog={has_gog}, imap_env={has_imap}",
            f"  cal_backends_found:    google_oauth={has_google_oauth}, ics_url_env={has_ics_url}, ics_paths={len(cfg.calendar.ics_paths)}, gog={has_gog}",
            f"  write_permissions:     NONE (strictly read-only: never sends mail, never sets \\Seen, never edits events)",
            f"  foreign_files_mutated: none (SOUL.md, MEMORY.md, cron/jobs.json, google_token.json untouched)",
        ])

    def run_teardown(self, *, purge: bool = False) -> str:
        self._store.close()
        lines = [f"Teardown hermes-proactive-comms für Profil `{self._profile_name_provider()}`:"]
        if purge:
            removed = self._store.purge_data_dir()
            lines.append(
                "- Isoliertes Datenverzeichnis `plugin-data/hermes-proactive-comms/` vollständig gelöscht."
                if removed
                else "- Datenverzeichnis war bereits nicht vorhanden."
            )
        else:
            lines.append("- Datenverzeichnis belassen (nutze `--purge` zum restlosen Löschen).")
        lines.append("- Danach bei Bedarf: `hermes plugins remove hermes-proactive-comms`")
        return "\n".join(lines)

    def _format_help(self) -> str:
        return "\n".join([
            "**`/comms` Befehle (Read-Only Mail & Kalender):**",
            "- `/comms status` — Status & Backends",
            "- `/comms mode <off|shadow|active>` — Modus umschalten (`active` leitet Funde an `hermes-proactive` weiter)",
            "- `/comms scan` — Read-Only Scan sofort ausführen",
            "- `/comms inbox [clear]` — letzte Funde anzeigen oder leeren",
            "- `/comms mail <on|off|account <name>>` | `/comms calendar <on|off>` — Quellen & Account konfigurieren",
            "- `/comms realtime <on|off|status>` — Echtzeit-Mail via `IMAP IDLE` (`EXAMINE INBOX`, read-only)",
            "- `/comms interval <stunden>` — Scan-Intervall setzen (z. B. `0.5` = 30 Min.)",
            "- `/comms doctor` — Backend- & Rechte-Diagnose",
        ])

    # ── CLI subcommand (hermes comms ...) ─────────────────────────────────

    def setup_cli(self, parser: argparse.ArgumentParser) -> None:
        sub = parser.add_subparsers(dest="comms_cmd")
        sub.add_parser("status", help="Show hermes-proactive-comms status")
        sub.add_parser("doctor", help="Inspect available read-only mail/calendar backends")
        sub.add_parser("scan", help="Run a read-only mail & calendar scan immediately")
        sub.add_parser("inbox", help="Show recorded mail/calendar findings")
        p_mode = sub.add_parser("mode", help="Switch mode (off | shadow | active)")
        p_mode.add_argument("value", choices=sorted(VALID_MODES))
        p_rt = sub.add_parser("realtime", help="Toggle read-only IMAP IDLE realtime watcher (on | off | status)")
        p_rt.add_argument("value", nargs="?", default="status", choices=["on", "off", "status"])
        p_td = sub.add_parser("teardown", help="Cleanly reset and optionally purge plugin data")
        p_td.add_argument("--purge", action="store_true", help="Delete plugin-data/hermes-proactive-comms/")

    def handle_cli(self, args: argparse.Namespace) -> int:
        cmd = getattr(args, "comms_cmd", None) or "status"
        if cmd == "status":
            print(self.format_status())
            return 0
        if cmd == "doctor":
            print(self.format_doctor())
            return 0
        if cmd == "scan":
            print(self.format_scan(self.run_scan(force=True)))
            return 0
        if cmd == "inbox":
            print(self.format_inbox())
            return 0
        if cmd == "mode":
            print(self._switch_mode(str(args.value)))
            return 0
        if cmd == "realtime":
            print(self._handle_realtime([str(getattr(args, "value", "status"))]))
            return 0
        if cmd == "teardown":
            print(self.run_teardown(purge=bool(getattr(args, "purge", False))))
            return 0
        print(self._format_help())
        return 0
