"""Deterministic, low-noise analyzer for read-only Mail & Calendar findings.

Zero LLM tokens:
- Filters bulk/newsletter/noreply mail (keeping high-priority transactional alerts).
- Detects actionable unread mails (deadlines, invoices, appointments, travel, replies).
- Detects calendar clashes and tight buffers (< min_buffer_minutes).
- Detects cross-source Mail <-> Calendar conflicts (e.g. reschedule/cancel mail matching
  an upcoming calendar event — the WIRED 5/5 benchmark pattern from #158538).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from email.utils import parseaddr
import hashlib
import re
from typing import Any, Iterable, Mapping, Optional, Sequence

from .calendar_reader import CalendarEvent
from .mail_reader import MailEnvelope

_BULK_LOCAL_RE = re.compile(
    r"^(?:.*[-_.+])?(?:noreply|no-reply|donotreply|do-not-reply|newsletter|notifications?|"
    r"mailer-daemon|marketing|promo|updates|digest|news|bounces?|automated|auto-?reply)(?:[-_.+].*)?$",
    re.IGNORECASE,
)
_BULK_DISPLAY_RE = re.compile(
    r"\b(?:noreply|no-reply|donotreply|do-not-reply|newsletter|mailer-daemon)\b",
    re.IGNORECASE,
)
_BULK_DOMAIN_RE = re.compile(
    r"(?:^|\.)(?:newsletter|mailchimp|sendgrid|mailgun|list-manage)\.",
    re.IGNORECASE,
)
_ANGLE_EMAIL_RE = re.compile(r"<([^<>\s@]+@[^<>\s@]+\.[^<>\s@]+)>")
_BARE_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_URL_RE = re.compile(r"(?:https?://\S+|www\.\S+)", re.IGNORECASE)
_VIRTUAL_LOCATION_RE = re.compile(
    r"^(?:https?://\S+|www\.\S+|(?:zoom|google\s+meet|microsoft\s+teams|ms\s+teams|"
    r"teams\s+meeting|webex|jitsi|online|remote|virtual|phone|call)\b.*)$",
    re.IGNORECASE,
)

# High-value transactional signals that override a noreply/automated sender.
# Compound-safe German stems (no leading/trailing \b on long unambiguous stems) catch
# words like Stromrechnung, Zahlungserinnerung, Terminbestätigung, Flugbuchung.
_TRANSACTIONAL_URGENT_RE = re.compile(
    r"(?:rechnung|mahnung|zahlungsaufforderung|zahlungserinnerung|stornier|abgesagt|"
    r"verschoben|terminbestätigung|terminänderung|terminabsage|zustellung|abholung|buchung|"
    r"\b(?:flug|flight|boarding|check-?in|bahn|zug|ticket|booking|rescheduled|"
    r"cancelled|canceled|paket)\b)",
    re.IGNORECASE,
)

# General actionable mail signals for human senders (incl. German compounds such as
# Arzttermin, Zahnarzttermin, Terminvorschlag, Tischreservierung, Abgabefrist,
# Kündigungsfrist, Geburtstagseinladung, Vertragsverlängerung — while excluding English
# words like determine/terminal/terminate/terminology).
_ACTIONABLE_MAIL_RE = re.compile(
    r"(?:(?<!de)termin(?!al\b|ate\w*\b|ation\w*\b|olog\w*\b)|"
    r"frist|einladung|reservierung|erinnerung|kündigung|bestätigung|absage|"
    r"vertrag|lieferung|bestellung|anmeldung|elternbrief|rückmeldung|rückruf|"
    r"\b(?:deadline|dringend|urgent|wichtig|eilt|bitte\s+um|antwort|treffen|meeting|"
    r"invitation|angebot|freigabe|fällig|aufgabe|erledigen|vergessen|todo|to-do|"
    r"invoice|payment|action\s+required|please\s+confirm|follow-?up|appointment|reminder)\b)",
    re.IGNORECASE,
)

# Concrete time/day/date cues for human (non-bulk, non-promo) senders, e.g. "Morgen Rasenmähen"
# or "Freitag 16 Uhr Schlüssel abholen".
_HUMAN_TIME_CUE_RE = re.compile(
    r"(?:\b(?:heute|morgen|übermorgen|today|tomorrow|"
    r"montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonntag|"
    r"monday|tuesday|wednesday|thursday|friday|saturday|sunday|"
    r"nächste[nr]?\s+(?:woche|monat)|next\s+week)\b"
    r"|\b\d{1,2}:\d{2}\b|\b\d{1,2}\s*uhr\b|\b\d{1,2}\.\d{1,2}\.(?:\d{2,4})?\b)",
    re.IGNORECASE,
)

# Obvious marketing/promotional subject terms that suppress time-cue fallback on non-VIP mail.
_PROMO_SUBJECT_RE = re.compile(
    r"(?:rabatt|%\s*off|\bprozent\b|gutschein|\bsale\b|black\s+friday|cyber\s+monday|"
    r"newsletter|gewinnspiel|werbung|sonderangebot|flash\s+deal|limited\s+time\s+offer|unsubscribe)",
    re.IGNORECASE,
)

# Routine one-time login / 2FA verification codes (0-token noise guard — never waste AI triage
# calls or trigger false alerts on routine OTPs, while keeping genuine account security incidents).
_OTP_CODE_SUBJECT_RE = re.compile(
    r"(?:\b(?:verification|security|login|sign-?in|auth(?:entication)?|confirmation|"
    r"pass|access|single-?use|one-?time|2fa|mfa)\s+code\b"
    r"|\b(?:one-?time\s+(?:password|passcode|pin|link)|otp\b|magic\s+link)\b"
    r"|\b(?:bestätigungscode|sicherheitscode|anmeldecode|verifizierungscode|"
    r"einmalpasswort|einmalcode|einmal-?pin|zugangscode|freischaltcode|"
    r"(?:photo|push|sms-?|m)?tan(?:-?code)?)\b"
    r"|\b(?:your|ihr|dein)\s+(?:code|pin|passcode)\s*(?:is|ist|:)\s*\d{4,8}\b"
    r"|^\s*\d{6,8}\s+(?:is\s+your|ist\s+ihr|ist\s+dein)\b)",
    re.IGNORECASE,
)

# Genuine account-compromise / security warnings that must NEVER be suppressed by the OTP filter.
_SECURITY_INCIDENT_RE = re.compile(
    r"(?:\b(?:unusual|unauthorized|suspicious|unrecognized|blocked)\s+(?:sign-?in|login|access|activity)\b"
    r"|\b(?:new\s+device\s+signed\s+in|password\s+(?:changed|was\s+changed)|account\s+(?:locked|suspended|compromised))\b"
    r"|\b(?:verdächtige[nr]?\s+(?:anmeldung|aktivität|zugriff)|unbekanntes\s+gerät|"
    r"passwort\s+(?:wurde\s+)?geändert|konto\s+gesperrt|wordfence\s+alert)\b)",
    re.IGNORECASE,
)

# Sensitive header patterns guarded from leaving the machine to external Stage 2 LLM triage
# when mail.triage_privacy_gate is enabled (Stage 1 local deterministic rules still apply!).
_SENSITIVE_HEADER_RE = re.compile(
    r"(?:\b(?:kontoauszug|finanzübersicht|kreditkarte|depotauszug|wertpapierabrechnung|"
    r"steuer-?id|steuerbescheid|gehaltsabrechnung|lohnabrechnung|pin-?brief|puk|tan-?brief|"
    r"bank\s+statement|credit\s+card|tax\s+return|payslip|pay\s+stub|iban|"
    r"passwort\s+zurücksetzen|password\s+reset|reset\s+(?:your\s+)?password|"
    r"recovery\s+key|wiederherstellungsschlüssel|api[\s_-]?key|access\s+token|"
    r"secret\s+key|private\s+key|seed\s+phrase|backup\s+codes?|"
    r"laborergebnis|laborbefund|arztbefund|blutwerte|befundbericht|"
    r"lab\s+results?|test\s+results?|medical\s+record|patient\s+portal|"
    r"prescription\s+ready|rezept\s+bereit)\b"
    r"|\bDE\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\b"
    r"|\b(?:\d{4}[-\s]){3}\d{4}\b)",
    re.IGNORECASE,
)

_WATCH_STOPWORDS = frozenset({
    "der", "die", "das", "den", "dem", "des", "ein", "eine", "und", "oder", "von", "mit", "für", "aus", "bei",
    "the", "and", "for", "from", "with", "about", "when", "that", "this", "mail", "email", "emails",
})

_RESCHEDULE_MAIL_RE = re.compile(
    r"\b(?:verschoben|verschieben|abgesagt|absage|neuer\s+termin|terminänderung|"
    r"storniert|rescheduled|reschedule|cancelled|canceled|moved\s+to|new\s+time)\b",
    re.IGNORECASE,
)

_IMPORTANT_EVENT_RE = re.compile(
    r"\b(?:flug|flight|zahnarzt|arzt|klinik|notar|anwalt|interview|vorstellungsgespräch|"
    r"prüfung|deadline|abgabe|abflug|zug|ice\s+\d|tüv|werkstatt|elternabend)\b",
    re.IGNORECASE,
)

_APPOINTMENT_MAIL_RE = re.compile(
    r"(?:(?<!de)termin(?!al\b|ate\w*\b|ation\w*\b|olog\w*\b)|"
    r"zahnarzt|hautarzt|augenarzt|kinderarzt|hausarzt|reservierung|einladung|"
    r"\b(?:arzt|friseur|meeting|treffen|invitation|appointment|flug|flight|"
    r"buchung|booking|werkstatt|tüv|elternabend)\b)",
    re.IGNORECASE,
)

_UPDATED_INVITE_MAIL_RE = re.compile(
    r"^(?:(?:re|aw|fwd|wg)\s*:\s*)*(?:aktualisierte\s+einladung|geänderte\s+einladung|"
    r"updated\s+invitation)\s*:",
    re.IGNORECASE,
)

_INVITE_MAIL_RE = re.compile(
    r"^(?:(?:re|aw|fwd|wg)\s*:\s*)*(?:aktualisierte\s+einladung|geänderte\s+einladung|"
    r"einladung|updated\s+invitation|invitation)\s*:",
    re.IGNORECASE,
)

_MONTH_NAME_MAP = {
    "jan": 1, "januar": 1, "january": 1,
    "feb": 2, "februar": 2, "february": 2,
    "mär": 3, "maer": 3, "märz": 3, "mar": 3, "march": 3,
    "apr": 4, "april": 4,
    "mai": 5, "may": 5,
    "jun": 6, "juni": 6, "june": 6,
    "jul": 7, "juli": 7, "july": 7,
    "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9,
    "okt": 10, "oktober": 10, "oct": 10, "october": 10,
    "nov": 11, "november": 11,
    "dez": 12, "dezember": 12, "dec": 12, "december": 12,
}

_MONTH_PATTERN = (
    r"jan(?:uar|uary)?|feb(?:ruar|ruary)?|mär(?:z)?|mar(?:ch)?|apr(?:il)?|"
    r"mai|may|jun(?:i|e)?|jul(?:i|y)?|aug(?:ust)?|sep(?:t|tember)?|okt(?:ober)?|oct(?:ober)?|"
    r"nov(?:ember)?|dez(?:ember)?|dec(?:ember)?"
)
_DATE_DMY_NUM_RE = re.compile(r"\b(\d{1,2})\.(\d{1,2})\.(?:\d{2,4})?\b")
_DATE_DM_NAME_RE = re.compile(
    rf"\b(\d{{1,2}})(?:\.|st|nd|rd|th)?\s*({_MONTH_PATTERN})\.?\b",
    re.IGNORECASE,
)
_DATE_MD_NAME_RE = re.compile(
    rf"\b({_MONTH_PATTERN})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?\b",
    re.IGNORECASE,
)
_DATE_ISO_RE = re.compile(r"\b\d{4}-(\d{2})-(\d{2})\b")

_STOPWORDS = frozenset({
    "der", "die", "das", "und", "oder", "mit", "von", "für", "auf", "bei", "nach", "vor",
    "zum", "zur", "termin", "meeting", "einladung", "aktualisierte", "geänderte", "verschoben",
    "abgesagt", "neuer", "bis", "uhr", "wöchentlich", "monatlich", "täglich", "extra",
    "the", "and", "for", "with", "from", "your", "our", "event", "invitation", "updated",
    "rescheduled", "cancelled", "canceled", "update", "weekly", "monthly", "daily",
    "moved", "time", "new", "change", "changed", "online", "call", "link", "zoom",
    "meet", "teams", "webex", "google", "calendar", "http", "https", "www", "com", "org", "net",
    "mail", "email", "gmail", "outlook", "icloud",
    "re", "fwd", "aw", "wg",
    "jan", "januar", "january", "feb", "februar", "february", "mär", "märz", "mar", "march",
    "apr", "april", "mai", "may", "jun", "juni", "june", "jul", "juli", "july", "aug", "august",
    "sep", "sept", "september", "okt", "oktober", "oct", "october", "nov", "november",
    "dez", "dezember", "dec", "december",
    "mon", "tue", "wed", "thu", "fri", "sat", "sun", "montag", "dienstag", "mittwoch",
    "donnerstag", "freitag", "samstag", "sonntag",
})

_WORD_RE = re.compile(r"[a-zA-ZäöüÄÖÜß0-9]{3,}")


@dataclass(frozen=True)
class CommsFinding:
    fingerprint: str
    source: str               # mail | calendar | mail_calendar
    title: str
    reason: str
    suggested_action: str
    match_text: str
    source_key: str = ""      # e.g. "gmail:42" for mail auto-resolve
    expires_at: Optional[int] = None  # Unix timestamp when calendar event ends
    priority: str = "normal"  # high | normal | low

    def to_event_payload(self) -> dict[str, str]:
        return {
            "fingerprint": self.fingerprint,
            "source": self.source,
            "title": self.title,
            "reason": self.reason,
            "suggested_action": self.suggested_action,
            "match_text": self.match_text,
            "priority": self.priority,
        }


@dataclass(frozen=True)
class AnalyzeStats:
    filtered_ignored: int = 0
    filtered_bulk: int = 0
    filtered_no_signal: int = 0
    filtered_accepted_invite: int = 0
    filtered_otp: int = 0
    ambiguous_human_mails: tuple[MailEnvelope, ...] = ()
    matched_watch_ids: tuple[int, ...] = ()

    def format_summary(self) -> str:
        parts: list[str] = []
        if self.filtered_no_signal:
            parts.append(f"{self.filtered_no_signal} no-signal")
        if self.filtered_bulk:
            parts.append(f"{self.filtered_bulk} bulk/newsletter")
        if self.filtered_otp:
            parts.append(f"{self.filtered_otp} otp/code")
        if self.filtered_ignored:
            parts.append(f"{self.filtered_ignored} ignored")
        if self.filtered_accepted_invite:
            parts.append(f"{self.filtered_accepted_invite} accepted-invite")
        return ", ".join(parts)


def is_otp_mail_subject(subject: str) -> bool:
    """Return True for routine 2FA/OTP/login-code emails (never suppressing security incidents)."""
    text = str(subject or "").strip()
    if not text:
        return False
    if _SECURITY_INCIDENT_RE.search(text):
        return False
    return bool(_OTP_CODE_SUBJECT_RE.search(text))


def is_sensitive_mail_header(sender: str, subject: str) -> bool:
    """Return True if headers contain sensitive banking/credential/medical terms for privacy gating."""
    combined = f"{sender or ''} {subject or ''}".strip()
    if not combined:
        return False
    return bool(_SENSITIVE_HEADER_RE.search(combined))


def match_watch_item(
    mail: MailEnvelope,
    watch_items: Sequence[Mapping[str, Any]],
) -> Optional[Mapping[str, Any]]:
    """Return the first active user watch item matching *mail* headers (0 tokens).

    Matches either a direct case-insensitive substring of the pattern OR an order-independent
    keyword match where every significant token (>= 3 chars) of a multi-word watch phrase
    appears in ``From + Subject``.
    """
    if not watch_items:
        return None
    haystack = f"{mail.sender or ''} {mail.subject or ''}".lower()
    if not haystack.strip():
        return None
    for item in watch_items:
        pattern = " ".join(str(item.get("pattern") or "").strip().lower().split())
        if not pattern:
            continue
        if pattern in haystack:
            return item
        words = [
            w
            for w in _WORD_RE.findall(pattern)
            if w not in _WATCH_STOPWORDS
        ]
        if len(words) >= 2 and all(w in haystack for w in words):
            return item
    return None


def _mail_fp_core(mail: MailEnvelope, *, multi_account: bool = False) -> str:
    acct = mail.account_label.strip()
    folder = str(getattr(mail, "folder", "INBOX") or "INBOX").strip()
    folder_part = f":{folder.lower()}" if folder and folder.upper() != "INBOX" else ""
    if mail.msg_id:
        id_part = mail.msg_id
    else:
        dt_part = mail.received_at.isoformat() if mail.received_at is not None else ""
        id_part = f"{mail.sender.strip().lower()}|{dt_part}|{mail.subject.strip().lower()}"
    if multi_account and acct:
        return f"mail:{mail.source_backend}:{acct}{folder_part}:{id_part}"
    return f"mail:{mail.source_backend}{folder_part}:{id_part}"


def _extract_email_and_name(raw_from: str) -> tuple[str, str]:
    """Robustly extract ``(display_name, lower_email)``, tolerating unquoted commas."""
    raw_str = str(raw_from or "").strip()
    if not raw_str:
        return "", ""
    display_name, addr = parseaddr(raw_str)
    email_low = (addr or "").strip().lower()
    if "@" in email_low and "." in email_low.split("@", 1)[-1]:
        return display_name, email_low
    m_ang = _ANGLE_EMAIL_RE.search(raw_str)
    if m_ang:
        prefix = raw_str[: m_ang.start()].strip().strip('"').strip()
        return prefix, m_ang.group(1).strip().lower()
    m_bare = _BARE_EMAIL_RE.search(raw_str)
    if m_bare:
        prefix = raw_str[: m_bare.start()].strip().strip('"').strip()
        return prefix, m_bare.group(1).strip().lower()
    return display_name, ""


def _is_bulk_sender(raw_sender: str) -> bool:
    """Detect automated/bulk/newsletter senders without penalizing human company domains."""
    display_name, email_low = _extract_email_and_name(raw_sender)
    if email_low and "@" in email_low:
        local, domain = email_low.split("@", 1)
        if _BULK_LOCAL_RE.match(local):
            return True
        if local == "info" and ("newsletter" in domain or "newsletter" in (display_name or "").lower()):
            return True
        if _BULK_DOMAIN_RE.search(domain):
            return True
    if _BULK_DISPLAY_RE.search(display_name or raw_sender or ""):
        return True
    return False


def _is_physical_location(location: str) -> bool:
    clean = str(location or "").strip()
    if not clean:
        return False
    return not bool(_VIRTUAL_LOCATION_RE.match(clean))


def make_mail_finding_from_triage(
    mail: MailEnvelope,
    *,
    priority: str = "normal",
    reason: str = "",
    suggested_action: str = "",
    multi_account: bool = False,
) -> CommsFinding:
    """Build a consistent :class:`CommsFinding` from a positive Stage 2 AI header triage result.

    Preserves Stage 1 fingerprint and ``source_key`` semantics so dedup and auto-resolve
    on read/archive work identically.
    """
    acct = mail.account_label.strip()
    acct_tag = f"[{acct}] " if (multi_account and acct) else ""
    backend_label = f"{mail.source_backend}/{acct}" if (multi_account and acct) else mail.source_backend
    fp_core = _mail_fp_core(mail, multi_account=multi_account)
    src_key = f"{acct or 'default'}:{mail.msg_id}" if mail.msg_id else ""
    clean_reason = " ".join(str(reason or "").split())[:140] or "Likely needs attention."
    clean_action = (
        " ".join(str(suggested_action or "").split())[:180]
        or "Review the email or ask your assistant to summarize or draft a reply."
    )
    return CommsFinding(
        fingerprint=_sha(fp_core),
        source="mail",
        title=f"{acct_tag}AI Triage Mail: {mail.subject[:95] or '(No Subject)'}",
        reason=f"From {_short_sender(mail.sender)} — {clean_reason} (AI header triage via {backend_label}).",
        suggested_action=clean_action,
        match_text=f"unread mail {mail.sender} {mail.subject}",
        source_key=src_key,
        priority="high" if str(priority or "").strip().lower() == "high" else "normal",
    )


def analyze_comms(
    *,
    mails: Sequence[MailEnvelope],
    events: Sequence[CalendarEvent],
    min_buffer_minutes: int = 15,
    ignore_senders: Iterable[str] = (),
    vip_senders: Iterable[str] = (),
    watch_items: Sequence[Mapping[str, Any]] = (),
    multi_account: bool = False,
    now_dt: datetime | None = None,
) -> list[CommsFinding]:
    """Produce prioritized, deduplicated findings from read-only mails and events."""
    findings, _stats = analyze_comms_with_stats(
        mails=mails,
        events=events,
        min_buffer_minutes=min_buffer_minutes,
        ignore_senders=ignore_senders,
        vip_senders=vip_senders,
        watch_items=watch_items,
        multi_account=multi_account,
        now_dt=now_dt,
    )
    return findings


def analyze_comms_with_stats(
    *,
    mails: Sequence[MailEnvelope],
    events: Sequence[CalendarEvent],
    min_buffer_minutes: int = 15,
    ignore_senders: Iterable[str] = (),
    vip_senders: Iterable[str] = (),
    watch_items: Sequence[Mapping[str, Any]] = (),
    multi_account: bool = False,
    now_dt: datetime | None = None,
) -> tuple[list[CommsFinding], AnalyzeStats]:
    """Produce prioritized findings plus transparent counts of why unread mails were filtered."""
    now = now_dt or datetime.now().astimezone()
    extra_ignores = tuple(s.strip().lower() for s in ignore_senders if str(s or "").strip())
    extra_vips = tuple(s.strip().lower() for s in vip_senders if str(s or "").strip())
    findings: list[CommsFinding] = []
    f_ignored = 0
    f_bulk = 0
    f_no_signal = 0
    f_accepted_inv = 0
    f_otp = 0
    ambiguous_human: list[MailEnvelope] = []
    matched_watch_ids: list[int] = []

    # Declined calendar events must not cause false clashes, overlaps, or upcoming alerts
    active_events = [ev for ev in events if str(ev.response_status or "").strip().lower() != "declined"]

    # 1. Cross-source Mail <-> Calendar clash / reschedule detection (highest priority!)
    matched_mail_keys: set[str] = set()
    for mail in mails:
        if not mail.unread or not mail.subject:
            continue
        sender_low = mail.sender.lower()
        if any(ign in sender_low for ign in extra_ignores):
            continue
        is_vip = any(vip in sender_low for vip in extra_vips)
        if not is_vip:
            is_bulk = _is_bulk_sender(mail.sender)
            is_tx_urgent = bool(_TRANSACTIONAL_URGENT_RE.search(mail.subject))
            is_promo = bool(_PROMO_SUBJECT_RE.search(mail.subject))
            if (is_bulk and not is_tx_urgent) or (is_promo and not is_tx_urgent):
                continue
        if not _RESCHEDULE_MAIL_RE.search(mail.subject):
            continue
        display_name, _addr = _extract_email_and_name(mail.sender)
        mail_tokens = _topic_tokens(f"{mail.subject} {display_name}")
        if not mail_tokens:
            continue
        acct = mail.account_label.strip()
        acct_tag = f"[{acct}] " if (multi_account and acct) else ""
        mail_key = f"{acct}:{mail.msg_id or mail.subject}"
        src_key = f"{acct or 'default'}:{mail.msg_id}" if mail.msg_id else ""
        for ev in active_events:
            ev_title_tokens = _topic_tokens(ev.title)
            ev_loc_tokens = _topic_tokens(ev.location) if _is_physical_location(ev.location) else set()
            ev_tokens = ev_title_tokens | ev_loc_tokens
            if not ev_tokens:
                continue
            shared = mail_tokens & ev_tokens
            is_clash = (
                len(shared) >= 2
                or (
                    len(shared) == 1
                    and any(len(t) >= 5 for t in shared)
                    and bool(shared & ev_title_tokens)
                    and len(ev_title_tokens) <= 4
                )
            )
            if is_clash:
                when_str = ev.start.astimezone(now.tzinfo).strftime("%Y-%m-%d %H:%M")
                fp_prefix = f"mail_cal:{acct}:" if (multi_account and acct) else "mail_cal:"
                fp = _sha(f"{fp_prefix}{mail.msg_id or mail.subject}:{ev.event_id or ev.title}")
                findings.append(CommsFinding(
                    fingerprint=fp,
                    source="mail_calendar",
                    title=f"{acct_tag}Mail ↔ Calendar Check: {ev.title[:50]}",
                    reason=(
                        f"Unread email \"{mail.subject[:95]}\" (from {_short_sender(mail.sender)}) "
                        f"suggests a change or cancellation to your event \"{ev.title}\" ({when_str})."
                    ),
                    suggested_action="Review the email and update your calendar event if needed.",
                    match_text=f"mail calendar clash {ev.title} {mail.subject}",
                    source_key=src_key,
                    expires_at=int(ev.end.timestamp()),
                    priority="high",
                ))
                matched_mail_keys.add(mail_key)
                break

    # 2. Calendar clashes and tight buffers (all overlapping / tight-buffer timed pairs, incl. nested & midnight)
    timed = sorted((ev for ev in active_events if not ev.all_day), key=lambda e: (e.start, e.end))
    min_buf = timedelta(minutes=max(0, min_buffer_minutes))
    seen_clash_pairs: set[tuple[str, str, str]] = set()
    for idx in range(len(timed)):
        a = timed[idx]
        for j in range(idx + 1, len(timed)):
            b = timed[j]
            gap = b.start - a.end
            if gap >= min_buf:
                break
            a_local = a.start.astimezone(now.tzinfo)
            b_local = b.start.astimezone(now.tzinfo)
            pair_key = "|".join(sorted([a.event_id or a.title, b.event_id or b.title]))
            dedup_pair = (pair_key, a_local.date().isoformat(), b_local.date().isoformat())
            if dedup_pair in seen_clash_pairs:
                continue
            seen_clash_pairs.add(dedup_pair)
            t_a = a_local.strftime("%Y-%m-%d %H:%M")
            t_b = b_local.strftime("%H:%M") if a_local.date() == b_local.date() else b_local.strftime("%Y-%m-%d %H:%M")
            if gap < timedelta(0):
                overlap_m = int((-gap).total_seconds() // 60)
                why = f"\"{a.title}\" ({t_a}) and \"{b.title}\" ({t_b}) overlap by {overlap_m} min."
                label = "Schedule Overlap"
            else:
                gap_m = int(gap.total_seconds() // 60)
                why = f"Only {gap_m} min buffer between \"{a.title}\" ({t_a}) and \"{b.title}\" ({t_b})."
                label = "Tight Schedule Buffer"
            fp = _sha(f"cal_clash:{pair_key}:{a_local.date().isoformat()}")
            findings.append(CommsFinding(
                fingerprint=fp,
                source="calendar",
                title=f"{label}: {a.title[:35]} & {b.title[:35]}",
                reason=why,
                suggested_action="Check travel time/buffer or reschedule one of the events.",
                match_text=f"calendar clash {a.title} {b.title}",
                expires_at=int(max(a.end, b.end).timestamp()),
                priority="high" if gap < timedelta(0) else "normal",
            ))

    # 3. Important upcoming calendar events (travel, doctor, deadline, or physical location within 24h)
    soon_horizon = now + timedelta(hours=24)
    for ev in timed:
        if ev.start < now or ev.start > soon_horizon:
            continue
        has_physical_loc = _is_physical_location(ev.location)
        if not (_IMPORTANT_EVENT_RE.search(ev.title) or has_physical_loc):
            continue
        ev_local = ev.start.astimezone(now.tzinfo)
        when_str = ev_local.strftime("%Y-%m-%d %H:%M")
        loc_part = f" ({ev.location[:45]})" if ev.location else ""
        fp = _sha(f"cal_imp:{ev.event_id or ev.title}:{ev_local.date().isoformat()}")
        findings.append(CommsFinding(
            fingerprint=fp,
            source="calendar",
            title=f"Upcoming Event Soon: {ev.title[:55]}",
            reason=f"Scheduled for {when_str}{loc_part}.",
            suggested_action="Would you like a pre-departure reminder or checklist?",
            match_text=f"upcoming event {ev.title} {ev.location}",
            expires_at=int(ev.end.timestamp()),
        ))

    # 4. Actionable & VIP unread emails (strict bulk/newsletter noise filtering + smart calendar cross-check)
    for mail in mails:
        if not mail.unread:
            continue
        acct = mail.account_label.strip()
        mail_key = f"{acct}:{mail.msg_id or mail.subject}"
        if mail_key in matched_mail_keys:
            continue
        sender_low = mail.sender.lower()
        if any(ign in sender_low for ign in extra_ignores):
            f_ignored += 1
            continue

        is_vip = any(vip in sender_low for vip in extra_vips)
        matched_watch = match_watch_item(mail, watch_items)
        if matched_watch is not None and matched_watch.get("id") is not None:
            try:
                wid = int(matched_watch["id"])
                if wid not in matched_watch_ids:
                    matched_watch_ids.append(wid)
            except (TypeError, ValueError):
                pass
        if not is_vip and matched_watch is None:
            if is_otp_mail_subject(mail.subject):
                f_otp += 1
                continue
            is_bulk = _is_bulk_sender(mail.sender)
            is_tx_urgent = bool(_TRANSACTIONAL_URGENT_RE.search(mail.subject))
            is_promo = bool(_PROMO_SUBJECT_RE.search(mail.subject))
            is_actionable = (not is_promo) and bool(_ACTIONABLE_MAIL_RE.search(mail.subject))
            is_human_time = (not is_bulk) and (not is_promo) and bool(_HUMAN_TIME_CUE_RE.search(mail.subject))
            if is_bulk and not is_tx_urgent:
                f_bulk += 1
                continue
            if not (is_tx_urgent or is_actionable or is_human_time):
                f_no_signal += 1
                if not is_promo and mail.subject.strip():
                    ambiguous_human.append(mail)
                continue

        is_updated_invite = bool(_UPDATED_INVITE_MAIL_RE.search(mail.subject))
        is_invite = bool(_INVITE_MAIL_RE.search(mail.subject))
        cal_match = _match_invite_in_calendar(mail.subject, events) if is_invite else None
        if (
            cal_match is not None
            and not is_updated_invite
            and matched_watch is None
            and cal_match.response_status in {"accepted", "declined"}
        ):
            # Already accepted (or explicitly declined) in calendar and NOT an updated invite -> zero duplicate noise!
            f_accepted_inv += 1
            continue

        is_appointment = bool(_APPOINTMENT_MAIL_RE.search(mail.subject))
        if is_updated_invite:
            action = "Calendar invitation was updated — review the new time, location, or details."
        elif cal_match is not None:
            action = "Already on your calendar — just review or RSVP if needed."
        elif is_appointment:
            action = "Check or add to your Calendar first (and optionally add a reminder or task note)."
        else:
            action = "Ask your assistant to summarize, draft a reply, or set a follow-up reminder."

        acct_tag = f"[{acct}] " if (multi_account and acct) else ""
        backend_label = f"{mail.source_backend}/{acct}" if (multi_account and acct) else mail.source_backend
        if matched_watch is not None:
            prefix = "Watch Match"
            watch_desc = str(matched_watch.get("label") or matched_watch.get("pattern") or "").strip()[:60]
            reason_line = (
                f"Unread email from {_short_sender(mail.sender)} — matches your watch item "
                f"\"{watch_desc}\" (via {backend_label}, left unread)."
            )
            prio = "high"
        else:
            prefix = "VIP Mail" if is_vip else "Important Mail"
            vip_note = " (VIP sender)" if is_vip else ""
            reason_line = f"Unread email from {_short_sender(mail.sender)}{vip_note} (via {backend_label}, left unread)."
            prio = "high" if is_vip else "normal"
        fp_core = _mail_fp_core(mail, multi_account=multi_account)
        src_key = f"{acct or 'default'}:{mail.msg_id}" if mail.msg_id else ""
        findings.append(CommsFinding(
            fingerprint=_sha(fp_core),
            source="mail",
            title=f"{acct_tag}{prefix}: {mail.subject[:95] or '(No Subject)'}",
            reason=reason_line,
            suggested_action=action,
            match_text=f"unread mail {mail.sender} {mail.subject}",
            source_key=src_key,
            priority=prio,
        ))

    return findings, AnalyzeStats(
        filtered_ignored=f_ignored,
        filtered_bulk=f_bulk,
        filtered_no_signal=f_no_signal,
        filtered_accepted_invite=f_accepted_inv,
        filtered_otp=f_otp,
        ambiguous_human_mails=tuple(ambiguous_human),
        matched_watch_ids=tuple(matched_watch_ids),
    )


def suggest_vip_candidates(
    headers: Sequence[tuple[str, Optional[datetime]]],
    *,
    existing_vips: Iterable[str] = (),
    existing_ignores: Iterable[str] = (),
    min_count: int = 2,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Suggest recurring human correspondents as VIP candidates (strictly read-only, 0 tokens).

    Drops automated/bulk senders (noreply, newsletters, notifications) and any sender
    already covered by ``existing_vips`` or ``existing_ignores``. Never modifies config.
    """
    vips = tuple(s.strip().lower() for s in existing_vips if str(s or "").strip())
    ignores = tuple(s.strip().lower() for s in existing_ignores if str(s or "").strip())
    counts: dict[str, int] = {}
    names: dict[str, str] = {}

    for raw_from, _dt in headers:
        raw_str = str(raw_from or "").strip()
        if not raw_str:
            continue
        display_name, email_low = _extract_email_and_name(raw_str)
        if not email_low or "@" not in email_low or "." not in email_low.split("@", 1)[-1]:
            continue
        combined_low = f"{display_name} {email_low}".lower()
        if _is_bulk_sender(raw_str):
            continue
        if any(v in email_low or v in combined_low for v in vips):
            continue
        if any(ig in email_low or ig in combined_low for ig in ignores):
            continue
        counts[email_low] = counts.get(email_low, 0) + 1
        clean_name = " ".join((display_name or "").replace('"', "").split())
        if clean_name and (email_low not in names or len(clean_name) > len(names[email_low])):
            names[email_low] = clean_name[:60]

    ranked = sorted(
        ((addr, cnt) for addr, cnt in counts.items() if cnt >= max(1, int(min_count))),
        key=lambda item: (-item[1], item[0]),
    )[: max(1, int(limit))]

    return [
        {"email": addr, "name": names.get(addr, ""), "count": cnt}
        for addr, cnt in ranked
    ]


def _extract_subject_day_months(text: str) -> set[tuple[int, int]]:
    """Extract explicit (day, month) tuples mentioned in an invite subject."""
    found: set[tuple[int, int]] = set()
    for m in _DATE_DMY_NUM_RE.finditer(text or ""):
        d, mo = int(m.group(1)), int(m.group(2))
        if 1 <= d <= 31 and 1 <= mo <= 12:
            found.add((d, mo))
    for m in _DATE_DM_NAME_RE.finditer(text or ""):
        d = int(m.group(1))
        mo = _MONTH_NAME_MAP.get(m.group(2).lower().rstrip("."), 0)
        if 1 <= d <= 31 and 1 <= mo <= 12:
            found.add((d, mo))
    for m in _DATE_MD_NAME_RE.finditer(text or ""):
        mo = _MONTH_NAME_MAP.get(m.group(1).lower().rstrip("."), 0)
        d = int(m.group(2))
        if 1 <= d <= 31 and 1 <= mo <= 12:
            found.add((d, mo))
    for m in _DATE_ISO_RE.finditer(text or ""):
        mo, d = int(m.group(1)), int(m.group(2))
        if 1 <= d <= 31 and 1 <= mo <= 12:
            found.add((d, mo))
    return found


def _match_invite_in_calendar(subject: str, events: Sequence[CalendarEvent]) -> Optional[CalendarEvent]:
    """Check whether a calendar-invitation email corresponds to an already-loaded calendar event."""
    if not events or not subject:
        return None
    stripped = _INVITE_MAIL_RE.sub("", subject).strip()
    if not stripped:
        return None
    subj_dates = _extract_subject_day_months(stripped)
    subj_tokens = _topic_tokens(stripped)
    if not subj_tokens:
        return None

    best_match: Optional[CalendarEvent] = None
    for ev in events:
        if subj_dates and (ev.start.day, ev.start.month) not in subj_dates:
            continue
        ev_tokens = _topic_tokens(ev.title)
        if not ev_tokens:
            continue
        shared = subj_tokens & ev_tokens
        if not shared:
            continue
        is_match = (
            len(shared) >= 2
            or (len(shared) == 1 and any(len(t) >= 5 for t in shared) and len(ev_tokens) <= 3)
        )
        if not is_match:
            continue
        if ev.response_status == "accepted":
            return ev
        if best_match is None:
            best_match = ev
    return best_match


def _topic_tokens(text: str) -> set[str]:
    cleaned = _URL_RE.sub(" ", text or "")
    cleaned = _BARE_EMAIL_RE.sub(" ", cleaned)
    return {
        w.lower()
        for w in _WORD_RE.findall(cleaned)
        if not w.isdigit() and w.lower() not in _STOPWORDS
    }


def _short_sender(raw: str) -> str:
    clean = " ".join((raw or "").split())
    if len(clean) <= 50:
        return clean or "unknown"
    return clean[:47] + "…"


def _sha(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
