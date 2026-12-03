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
import hashlib
import re
from typing import Iterable, Sequence

from .calendar_reader import CalendarEvent
from .mail_reader import MailEnvelope

_BULK_SENDER_RE = re.compile(
    r"(?:noreply|no-reply|donotreply|do-not-reply|newsletter|notifications?|"
    r"mailer-daemon|marketing|promo|updates@|digest@|news@|info@.*newsletter)",
    re.IGNORECASE,
)

# High-value transactional signals that override a noreply/automated sender.
_TRANSACTIONAL_URGENT_RE = re.compile(
    r"\b(?:rechnung|mahnung|zahlungsaufforderung|flug|flight|boarding|check-?in|"
    r"bahn|zug|ticket|buchung|booking|storniert|abgesagt|verschoben|rescheduled|"
    r"cancelled|canceled|terminbestätigung|terminänderung|zustellung|abholung|paket)\b",
    re.IGNORECASE,
)

# General actionable mail signals for human senders.
_ACTIONABLE_MAIL_RE = re.compile(
    r"\b(?:frist|deadline|dringend|urgent|bitte\s+um|rückmeldung|rückruf|antwort|"
    r"termin|treffen|meeting|einladung|vertrag|kündigung|angebot|freigabe|bestätigung|"
    r"invoice|payment|action\s+required|please\s+confirm|follow-?up|appointment)\b",
    re.IGNORECASE,
)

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
    r"\b(?:termin|terminbestätigung|terminänderung|zahnarzt|arzt|friseur|meeting|"
    r"treffen|einladung|appointment|flug|flight|buchung|booking|werkstatt|tüv|elternabend)\b",
    re.IGNORECASE,
)

_STOPWORDS = frozenset({
    "der", "die", "das", "und", "oder", "mit", "von", "für", "auf", "bei", "nach", "vor",
    "zum", "zur", "termin", "meeting", "einladung", "verschoben", "abgesagt", "neuer",
    "the", "and", "for", "with", "from", "your", "our", "meeting", "event", "rescheduled",
    "cancelled", "canceled", "update", "re", "fwd", "aw", "wg",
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

    def to_event_payload(self) -> dict[str, str]:
        return {
            "fingerprint": self.fingerprint,
            "source": self.source,
            "title": self.title,
            "reason": self.reason,
            "suggested_action": self.suggested_action,
            "match_text": self.match_text,
        }


def analyze_comms(
    *,
    mails: Sequence[MailEnvelope],
    events: Sequence[CalendarEvent],
    min_buffer_minutes: int = 15,
    ignore_senders: Iterable[str] = (),
    now_dt: datetime | None = None,
) -> list[CommsFinding]:
    """Produce prioritized, deduplicated findings from read-only mails and events."""
    now = now_dt or datetime.now().astimezone()
    extra_ignores = tuple(s.strip().lower() for s in ignore_senders if s.strip())
    findings: list[CommsFinding] = []

    # 1. Cross-source Mail <-> Calendar clash / reschedule detection (highest priority!)
    matched_mail_ids: set[str] = set()
    for mail in mails:
        if not mail.unread or not mail.subject:
            continue
        if not _RESCHEDULE_MAIL_RE.search(mail.subject):
            continue
        mail_tokens = _topic_tokens(f"{mail.subject} {mail.sender}")
        if not mail_tokens:
            continue
        for ev in events:
            ev_tokens = _topic_tokens(f"{ev.title} {ev.location}")
            shared = mail_tokens & ev_tokens
            if len(shared) >= 1 and any(len(t) >= 4 for t in shared):
                when_str = ev.start.astimezone(now.tzinfo).strftime("%d.%m. %H:%M")
                fp = _sha(f"mail_cal:{mail.msg_id or mail.subject}:{ev.event_id or ev.title}")
                findings.append(CommsFinding(
                    fingerprint=fp,
                    source="mail_calendar",
                    title=f"Mail ↔ Kalender Abgleich: {ev.title[:50]}",
                    reason=(
                        f"Ungelesene Mail „{mail.subject[:80]}“ (von {_short_sender(mail.sender)}) "
                        f"deutet auf Änderung/Absage zu deinem Termin „{ev.title}“ ({when_str}) hin."
                    ),
                    suggested_action="Prüfe die Mail und aktualisiere ggf. deinen Kalender-Termin.",
                    match_text=f"mail calendar clash {ev.title} {mail.subject}",
                ))
                matched_mail_ids.add(mail.msg_id or mail.subject)
                break

    # 2. Calendar clashes and tight buffers (timed events only)
    timed = sorted((ev for ev in events if not ev.all_day), key=lambda e: e.start)
    min_buf = timedelta(minutes=max(0, min_buffer_minutes))
    for idx in range(len(timed) - 1):
        a = timed[idx]
        b = timed[idx + 1]
        if a.start.date() != b.start.date():
            continue
        gap = b.start - a.end
        if gap < min_buf:
            t_a = a.start.astimezone(now.tzinfo).strftime("%d.%m. %H:%M")
            t_b = b.start.astimezone(now.tzinfo).strftime("%H:%M")
            if gap < timedelta(0):
                overlap_m = int((-gap).total_seconds() // 60)
                why = f"„{a.title}“ ({t_a}) und „{b.title}“ ({t_b}) überschneiden sich um {overlap_m} Min."
                label = "Termin-Überschneidung"
            else:
                gap_m = int(gap.total_seconds() // 60)
                why = f"Zwischen „{a.title}“ ({t_a}) und „{b.title}“ ({t_b}) liegen nur {gap_m} Min. Puffer."
                label = "Knapper Termin-Puffer"
            pair_key = "|".join(sorted([a.event_id or a.title, b.event_id or b.title]))
            fp = _sha(f"cal_clash:{pair_key}:{a.start.date().isoformat()}")
            findings.append(CommsFinding(
                fingerprint=fp,
                source="calendar",
                title=f"{label}: {a.title[:35]} & {b.title[:35]}",
                reason=why,
                suggested_action="Prüfe Fahrzeit/Puffer oder verschiebe einen der beiden Termine.",
                match_text=f"calendar clash {a.title} {b.title}",
            ))

    # 3. Important upcoming calendar events (travel, doctor, deadline, or explicit location within 24h)
    soon_horizon = now + timedelta(hours=24)
    for ev in timed:
        if ev.start < now or ev.start > soon_horizon:
            continue
        if not (_IMPORTANT_EVENT_RE.search(ev.title) or ev.location):
            continue
        when_str = ev.start.astimezone(now.tzinfo).strftime("%d.%m. %H:%M")
        loc_part = f" ({ev.location[:45]})" if ev.location else ""
        fp = _sha(f"cal_imp:{ev.event_id or ev.title}:{ev.start.date().isoformat()}")
        findings.append(CommsFinding(
            fingerprint=fp,
            source="calendar",
            title=f"Wichtiger Termin bald: {ev.title[:55]}",
            reason=f"Steht an am {when_str}{loc_part}.",
            suggested_action="Soll ich dir rechtzeitig vor Aufbruch eine Erinnerung oder Checkliste setzen?",
            match_text=f"upcoming event {ev.title} {ev.location}",
        ))

    # 4. Actionable unread emails (strict bulk/newsletter noise filtering)
    for mail in mails:
        if not mail.unread:
            continue
        key = mail.msg_id or mail.subject
        if key in matched_mail_ids:
            continue
        sender_low = mail.sender.lower()
        if any(ign in sender_low for ign in extra_ignores):
            continue
        is_bulk = bool(_BULK_SENDER_RE.search(sender_low))
        is_tx_urgent = bool(_TRANSACTIONAL_URGENT_RE.search(mail.subject))
        is_actionable = bool(_ACTIONABLE_MAIL_RE.search(mail.subject))

        if is_bulk and not is_tx_urgent:
            continue
        if not (is_tx_urgent or is_actionable):
            continue

        is_appointment = bool(_APPOINTMENT_MAIL_RE.search(mail.subject))
        action = (
            "Zuerst im Kalender prüfen/eintragen (und bei Bedarf Erinnerung oder Notiz im Family Brain ergänzen)."
            if is_appointment
            else "Im Chat zusammenfassen lassen, beantworten oder eine Nachfass-Erinnerung anlegen."
        )
        fp = _sha(f"mail:{mail.source_backend}:{mail.msg_id or mail.subject.lower()}")
        findings.append(CommsFinding(
            fingerprint=fp,
            source="mail",
            title=f"Wichtige Mail: {mail.subject[:65] or '(Ohne Betreff)'}",
            reason=f"Ungelesene Mail von {_short_sender(mail.sender)} (via {mail.source_backend}, ungelesen belassen).",
            suggested_action=action,
            match_text=f"unread mail {mail.sender} {mail.subject}",
        ))

    return findings


def _topic_tokens(text: str) -> set[str]:
    return {
        w.lower()[:6]
        for w in _WORD_RE.findall(text or "")
        if w.lower() not in _STOPWORDS
    }


def _short_sender(raw: str) -> str:
    clean = " ".join((raw or "").split())
    if len(clean) <= 50:
        return clean or "unbekannt"
    return clean[:47] + "…"


def _sha(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
