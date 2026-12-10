"""Optional Stage 2 headers-only AI mail triage for hermes-lookout-comms.

Strictly opt-in (``mail.llm_triage: false`` by default -> 0 LLM tokens):
- Runs ONLY on remaining ambiguous unread *human* emails that neither matched Stage 1
  deterministic rules nor were filtered as ignored/bulk/promo.
- Strictly headers-only: sends ONLY sanitized ``From`` and ``Subject`` headers
  (bounded length). NEVER fetches or reads email bodies.
- Persistent SQLite cache (``triage_cache`` in ``comms.db``) guarantees each email is
  evaluated by the LLM at most once across periodic scans and IMAP IDLE wakes.
- Fail-open: transient LLM errors, timeouts, or unparseable output never break Stage 1
  scans and are never cached as permanent negatives.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Callable, Optional, Sequence

from .analyzer import CommsFinding, make_mail_finding_from_triage
from .mail_reader import MailEnvelope
from .store import CommsStore

TRIAGE_TASK_KEY = "lookout_mail_triage"
TRIAGE_TASK_DISPLAY_NAME = "Lookout Mail Triage"
TRIAGE_TASK_DESCRIPTION = (
    "Optional Stage 2 header-only (From + Subject) triage for ambiguous unread human "
    "emails in hermes-lookout-comms."
)
TRIAGE_TASK_DEFAULTS: dict[str, Any] = {
    "provider": "auto",
    "model": "",
    "timeout": 25,
}

TRIAGE_SYSTEM_PROMPT = (
    "You are a strict, low-noise email header triage classifier for a personal assistant. "
    "You ONLY see the email's From and Subject headers (never the body). "
    "Understand both English and German headers naturally. "
    "Respond with a single JSON object and nothing else."
)

TRIAGE_INSTRUCTIONS = (
    "Classify whether this unread email from a human sender likely requires the recipient's "
    "attention or action based ONLY on the From and Subject headers.\n"
    "Rules:\n"
    "- Set actionable=true ONLY for concrete requests, chores, personal/work tasks, questions, "
    "coordination, or plans the user should not miss (e.g. 'Can you pick up the parcel?', "
    "'Kannst du dich um die Hecke kümmern?', 'Quick question about the lease').\n"
    "- Set actionable=false for casual greetings/FYI chatter ('Just saying hi', 'Einfach mal Hallo'), "
    "newsletters, marketing, automated receipts, social notifications, or vague non-actionable notes.\n"
    "- Set priority='high' ONLY for clearly urgent, emergency, medical, legal, or same-day critical items; "
    "otherwise use 'normal'.\n"
    "- Keep 'reason' and 'suggested_action' concise (<= 110 characters each) and never invent details "
    "that are not in the headers.\n\n"
    "Return JSON with exactly these keys:\n"
    '{"actionable": true|false, "priority": "high"|"normal", "reason": "short reason", '
    '"suggested_action": "short next step"}'
)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.+?)```", re.DOTALL | re.IGNORECASE)


@dataclass(frozen=True)
class TriageDecision:
    actionable: bool
    priority: str          # high | normal
    reason: str
    suggested_action: str
    model: str = ""


@dataclass(frozen=True)
class Stage2TriageResult:
    findings: tuple[CommsFinding, ...]
    llm_calls: int
    cache_hits: int
    skipped_cap: int
    errors: tuple[str, ...]
    succeeded_calls: int = 0
    provider_errors: int = 0


def sanitize_header_field(value: str, *, max_len: int = 200) -> str:
    """Collapse control characters/newlines and cap header length before LLM prompt insertion."""
    clean = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())
    if len(clean) <= max_len:
        return clean
    return clean[: max(1, max_len - 1)].rstrip() + "…"


def build_triage_prompt_input(sender: str, subject: str) -> str:
    """Build strictly headers-only user input block (From + Subject only, never body)."""
    safe_from = sanitize_header_field(sender, max_len=160) or "(unknown sender)"
    safe_subj = sanitize_header_field(subject, max_len=200) or "(empty subject)"
    return f"From: {safe_from}\nSubject: {safe_subj}"


def triage_cache_key(mail: MailEnvelope) -> str:
    """Stable SHA-256 cache key per unread email envelope."""
    folder = str(getattr(mail, "folder", "INBOX") or "INBOX").strip()
    parts = [
        "triage:v1",
        str(mail.source_backend or "").strip().lower(),
        str(mail.account_label or "").strip().lower(),
        str(mail.msg_id or "").strip(),
        str(mail.sender or "").strip().lower(),
        str(mail.subject or "").strip().lower(),
    ]
    if folder and folder.upper() != "INBOX":
        parts.append(f"folder:{folder.lower()}")
    core = "|".join(parts)
    return hashlib.sha256(core.encode("utf-8")).hexdigest()


def _parse_bool_strict(raw: Any) -> Optional[bool]:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _extract_json_dict(raw_text: str) -> Optional[dict[str, Any]]:
    text = _THINK_BLOCK_RE.sub("", str(raw_text or "")).strip()
    if not text:
        return None
    fenced = _CODE_FENCE_RE.search(text)
    candidates = [fenced.group(1).strip(), text] if fenced else [text]
    for cand in candidates:
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                return obj
        except (ValueError, TypeError):
            pass
    decoder = json.JSONDecoder()
    first_dict: Optional[dict[str, Any]] = None
    pos = 0
    while True:
        idx = text.find("{", pos)
        if idx == -1:
            break
        try:
            obj, end_idx = decoder.raw_decode(text, idx)
            if isinstance(obj, dict):
                if "actionable" in obj:
                    return obj
                if first_dict is None:
                    first_dict = obj
            pos = max(idx + 1, end_idx)
            continue
        except (ValueError, TypeError):
            pos = idx + 1
    return first_dict


def parse_triage_response(result: Any) -> Optional[TriageDecision]:
    """Parse a structured LLM response into a validated :class:`TriageDecision`.

    Tolerates ``PluginLlmStructuredResult`` (``.parsed`` / ``.text``), plain ``dict``,
    or raw JSON string (including reasoning ``<think>`` blocks or fenced JSON).
    """
    model = ""
    payload: Optional[dict[str, Any]] = None

    if isinstance(result, dict):
        payload = result
    elif isinstance(result, str):
        payload = _extract_json_dict(result)
    elif result is not None:
        model = str(getattr(result, "model", "") or "").strip()[:80]
        parsed_attr = getattr(result, "parsed", None)
        if isinstance(parsed_attr, dict):
            payload = parsed_attr
        else:
            text_attr = getattr(result, "text", None)
            if isinstance(text_attr, str):
                payload = _extract_json_dict(text_attr)

    if not isinstance(payload, dict):
        return None

    actionable = _parse_bool_strict(payload.get("actionable"))
    if actionable is None:
        return None

    raw_prio = str(payload.get("priority") or "normal").strip().lower()
    priority = "high" if raw_prio == "high" else "normal"

    reason = sanitize_header_field(str(payload.get("reason") or ""), max_len=140)
    if not reason:
        reason = "Detected as actionable by optional AI header triage." if actionable else "No action required."

    suggested_action = sanitize_header_field(str(payload.get("suggested_action") or ""), max_len=140)
    if not suggested_action:
        suggested_action = "Review the email or ask your assistant to summarize or draft a reply."

    return TriageDecision(
        actionable=actionable,
        priority=priority,
        reason=reason,
        suggested_action=suggested_action,
        model=model,
    )


def _prioritize_uncached_mails(
    items: list[tuple[str, MailEnvelope]],
    *,
    multi_account: bool = False,
) -> list[tuple[str, MailEnvelope]]:
    """Order uncached triage candidates newest-first (and round-robin across accounts)."""
    def _sort_key(pair: tuple[str, MailEnvelope]) -> tuple[int, float]:
        dt = pair[1].received_at
        if dt is None:
            return (1, 0.0)
        try:
            return (0, -dt.timestamp())
        except Exception:
            return (1, 0.0)

    if not multi_account:
        return sorted(items, key=_sort_key)

    buckets: dict[str, list[tuple[str, MailEnvelope]]] = {}
    acct_order: list[str] = []
    for pair in items:
        acct = (pair[1].account_label or "").strip().lower() or "default"
        if acct not in buckets:
            buckets[acct] = []
            acct_order.append(acct)
        buckets[acct].append(pair)
    for acct in acct_order:
        buckets[acct].sort(key=_sort_key)

    ordered: list[tuple[str, MailEnvelope]] = []
    idx = 0
    while True:
        added = False
        for acct in acct_order:
            if idx < len(buckets[acct]):
                ordered.append(buckets[acct][idx])
                added = True
        if not added:
            break
        idx += 1
    return ordered


def run_stage2_llm_triage(
    mails: Sequence[MailEnvelope],
    *,
    store: CommsStore,
    llm_caller: Callable[[str, str], Any],
    max_calls: int = 5,
    multi_account: bool = False,
    now_ts: Optional[int] = None,
) -> Stage2TriageResult:
    """Evaluate ambiguous unread human emails via cached, bounded, fail-open LLM triage."""
    if not mails:
        return Stage2TriageResult((), 0, 0, 0, ())

    cap = max(1, min(int(max_calls), 20))
    try:
        store.prune_triage_cache(max_age_days=30, now_ts=now_ts)
    except Exception:
        pass

    findings: list[CommsFinding] = []
    errors: list[str] = []
    llm_calls = 0
    succeeded_calls = 0
    provider_errors = 0
    consecutive_provider_errors = 0
    cache_hits = 0
    skipped_cap = 0
    uncached: list[tuple[str, MailEnvelope]] = []

    # 1. Resolve all cache hits first (0 tokens, never starved by uncached cap)
    for mail in mails:
        key = triage_cache_key(mail)
        cached = store.get_triage_cache(key)
        if cached is not None:
            cache_hits += 1
            if bool(cached.get("actionable")):
                findings.append(
                    make_mail_finding_from_triage(
                        mail,
                        priority=str(cached.get("priority") or "normal"),
                        reason=str(cached.get("reason") or "Flagged by AI header triage."),
                        suggested_action=str(cached.get("suggested_action") or ""),
                        multi_account=multi_account,
                    )
                )
        else:
            uncached.append((key, mail))

    # 2. Prioritize uncached candidates newest-first (round-robin across accounts) + fail-fast circuit breaker
    prioritized = _prioritize_uncached_mails(uncached, multi_account=multi_account)
    for idx, (key, mail) in enumerate(prioritized):
        if llm_calls >= cap:
            skipped_cap += len(prioritized) - idx
            break
        if consecutive_provider_errors >= 2:
            skipped_cap += len(prioritized) - idx
            break

        safe_sender = sanitize_header_field(mail.sender, max_len=160)
        safe_subject = sanitize_header_field(mail.subject, max_len=200)
        llm_calls += 1
        try:
            raw_response = llm_caller(safe_sender, safe_subject)
        except Exception as exc:
            provider_errors += 1
            consecutive_provider_errors += 1
            err_msg = f"AI triage skipped ({type(exc).__name__}: {str(exc)[:80]})"
            if err_msg not in errors:
                errors.append(err_msg)
            continue

        consecutive_provider_errors = 0
        decision = parse_triage_response(raw_response)
        if decision is None:
            err_msg = "AI triage skipped (unparseable model response)"
            if err_msg not in errors:
                errors.append(err_msg)
            continue

        succeeded_calls += 1
        store.put_triage_cache(
            key,
            actionable=decision.actionable,
            priority=decision.priority,
            reason=decision.reason,
            suggested_action=decision.suggested_action,
            model=decision.model,
            now_ts=now_ts,
        )
        if decision.actionable:
            findings.append(
                make_mail_finding_from_triage(
                    mail,
                    priority=decision.priority,
                    reason=decision.reason,
                    suggested_action=decision.suggested_action,
                    multi_account=multi_account,
                )
            )

    return Stage2TriageResult(
        findings=tuple(findings),
        llm_calls=llm_calls,
        cache_hits=cache_hits,
        skipped_cap=skipped_cap,
        errors=tuple(errors[:3]),
        succeeded_calls=succeeded_calls,
        provider_errors=provider_errors,
    )
