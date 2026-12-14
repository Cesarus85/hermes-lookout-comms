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

from .analyzer import (
    CommsFinding,
    is_sensitive_mail_header,
    make_mail_finding_from_triage,
)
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

TRIAGE_BATCH_INSTRUCTIONS = (
    "Classify each numbered unread email from a human sender based ONLY on its From and Subject headers.\n"
    "Rules:\n"
    "- Set actionable=true ONLY for concrete requests, chores, personal/work tasks, questions, "
    "coordination, or plans the user should not miss.\n"
    "- Set actionable=false for casual greetings/FYI chatter, newsletters, marketing, routine OTP/login codes, "
    "automated receipts, social notifications, or vague non-actionable notes.\n"
    "- Set priority='high' ONLY for clearly urgent, emergency, medical, legal, or same-day critical items; "
    "otherwise use 'normal'.\n"
    "- Keep 'reason' and 'suggested_action' concise (<= 110 characters each) and never invent details "
    "that are not in the headers.\n\n"
    "Return a single JSON object containing one decision per email ID:\n"
    '{"decisions": [{"id": "1", "actionable": true|false, "priority": "high"|"normal", '
    '"reason": "short reason", "suggested_action": "short next step"}]}'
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
    skipped_privacy: int = 0
    parse_errors: int = 0
    request_successes: int = 0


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


def build_triage_batch_prompt_input(items: Sequence[tuple[str, str, str]]) -> str:
    """Build strictly headers-only batch prompt block for multiple ``(id, sender, subject)`` items."""
    blocks: list[str] = []
    for item_id, sender, subject in items:
        safe_id = sanitize_header_field(str(item_id), max_len=16)
        blocks.append(f"[{safe_id}]\n{build_triage_prompt_input(sender, subject)}")
    return "\n\n".join(blocks)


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


def _extract_json_value(raw_text: str) -> Any:
    text = _THINK_BLOCK_RE.sub("", str(raw_text or "")).strip()
    if not text:
        return None
    fenced = _CODE_FENCE_RE.search(text)
    candidates = [fenced.group(1).strip(), text] if fenced else [text]
    for cand in candidates:
        try:
            obj = json.loads(cand)
            if isinstance(obj, (dict, list)):
                return obj
        except (ValueError, TypeError):
            pass
    decoder = json.JSONDecoder()
    first_val: Any = None
    pos = 0
    while pos < len(text):
        next_obj = text.find("{", pos)
        next_arr = text.find("[", pos)
        starts = [i for i in (next_obj, next_arr) if i != -1]
        if not starts:
            break
        idx = min(starts)
        try:
            obj, end_idx = decoder.raw_decode(text, idx)
            if isinstance(obj, dict):
                if any(k in obj for k in ("decisions", "items", "results", "actionable")):
                    return obj
                if first_val is None:
                    first_val = obj
            elif isinstance(obj, list) and obj:
                if first_val is None:
                    first_val = obj
            pos = max(idx + 1, end_idx)
            continue
        except (ValueError, TypeError):
            pos = idx + 1
    return first_val


def _validate_decision_payload(payload: Any, *, model: str = "") -> Optional[TriageDecision]:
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

    return _validate_decision_payload(payload, model=model)


def parse_triage_batch_response(
    result: Any,
    expected_ids: Sequence[str],
) -> Optional[dict[str, TriageDecision]]:
    """Parse a batched LLM response into ``{item_id: TriageDecision}``."""
    model = ""
    raw_val: Any = None
    if isinstance(result, (dict, list)):
        raw_val = result
    elif isinstance(result, str):
        raw_val = _extract_json_value(result)
    elif result is not None:
        model = str(getattr(result, "model", "") or "").strip()[:80]
        parsed_attr = getattr(result, "parsed", None)
        if isinstance(parsed_attr, (dict, list)):
            raw_val = parsed_attr
        else:
            text_attr = getattr(result, "text", None)
            if isinstance(text_attr, str):
                raw_val = _extract_json_value(text_attr)

    rows: Optional[list[Any]] = None
    if isinstance(raw_val, list):
        rows = raw_val
    elif isinstance(raw_val, dict):
        for key in ("decisions", "items", "results"):
            if isinstance(raw_val.get(key), list):
                rows = raw_val[key]
                break
    if not rows:
        return None

    wanted = {str(eid).strip() for eid in expected_ids if str(eid).strip()}
    seen_ids: set[str] = set()
    conflicting_ids: set[str] = set()
    mapped: dict[str, TriageDecision] = {}
    for entry in rows:
        if not isinstance(entry, dict):
            continue
        raw_id = entry.get("id")
        if raw_id is None:
            continue
        eid = str(raw_id).strip().lstrip("#").strip("[]")
        if eid not in wanted:
            continue
        if eid in seen_ids:
            # Duplicate/conflicting ID in batch output -> reject so ambiguous item is re-evaluated (M03).
            conflicting_ids.add(eid)
            mapped.pop(eid, None)
            continue
        seen_ids.add(eid)
        dec = _validate_decision_payload(entry, model=model)
        if dec is not None:
            mapped[eid] = dec
    return mapped or None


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
    batch_llm_caller: Optional[Callable[[Sequence[tuple[str, str, str]]], Any]] = None,
    max_calls: int = 5,
    privacy_gate: bool = True,
    multi_account: bool = False,
    now_ts: Optional[int] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> Stage2TriageResult:
    """Evaluate ambiguous unread human emails via cached, batched, privacy-gated, fail-open LLM triage.

    ``max_calls`` caps BOTH per-scan uncached candidates AND total provider calls per scan
    so malformed batch fallbacks never exceed the configured cost budget (M04).
    """
    if not mails or (is_cancelled is not None and is_cancelled()):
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
    parse_errors = 0
    request_successes = 0
    consecutive_provider_errors = 0
    cache_hits = 0
    skipped_cap = 0
    skipped_privacy = 0
    uncached: list[tuple[str, MailEnvelope]] = []

    def _record_decision(cache_key: str, mail: MailEnvelope, decision: TriageDecision) -> None:
        if is_cancelled is not None and is_cancelled():
            return
        store.put_triage_cache(
            cache_key,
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

    # 1. Enforce privacy gate BEFORE cache hits so newly enabled privacy blocks old cached
    #    sensitive positives with 0 LLM calls (M06).
    for mail in mails:
        if is_cancelled is not None and is_cancelled():
            break
        if privacy_gate and is_sensitive_mail_header(mail.sender, mail.subject):
            skipped_privacy += 1
            continue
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

    if is_cancelled is not None and is_cancelled():
        return Stage2TriageResult((), 0, cache_hits, 0, (), 0, 0, skipped_privacy, 0, 0)

    # 2. Prioritize uncached candidates newest-first (round-robin across accounts)
    prioritized = _prioritize_uncached_mails(uncached, multi_account=multi_account)
    active_slice = prioritized[:cap]
    skipped_cap += max(0, len(prioritized) - len(active_slice))
    remaining_for_single: list[tuple[str, MailEnvelope]] = list(active_slice)

    # 3. Prefer a single batched LLM call when >= 2 emails need triage (up to 5x faster & cheaper!)
    if batch_llm_caller is not None and len(active_slice) >= 2:
        batch_payload: list[tuple[str, str, str]] = []
        id_to_pair: dict[str, tuple[str, MailEnvelope]] = {}
        for idx, (key, mail) in enumerate(active_slice, start=1):
            eid = str(idx)
            batch_payload.append((
                eid,
                sanitize_header_field(mail.sender, max_len=160),
                sanitize_header_field(mail.subject, max_len=200),
            ))
            id_to_pair[eid] = (key, mail)

        llm_calls += 1
        try:
            raw_batch = batch_llm_caller(batch_payload)
        except Exception as exc:
            provider_errors += 1
            err_msg = f"AI triage skipped ({type(exc).__name__}: {str(exc)[:80]})"
            if err_msg not in errors:
                errors.append(err_msg)
            # Provider failed — fail fast instead of hammering single-item retries
            remaining_for_single = []
            skipped_cap += len(active_slice)
        else:
            if is_cancelled is not None and is_cancelled():
                return Stage2TriageResult((), llm_calls, cache_hits, skipped_cap, tuple(errors[:3]), 0, provider_errors, skipped_privacy, parse_errors, request_successes)
            parsed_map = parse_triage_batch_response(raw_batch, list(id_to_pair.keys()))
            if parsed_map:
                missing: list[tuple[str, MailEnvelope]] = []
                for eid, pair in id_to_pair.items():
                    dec = parsed_map.get(eid)
                    if dec is not None:
                        succeeded_calls += 1
                        _record_decision(pair[0], pair[1], dec)
                    else:
                        missing.append(pair)
                if not missing:
                    request_successes += 1
                remaining_for_single = missing
            else:
                parse_errors += 1
                err_msg = "AI triage batch response unparseable; falling back to single-item triage"
                if err_msg not in errors:
                    errors.append(err_msg)
                remaining_for_single = list(active_slice)

    # 4. Single-item triage loop (used for 1 mail, non-batch callers, or fallback on missing/conflicting batch IDs)
    for idx, (key, mail) in enumerate(remaining_for_single):
        if is_cancelled is not None and is_cancelled():
            break
        if llm_calls >= cap:
            skipped_cap += len(remaining_for_single) - idx
            break
        if consecutive_provider_errors >= 2:
            skipped_cap += len(remaining_for_single) - idx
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

        if is_cancelled is not None and is_cancelled():
            break

        consecutive_provider_errors = 0
        decision = parse_triage_response(raw_response)
        if decision is None:
            parse_errors += 1
            err_msg = "AI triage skipped (unparseable model response)"
            if err_msg not in errors:
                errors.append(err_msg)
            continue

        request_successes += 1
        succeeded_calls += 1
        _record_decision(key, mail, decision)

    return Stage2TriageResult(
        findings=tuple(findings),
        llm_calls=llm_calls,
        cache_hits=cache_hits,
        skipped_cap=skipped_cap,
        errors=tuple(errors[:3]),
        succeeded_calls=succeeded_calls,
        provider_errors=provider_errors,
        skipped_privacy=skipped_privacy,
        parse_errors=parse_errors,
        request_successes=request_successes,
    )
