"""Typed configuration for hermes-lookout-comms.

Defaults to ``shadow`` mode so installing or enabling the plugin never emits
live notifications until the user explicitly switches to ``active``.
Secrets (IMAP passwords, private ICS URLs) are NEVER stored in ``config.yaml``;
they are resolved strictly through Hermes's profile-scoped ``agent.secret_scope.get_secret``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import ssl
from typing import Any, Callable, Mapping, Optional, Tuple

VALID_MODES = frozenset({"off", "shadow", "active"})
VALID_MAIL_BACKENDS = frozenset({"auto", "himalaya", "gog", "imap"})
VALID_CAL_BACKENDS = frozenset({"auto", "google_oauth", "ics", "gog"})


@dataclass(frozen=True)
class MailConfig:
    enabled: bool = True
    backend: str = "auto"           # auto | himalaya | gog | imap
    account: str = ""               # single himalaya account name or gog email
    accounts: Tuple[str, ...] = ()  # optional multi-account list (overrides single account when non-empty)
    folder: str = "INBOX"
    lookback_hours: int = 48
    max_messages: int = 25
    realtime_idle: bool = False     # RFC 2177 IMAP IDLE (EXAMINE readonly=True)
    llm_triage: bool = False        # Optional Stage 2 AI header triage (From + Subject only; default OFF = 0 tokens)
    max_llm_triage_per_scan: int = 5  # Per-scan cap on BOTH uncached candidates AND total Stage 2 provider calls (1..20)
    triage_privacy_gate: bool = True  # Skip sensitive headers (banking/PIN/password/medical) before Stage 2 LLM triage
    vip_senders: Tuple[str, ...] = ()
    ignore_senders: Tuple[str, ...] = ()
    imap_host_env: str = "LOOKOUT_IMAP_HOST"
    imap_user_env: str = "LOOKOUT_IMAP_USER"
    imap_pass_env: str = "LOOKOUT_IMAP_PASSWORD"

    def effective_accounts(self) -> Tuple[str, ...]:
        """Return ordered unique account names; ``('',)`` means single default account."""
        out: list[str] = []
        for raw in self.accounts:
            s = raw.strip()
            if s and s not in out:
                out.append(s)
        if out:
            return tuple(out)
        if self.account.strip():
            return (self.account.strip(),)
        return ("",)


@dataclass(frozen=True)
class CalendarConfig:
    enabled: bool = True
    backend: str = "auto"           # auto | google_oauth | ics | gog
    account: str = ""               # gog account email
    calendar_ids: Tuple[str, ...] = ("primary",)
    ics_paths: Tuple[str, ...] = ()
    ics_url_env: str = "LOOKOUT_CALENDAR_ICS_URL"
    lookahead_hours: int = 48
    min_buffer_minutes: int = 15


@dataclass(frozen=True)
class CommsConfig:
    mode: str = "shadow"
    interval_hours: float = 0.5
    min_idle_hours: float = 0.25
    max_findings_per_scan: int = 5
    degraded_alert_threshold: int = 3  # Consecutive per-source failures before emitting 1 health alert (0 = disabled)
    mail: MailConfig = field(default_factory=MailConfig)
    calendar: CalendarConfig = field(default_factory=CalendarConfig)

    @property
    def is_off(self) -> bool:
        return self.mode == "off"

    @property
    def is_shadow(self) -> bool:
        return self.mode == "shadow"

    @property
    def is_active(self) -> bool:
        return self.mode == "active"


_ACCT_SUFFIX_RE = re.compile(r"[^A-Za-z0-9]+")


def create_verified_ssl_context() -> ssl.SSLContext:
    """Build a strict TLS context with certificate and hostname verification enabled."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def resolve_profile_home() -> Optional[Path]:
    """Capture the active profile's ``HERMES_HOME`` via Hermes's public ``hermes_constants`` API."""
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home())
    except Exception:
        raw = str(os.environ.get("HERMES_HOME") or "").strip()
        return Path(raw).expanduser() if raw else None


class ProfileScopeError(RuntimeError):
    """Raised when profile-scoped Hermes secret/home setup fails closed (H10)."""


def _norm_home_path(p: Optional[Path]) -> str:
    if p is None:
        return ""
    try:
        return os.path.normcase(os.path.realpath(str(p.expanduser())))
    except Exception:
        return str(p.expanduser())


_CRED_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s]+@)", re.IGNORECASE)
_CRED_AUTH_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}", re.IGNORECASE)
_CRED_KV_RE = re.compile(
    r"\b(password|passwd|pass|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"LOOKOUT_IMAP_PASSWORD(?:_[A-Z0-9_]+)?|PROACTIVE_IMAP_PASSWORD(?:_[A-Z0-9_]+)?)\s*([=:])\s*([^\s,;'\"]+)",
    re.IGNORECASE,
)
_CRED_IMAP_LOGIN_RE = re.compile(r"\bLOGIN\s+\S+\s+\S+", re.IGNORECASE)


def sanitize_error_message(
    exc: Any,
    *,
    secrets: Tuple[str, ...] = (),
    max_len: int = 140,
) -> str:
    """Strip credentials, tokens, URL userinfo, and control chars from error text (R17)."""
    raw = str(exc or "")
    if not raw:
        return ""
    out = " ".join(raw.replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    for sec in secrets:
        s = str(sec or "").strip()
        if s and len(s) >= 2:
            out = out.replace(s, "[redacted]")
    out = _CRED_URL_RE.sub(r"\1[redacted]@", out)
    out = _CRED_AUTH_RE.sub(r"\1 [redacted]", out)
    out = _CRED_KV_RE.sub(r"\1\2[redacted]", out)
    out = _CRED_IMAP_LOGIN_RE.sub("LOGIN [redacted]", out)
    return out[:max(16, int(max_len))]


def run_in_profile_secret_scope(
    fn: Callable[[], Any],
    *,
    profile_home: Optional[Path] = None,
    require_secret_scope: bool = True,
) -> Any:
    """Run *fn* inside this profile's Hermes home and secret scope when executing in a
    background thread or unscoped callback under ``gateway.multiplex_profiles: true``.

    Fails closed (raises :class:`ProfileScopeError` and restores any partial override) if
    ``agent.secret_scope`` is missing (when ``require_secret_scope=True`` or on a profile
    mismatch) or scope setup fails — never runs credential-dependent work outside the
    intended profile and never leaks raw vault/secret-loader exception details (H10/R16/R17).
    """
    home = profile_home if profile_home is not None else resolve_profile_home()
    cur_home = resolve_profile_home()
    home_norm = _norm_home_path(home)
    cur_norm = _norm_home_path(cur_home)
    home_mismatch = bool(home is not None and cur_home is not None and home_norm != cur_norm)

    hc_mod: Any = None
    try:
        import hermes_constants as _hc
        hc_mod = _hc
    except ImportError:
        hc_mod = None

    ss_mod: Any = None
    try:
        import agent.secret_scope as _ss
        ss_mod = _ss
    except ImportError:
        ss_mod = None

    if ss_mod is None and (require_secret_scope or home_mismatch):
        raise ProfileScopeError(
            "Hermes agent.secret_scope is unavailable; refusing unscoped execution."
        )

    home_tok = None
    reset_home_fn: Optional[Callable[[Any], None]] = None
    sec_tok = None
    reset_sec_fn: Optional[Callable[[Any], None]] = None

    def _restore_tokens() -> None:
        if sec_tok is not None and reset_sec_fn is not None:
            try:
                reset_sec_fn(sec_tok)
            except Exception:
                pass
        if home_tok is not None and reset_home_fn is not None:
            try:
                reset_home_fn(home_tok)
            except Exception:
                pass

    try:
        if home_mismatch:
            if hc_mod is None:
                raise ProfileScopeError("hermes_constants is unavailable on profile mismatch.")
            set_h = getattr(hc_mod, "set_hermes_home_override", None)
            reset_h = getattr(hc_mod, "reset_hermes_home_override", None)
            if not callable(set_h) or not callable(reset_h):
                raise ProfileScopeError("hermes_constants home override helpers are unavailable on profile mismatch.")
            home_tok = set_h(home)
            reset_home_fn = reset_h

        if ss_mod is not None:
            is_mux = bool(ss_mod.is_multiplex_active())
            if is_mux:
                if home is None:
                    raise ProfileScopeError("Cannot bind multiplex secret scope without a target profile_home.")
                cur_scope = ss_mod.current_secret_scope()
                scope_home_fn = getattr(ss_mod, "current_secret_scope_home", None)
                scope_home_mismatch = False
                if callable(scope_home_fn):
                    bound_home = scope_home_fn()
                    if bound_home is not None and _norm_home_path(Path(bound_home)) != home_norm:
                        scope_home_mismatch = True
                if cur_scope is None or home_mismatch or scope_home_mismatch:
                    if home_tok is None and hc_mod is not None:
                        set_h = getattr(hc_mod, "set_hermes_home_override", None)
                        reset_h = getattr(hc_mod, "reset_hermes_home_override", None)
                        if callable(set_h) and callable(reset_h):
                            home_tok = set_h(home)
                            reset_home_fn = reset_h
                    secrets = ss_mod.build_profile_secret_scope(home)
                    sec_tok = ss_mod.set_secret_scope(secrets, profile_home=str(home))
                    reset_sec_fn = ss_mod.reset_secret_scope
    except ProfileScopeError:
        _restore_tokens()
        raise
    except Exception as exc:
        _restore_tokens()
        # R17: Never echo raw exception text from secret-scope loaders (may contain credentials).
        raise ProfileScopeError(f"Failed to enter profile secret scope ({type(exc).__name__}).") from None

    try:
        return fn()
    finally:
        _restore_tokens()


def get_profile_secret(name: str, *, environ: Optional[Mapping[str, str]] = None) -> str:
    """Resolve one secret via Hermes's profile-scoped ``agent.secret_scope.get_secret``.

    When an explicit *environ* mapping is passed (e.g. in unit tests), reads solely from
    that mapping. Otherwise delegates strictly to ``agent.secret_scope.get_secret`` and
    fails closed (returns ``""``) if unavailable — never falling back to process-global
    ``os.environ`` (H10).
    """
    key = str(name or "").strip()
    if not key:
        return ""
    if environ is not None:
        return str(environ.get(key) or "").strip()
    try:
        from agent.secret_scope import get_secret
        val = get_secret(key, "")
        return str(val or "").strip()
    except Exception:
        return ""


def resolve_env_value(environ: Optional[Mapping[str, str]], key: str, legacy_key: str = "") -> str:
    """Read a profile-scoped secret with seamless fallback from ``LOOKOUT_*`` to legacy ``PROACTIVE_*``."""
    val = get_profile_secret(key, environ=environ)
    if val:
        return val
    fallback = legacy_key.strip()
    if not fallback and key.startswith("LOOKOUT_"):
        fallback = "PROACTIVE_" + key[len("LOOKOUT_"):]
    if fallback:
        return get_profile_secret(fallback, environ=environ)
    return ""


def resolve_account_env_value(
    environ: Optional[Mapping[str, str]],
    key: str,
    account: str = "",
    legacy_key: str = "",
    *,
    allow_base_fallback: bool = True,
) -> str:
    """Resolve an optional account-suffixed secret (e.g. ``LOOKOUT_IMAP_USER_WORK``).

    When *allow_base_fallback* is ``False`` and a non-empty *account* is given, base
    unsuffixed keys are NOT returned so named accounts never silently inherit or leak
    another account's credentials.
    """
    acct = _ACCT_SUFFIX_RE.sub("_", str(account or "").strip()).strip("_").upper()
    if acct:
        scoped = resolve_env_value(environ, f"{key}_{acct}", f"{legacy_key}_{acct}" if legacy_key else "")
        if scoped:
            return scoped
        if not allow_base_fallback:
            return ""
    return resolve_env_value(environ, key, legacy_key)


def resolve_imap_account_secrets(
    cfg: MailConfig,
    account: str = "",
    *,
    environ: Optional[Mapping[str, str]] = None,
    multi_account: bool = False,
) -> tuple[str, str, str, int]:
    """Resolve ``(host, user, password, port)`` for one IMAP account without cross-account fallback.

    Rules:
    - If *account* is empty (single default account): reads base secrets.
    - If *multi_account* is True (e.g. ``accounts: [personal, work]``): each named account
      (other than literal ``default`` without scoped overrides) must use its own
      ``_<ACCOUNT>`` secrets so one account never silently logs into or leaks credentials
      from the base account.
    - Even for a single named account, if ANY ``_<ACCOUNT>`` IMAP secret is defined, base
      fallback is disabled for all remaining fields of that account so a missing
      ``LOOKOUT_IMAP_PASSWORD_WORK`` never sends the base password to ``imap.work.example``.
    """
    acct = str(account or "").strip()
    has_any_scoped = bool(acct) and any(
        resolve_account_env_value(environ, k, acct, leg, allow_base_fallback=False)
        for k, leg in (
            (cfg.imap_host_env, ""),
            (cfg.imap_user_env, ""),
            (cfg.imap_pass_env, ""),
            ("LOOKOUT_IMAP_PORT", "PROACTIVE_IMAP_PORT"),
        )
    )
    if not acct:
        allow_base = True
    elif has_any_scoped:
        allow_base = False
    elif multi_account and acct.lower() != "default":
        allow_base = False
    else:
        allow_base = True

    host = resolve_account_env_value(environ, cfg.imap_host_env, acct, allow_base_fallback=allow_base)
    user = resolve_account_env_value(environ, cfg.imap_user_env, acct, allow_base_fallback=allow_base)
    password = resolve_account_env_value(environ, cfg.imap_pass_env, acct, allow_base_fallback=allow_base)
    raw_port = resolve_account_env_value(
        environ,
        "LOOKOUT_IMAP_PORT",
        acct,
        "PROACTIVE_IMAP_PORT",
        allow_base_fallback=allow_base,
    ) or "993"
    port = int(raw_port) if raw_port.isdigit() else 993
    return host, user, password, port


def _as_bool(val: Any, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"true", "1", "yes", "on"}:
            return True
        if low in {"false", "0", "no", "off"}:
            return False
    return default


def _as_int(val: Any, default: int, *, minimum: int = 0, maximum: int = 1000) -> int:
    if isinstance(val, bool):
        return default
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def _as_float(val: Any, default: float, *, minimum: float = 0.25, maximum: float = 168.0) -> float:
    if isinstance(val, bool):
        return default
    try:
        parsed = float(val)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def _as_map(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}


def _unique_strings(raw: Any, *, lower: bool = False) -> Tuple[str, ...]:
    if isinstance(raw, str):
        items: Any = [raw]
    elif isinstance(raw, (list, tuple)):
        items = raw
    else:
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = str(item or "").strip()
        if lower:
            s = s.lower()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return tuple(out)


def load_comms_config(raw: Optional[Mapping[str, Any]] = None) -> CommsConfig:
    data = _as_map(raw)
    raw_mode = str(data.get("mode", "shadow") or "shadow").strip().lower()
    mode = raw_mode if raw_mode in VALID_MODES else "shadow"

    m = _as_map(data.get("mail"))
    raw_mb = str(m.get("backend", "auto") or "auto").strip().lower()
    mail_backend = raw_mb if raw_mb in VALID_MAIL_BACKENDS else "auto"
    accounts = _unique_strings(m.get("accounts"), lower=False)
    vips = _unique_strings(m.get("vip_senders"), lower=True)
    ignore = _unique_strings(m.get("ignore_senders"), lower=True)
    mail_cfg = MailConfig(
        enabled=_as_bool(m.get("enabled"), True),
        backend=mail_backend,
        account=str(m.get("account") or "").strip(),
        accounts=accounts,
        folder=str(m.get("folder") or "INBOX").strip() or "INBOX",
        lookback_hours=_as_int(m.get("lookback_hours"), 48, minimum=1, maximum=336),
        max_messages=_as_int(m.get("max_messages"), 25, minimum=1, maximum=100),
        realtime_idle=_as_bool(m.get("realtime_idle"), False),
        llm_triage=_as_bool(m.get("llm_triage"), False),
        max_llm_triage_per_scan=_as_int(m.get("max_llm_triage_per_scan"), 5, minimum=1, maximum=20),
        triage_privacy_gate=_as_bool(m.get("triage_privacy_gate"), True),
        vip_senders=vips,
        ignore_senders=ignore,
        imap_host_env=str(m.get("imap_host_env") or "LOOKOUT_IMAP_HOST").strip(),
        imap_user_env=str(m.get("imap_user_env") or "LOOKOUT_IMAP_USER").strip(),
        imap_pass_env=str(m.get("imap_pass_env") or "LOOKOUT_IMAP_PASSWORD").strip(),
    )

    c = _as_map(data.get("calendar"))
    raw_cb = str(c.get("backend", "auto") or "auto").strip().lower()
    cal_backend = raw_cb if raw_cb in VALID_CAL_BACKENDS else "auto"
    ics_paths = _unique_strings(c.get("ics_paths"), lower=False)
    cal_ids = _unique_strings(c.get("calendar_ids"), lower=False) or ("primary",)
    cal_cfg = CalendarConfig(
        enabled=_as_bool(c.get("enabled"), True),
        backend=cal_backend,
        account=str(c.get("account") or "").strip(),
        calendar_ids=cal_ids,
        ics_paths=ics_paths,
        ics_url_env=str(c.get("ics_url_env") or "LOOKOUT_CALENDAR_ICS_URL").strip(),
        lookahead_hours=_as_int(c.get("lookahead_hours"), 48, minimum=1, maximum=336),
        min_buffer_minutes=_as_int(c.get("min_buffer_minutes"), 15, minimum=0, maximum=180),
    )

    return CommsConfig(
        mode=mode,
        interval_hours=_as_float(data.get("interval_hours"), 0.5, minimum=0.25, maximum=168.0),
        min_idle_hours=_as_float(data.get("min_idle_hours"), 0.25, minimum=0.05, maximum=48.0),
        max_findings_per_scan=_as_int(data.get("max_findings_per_scan"), 5, minimum=1, maximum=25),
        degraded_alert_threshold=_as_int(data.get("degraded_alert_threshold"), 3, minimum=0, maximum=50),
        mail=mail_cfg,
        calendar=cal_cfg,
    )


def read_comms_config_from_ctx(ctx: Any) -> CommsConfig:
    return load_comms_config({
        "mode": ctx.get_config("mode", "shadow"),
        "interval_hours": ctx.get_config("interval_hours", 0.5),
        "min_idle_hours": ctx.get_config("min_idle_hours", 0.25),
        "max_findings_per_scan": ctx.get_config("max_findings_per_scan", 5),
        "degraded_alert_threshold": ctx.get_config("degraded_alert_threshold", 3),
        "mail": ctx.get_config("mail", {}),
        "calendar": ctx.get_config("calendar", {}),
    })
