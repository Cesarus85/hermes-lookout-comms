# Changelog

All notable changes to `hermes-lookout-comms` are documented in this file.

## [1.3.2] - 2026-12-14

Hardening, delivery reliability, IMAP/calendar correctness, privacy, and host-isolation maintenance release following a comprehensive multi-round security and logic audit. Backward-compatible with existing `v1.3.x` / `v1.2.x` installations and SQLite databases.

### Reliable Asynchronous Delivery, Acknowledgements & Durable Resolve Retries
- **Persistent ACK-confirmed delivery state machine:** Replaced fire-and-forget subscriber-count tracking with durable SQLite-backed delivery tracking (`findings.delivery_state`: `recorded`, `pending`, `in_flight`, `acked`, `terminal_declined`, `standalone`, plus legacy `emitted` on pre-v1.3.2 rows; `pending_resolves.state`: `pending`, `in_flight`), per-operation `delivery_id` tracking, and asynchronous confirmation via `hermes-lookout:ack`. Durable SQLite-backed delivery tracking, asynchronous acknowledgements, and bounded exponential retry backoff improve resilience to transient failures, restarts, and missing acknowledgements.
- **Lost-ACK & retry resilience:** Persisted `ever_dispatched` on findings and source-health alerts so a lost ACK followed by a failed retry retains auto-resolve eligibility when an email is later read.
- **Stale-ACK protection:** Validated positive, negative, and terminal ACKs against per-operation delivery IDs and `completed_resolves` history, preventing delayed out-of-order ACKs from older attempts from resurrecting completed resolves or overwriting newer delivery operations.
- **Atomic resolve queuing & durable retries:** Combined local `mark_resolved()` and `pending_resolves` enqueueing inside a single atomic SQLite transaction, replaced the hard 20-attempt / 14-day drop limits with bounded exponential retry backoff and starvation-free new-finding priority, and surfaced explicit UI states (`awaiting ack`, `pending`, `acked`, `standalone`) in `/comms scan` and `/comms inbox`.
- **Source-health reliability:** Integrated per-source health alerts and recovery resolves (`Active → Shadow → Active`, Core offline/re-enabled, standalone → Core enabled) into the durable ACK-confirmed pipeline without prematurely marking standalone records as externally delivered.

### IMAP Scanning, UIDVALIDITY & Multi-Account Isolation
- **Authoritative IMAP `SEARCH` handling:** Distinguished confirmed empty responses `("OK", [b""])` from missing untagged responses `("OK", [None])` so broken or truncated `SEARCH` replies are never treated as an empty mailbox and never trigger false auto-resolves or false health recovery.
- **Partial-result preservation on backend fallback:** Preserved valid partial IMAP envelopes and incomplete-coverage markers instead of silently overwriting them when an automatic fallback backend (`himalaya` / `gog`) returns an empty list.
- **Conservative `UIDVALIDITY` epoch handling:** Prevented false auto-resolves and duplicate findings across both `mail` and `mail_calendar` when an IMAP server temporarily omits `UIDVALIDITY`, while keeping genuine epoch changes (`77:42` vs `88:42`) separated. Added `source_event_id` disambiguation so distinct calendar events sharing identical titles and end times avoid false merges under missing `UIDVALIDITY`.
- **Strict multi-account & legacy provenance safety:** Scoped fingerprints and provenance by backend, account, and folder; required positive independent identity proof (sender email, timestamp, or explicit account match) before backfilling accountless pre-upgrade legacy rows so unrelated accounts with the same local UID and subject are never merged.

### Privacy, OTP Classification & Sanitized Error Handling
- **OTP & security-incident classification:** Preserved genuine security incidents (e.g., password changes or suspicious logins) while redacting inline OTP/PIN/TAN verification codes across English and German phrasing (including reversed word orders such as `"123456 is your verification code"` and `"123456 ist Ihr Anmeldecode"`) even when promoted by VIP, Watch Match, or incident rules.
- **Uniform credential-safe error redaction:** Sanitized exception text across IMAP scans, `IMAP IDLE`, warmup, ICS fetches, Google Calendar OAuth, source-health findings, logs, status views, and `comms_rules` tool output so raw passwords, tokens, or private ICS URLs are never exposed.

### Calendar Recurrence Handling
- **Bounded RFC 5545 recurrence support:** Restored and hardened bounded `RRULE` expansion for `DAILY`, `WEEKLY`, `MONTHLY` (including `BYMONTHDAY`, month-ends, February/leap years), `YEARLY`, `BYDAY`, `BYMONTH`, `COUNT`, `UNTIL`, `EXDATE`, `RECURRENCE-ID`, and timezone-aware events.
- **Explicit incomplete-coverage reporting:** Unsupported RFC 5545 combinations (e.g., combined `FREQ=MONTHLY;BYMONTHDAY=15;BYDAY=MO`) never invent synthetic dates and now surface an explicit incomplete-coverage warning instead of silently vanishing when `DTSTART` is in the past.

### Profile-Scoped Credentials, Poller Scheduling & Worker Lifecycle
- **Consistent profile secret-scope enforcement:** Enforced required profile `agent.secret_scope` binding uniformly across manual scans, automatic backend selection, sub-hour pollers, native idle tasks, `IMAP IDLE`, warmup, and calendar readers while preserving explicit test env mappings and credential-free paths.
- **Busy-loop elimination & honest interval semantics:** Fixed CPU busy-looping in the background poller during `off` mode and persistent config errors via interruptible waits and bounded backoff; reconciled whole-hour intervals (`>= 1h`, scheduled via Hermes's native `idle_task` honoring `min_idle_hours`) with exact sub-hour and fractional-hour intervals (e.g. `0.25h`, `0.5h`, `1.5h`, `2.5h`) on the background poller.
- **Late-connect & unload shutdown guards:** Prevented blocked credential resolvers returning after `stop()`, `unload()`, or watcher replacement from opening late IMAP connections; updated RFC 2971 IMAP client `ID` version to `1.3.2`.
- **Plugin Host Isolation & Dependency Policy:** Explicitly documented compatibility with `plugins.isolation: host` using only Python stdlib and officially documented public Hermes plugin APIs (`agent.secret_scope` and `hermes_cli.plugin_provider_requests.credentialed_provider_request`), verified live inside Hermes Agent's isolated `PluginHost` subprocess.

### Backward-Compatible Database Migrations & Upgrade Notes
- **Automatic additive SQLite migrations:** Existing SQLite databases are upgraded in place through additive migrations (`delivery_state`, `ever_dispatched`, `operation_delivery_ids`, `source_backend`, `source_account`, `source_folder`, `source_event_id`, `message_ts`, `sensitive`, `pending_resolves`, and `completed_resolves`) designed to preserve existing findings, rules, source-health information, and triage cache entries.
- **Companion recommendation:** Pair with `hermes-lookout` `v1.2.4` for end-to-end asynchronous `hermes-lookout:ack` delivery and resolve confirmation (standalone operation without Core remains supported).

### Regression Coverage
- Added `tests/test_audit_regressions.py`, expanding total unit & regression coverage to **87 tests**, verified with `-B -W error` across Python 3.9, 3.11, 3.12, 3.13, and 3.14 (including standalone execution without sibling Core and live Hermes Agent `plugins.isolation: host` + event-bus integration smoke tests).

---

## [1.3.1] - 2026-12-14
- Registered active system-prompt tool-routing hint for `comms_rules` so natural-language mail/calendar rule requests invoke the plugin reliably behind progressive tool search.

## [1.3.0] - 2026-12-14
- Added routine OTP/2FA suppression, Stage 2 AI triage privacy gate, batched AI header triage, and 0-token watch items (`/comms watch`).

## [1.2.1] - 2026-12-10
- Switched IMAP scanning to stable UIDs, overhauled the stdlib ICS parser, and hardened mail/calendar analysis.

## [1.2.0] - 2026-12-08
- Enforced verified TLS on all `IMAP4_SSL` sockets and same-host HTTPS-only redirects for remote ICS calendars.
