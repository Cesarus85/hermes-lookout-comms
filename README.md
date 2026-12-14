![Hermes Lookout Comms](docs/banner.png)

# hermes-lookout-comms

A strictly **read-only Email & Calendar companion plugin** for **[Hermes Agent](https://github.com/NousResearch/hermes-agent)** and **[`hermes-lookout`](https://github.com/Cesarus85/hermes-lookout)** — bundled with the ready-to-install **Hermes Lookout Complete Pack** (`hermes-pack-comms.yaml`).

Get near-real-time alerts for genuinely important emails (via **RFC 2177 `IMAP IDLE`** with zero polling and zero LLM tokens while idle), a transparent **2-Stage Hybrid Triage Pipeline** (0-token deterministic Stage 1 + optional opt-in headers-only AI Stage 2), read-only **VIP contact warmup**, natural-language rule management (`comms_rules`), and cross-source **Mail ↔ Calendar conflict detection** — strictly read-only by architecture so the plugin cannot send mail, alter read flags, or edit calendar events.

---

## Security, Privacy & Zero-Residue Guarantees

- **Strictly read-only by design:**
  - **Never sends, drafts, deletes, or moves emails.**
  - **Never sets the `\Seen` flag** — uses `IMAP EXAMINE INBOX` (server-enforced read-only), `IMAP BODY.PEEK`, `himalaya envelope list`, and `gog --gmail-no-send --enable-commands=gmail.search`.
  - **Never reads email bodies** — even when optional Stage 2 AI triage is enabled, **only** sanitized `From` and `Subject` headers are ever inspected.
  - **Never creates, edits, or deletes calendar events** — `google_oauth` uses Hermes's official managed `oauth:` grant (`calendar.readonly` scope via `credentialed_provider_request`, strictly HTTP `GET`).
- **Verified TLS & redirect-safe network transport:**
  - Every `imaplib.IMAP4_SSL` connection (short-lived scans, header warmup, and persistent `IMAP IDLE`) explicitly uses `ssl.create_default_context()` with `check_hostname = True` and `verify_mode = ssl.CERT_REQUIRED`.
  - Remote `.ics` calendar URLs enforce `https://` with verified TLS and refuse non-`https://` or cross-host/cross-port redirects so private ICS links can never be downgraded or leaked across hosts.
- **Hermes-native credentials boundary & multiplex-safe scoping:** All secrets (`LOOKOUT_IMAP_*`, `LOOKOUT_CALENDAR_ICS_URL`) are resolved strictly through Hermes's profile-scoped `agent.secret_scope.get_secret` (binding the profile secret scope cleanly on background poller & `IMAP IDLE` threads under `gateway.multiplex_profiles: true`), and Google Calendar OAuth is stored and refreshed exclusively by Hermes (`hermes auth add hermes-lookout-comms:google-calendar`). This plugin never reads `.env` files, `auth.json`, third-party CLI configs, keychains, or token files directly.
- **Zero-residue & profile-isolated:** Never touches `SOUL.md`, `MEMORY.md`, `cron/jobs.json`, `auth.json`, or unrelated `config.yaml` keys. All plugin state (dedup ledger, per-source health tracking, and Stage 2 triage cache) lives solely in `<HERMES_HOME>/plugin-data/hermes-lookout-comms/comms.db`.
- **Dependency Policy & Plugin Host Isolation:** Uses only the Python standard library and officially documented public Hermes plugin APIs (`agent.secret_scope` and `hermes_cli.plugin_provider_requests` for managed OAuth via `credentialed_provider_request`). No mandatory third-party `pip` dependencies and no undocumented Hermes internal imports. Verified compatible with `plugins.isolation: host` and passes `hermes plugins validate` with `security scan — safe`, `no core override`, `runs in the plugin host`, and verified `declared tools`.
- **Safe defaults:** Starts in `shadow` mode (local preview only) with Stage 2 AI triage **`off`** (`0` LLM tokens out of the box).

---

## 2-Stage Hybrid Detection Architecture (`v1.3.2`)

*(See [CHANGELOG.md](CHANGELOG.md) for full release notes and upgrade details.)*

`hermes-lookout-comms` separates fast, zero-cost deterministic detection from optional semantic understanding so you never waste tokens on newsletters, routine OTP codes, or obvious signals:

```text
Unread Mail Envelope (From + Subject only — never bodies)
   │
   ├─► Stage 1: Deterministic Engine (ALWAYS ON — 0 LLM tokens)
   │     1. Mail ↔ Calendar Clash (reschedule/cancel matching an upcoming event)   → [HIGH] Finding
   │     2. Ignore Senders (/comms ignore)                                       → Dropped
   │     3. Watch Items (/comms watch — "tell me when X arrives")                → [HIGH] Watch Match
   │     4. VIP Senders (/comms vip)                                             → [HIGH] VIP Mail
   │     5. Routine OTP / 2FA Verification Codes (keeping security incidents,    → Dropped / Redacted
   │        redacting any inline OTP/PIN/TAN codes before forwarding)
   │     6. Bulk / Newsletter / NoReply (except urgent transactional alerts)     → Dropped
   │     7. Calendar-Invite Cross-Check (accepted in calendar → zero duplicates) → Skipped / Tailored
   │     8. Keywords, German compounds & human time/day cues (promo-guarded)     → Important Mail
   │     9. Promo / Marketing subjects (Rabatt, Sale, % off, Newsletter, …)      → Dropped
   │
   └─► Remaining Ambiguous Human Email (no Stage 1 keyword or time cue)
         │
         ├─ Stage 2 OFF (default): Skipped cleanly (0 tokens) — reported in `/comms scan` filter summary
         └─ Stage 2 ON (/comms triage on):
              • Checks persistent SQLite cache (`triage_cache` in `comms.db`) first → 0 tokens on repeat scans
              • Privacy gate (`triage_privacy_gate: true` default): keeps sensitive banking/PIN/password/medical headers local
              • Batches up to `max_llm_triage_per_scan` (default 5) uncached human mails into ONE Hermes `ctx.llm` call
              • Sends ONLY `From` + `Subject` (max 160 / 200 chars, newlines stripped)
              • Caches both positive & negative decisions for 30 days (fail-open on errors/timeouts)
              • Actionable results emit `AI Triage Mail: …` with full read/archive auto-resolve!
```

### Stage 1: Deterministic Rules (Default, 0 LLM Tokens)

1. **Mail ↔ Calendar Clash Detection *(high priority)*:** Spots unread emails mentioning a reschedule or cancellation (`rescheduled`, `cancelled`, `moved to`, `verschoben`, `abgesagt`) that match an upcoming calendar event.
2. **Smart Calendar-Invite Cross-Check:** Compares invitation emails (*"Invitation: …"*, *"Updated Invitation: …"*, *"Einladung: …"*) against loaded calendar events (date-aware):
   - Already in your calendar **and accepted** (`responseStatus == "accepted"`) → **skipped** (zero duplicate noise).
   - Already in your calendar, still **unconfirmed** (`needsAction` / `tentative`) → kept with tailored hint *"Already on your calendar — just review or RSVP if needed."*
3. **Calendar Overlaps *(high priority)* & Tight Buffers:** Flags timed events on the same day that overlap or leave less than `min_buffer_minutes` (default `15` min) between them.
4. **Important Upcoming Events (next 24h):** Flights, doctors, deadlines, interviews, or events with an explicit location trigger a timely preparation prompt.
5. **VIP & Ignore Senders + Strict Newsletter Filter:**
   - `/comms vip add <address/domain>` — VIP senders **always** pass through as `high` priority (bypassing Adaptive Silence backoff in `hermes-lookout`), labeled `VIP Mail: …`.
   - `/comms ignore add <address/domain>` — Ignored senders are dropped everywhere, even on urgent subjects.
   - Bulk/newsletter/noreply spam and promo subjects are filtered automatically while keeping critical transactional alerts (flights, invoices, bookings, delivery alerts), German compound words (*Arzttermin*, *Tischreservierung*, *Zahlungserinnerung*, *Kündigungsfrist*), and concrete human time/day cues (*"Tomorrow mow lawn"*, *"Morgen Rasenmähen"*, *"Friday 16:00 pickup"*).
   - `/comms scan` prints a compact filter summary (e.g. `Filtered: 2 no-signal, 1 bulk/newsletter`) so you immediately see why any unread email was skipped.

### Stage 2: Optional AI Header Triage (Opt-In, Default `off`)

Some real-world human emails contain neither a keyword nor a date — for example:
- *"Can you pick up the kids' keys?"*
- *"Kannst du dich um die Hecke kümmern?"*
- *"Quick question about the lease"*

Enable optional Stage 2 AI header triage when you want semantic judgment on those remaining ambiguous human emails:

```text
/comms triage on              # Enable opt-in Stage 2 batched AI header triage (1 call/scan)
/comms triage limit 5         # Cap uncached mails per scan (1..20, default 5)
/comms triage privacy on|off  # Keep sensitive banking/PIN/password/medical headers local (default: on)
/comms triage status          # Inspect toggle, cap, privacy gate, cache size & host ctx.llm readiness
/comms triage clear-cache     # Clear cached decisions (e.g. after switching models)
/comms triage off             # Return to 100% 0-token Stage 1 deterministic mode
/comms watch add Dana contract --days 14   # 0-token [HIGH] watch item ("tell me when X arrives")
/comms watch list             # List active watch items
/comms watch remove 1         # Remove watch item by ID or pattern
```

Or toggle it with one click in the **`hermes-lookout` Web Dashboard / Native Desktop Panel** (*Mail & Calendar* tab) or naturally in chat (*"turn on AI mail header triage"*).

#### Privacy, Cost & Reliability Guarantees for Stage 2

- **Headers only — never bodies:** Physically restricted to `MailEnvelope.sender` and `MailEnvelope.subject` (control characters collapsed, capped at 160 / 200 chars). Email bodies are never fetched or transmitted.
- **Evaluate at most once per email:** Every decision (both `actionable=true` and `actionable=false`) is cached for 30 days in `triage_cache` inside `plugin-data/hermes-lookout-comms/comms.db`. Repeated 30-minute scans or IMAP IDLE wakes make **0 LLM calls** for already-evaluated emails.
- **Zero wasted calls on spam or obvious mail:** Ignored senders, bulk/newsletters, promotional subjects, VIPs, and Stage 1 keyword/time matches **never** invoke Stage 2.
- **Bounded per-scan cap:** `mail.max_llm_triage_per_scan` (default `5`, configurable `1..20`) prevents token spikes if an inbox has a backlog of unread mail. Overflow emails are deferred to later scans without losing them.
- **Fail-open & host-managed:** Runs through Hermes Agent's official host-owned `ctx.llm.complete_structured(...)` facade (so the plugin never sees API keys and stays compatible with `plugins.isolation: host`). Any timeout, offline model, or malformed output fails open silently without breaking Stage 1 scans and without caching transient errors.

#### Dedicated Model Routing (`auxiliary.lookout_mail_triage`)

`hermes-lookout-comms` registers its own auxiliary task slot **`lookout_mail_triage`** with Hermes Agent (`provider: auto` by default, following your active Hermes route). To run Stage 2 triage on a dedicated fast local model (Ollama, vLLM, LM Studio, DGX Spark, etc.) or a low-cost router model without changing your main chat model, add an optional block to `<HERMES_HOME>/config.yaml`:

```yaml
auxiliary:
  lookout_mail_triage:
    provider: custom:MyLocalServer   # or ollama, openrouter, etc.
    model: qwen3-8b                  # fast lightweight model
    reasoning_effort: none           # optional: skip thinking tokens for sub-second triage
    timeout: 25
```

---

## Read-Only Warmup, Natural-Language Tool & Auto-Resolve

- **Read-Only 0-Token Contact Warmup (`/comms warmup`):** Inspects only recent `From` + `Date` envelope headers (never fetches bodies, never sets `\Seen`, never auto-adds anything) and suggests recurring human correspondents (≥ 2 emails) as VIP candidates.
- **Natural-Language Agent Tool (`comms_rules` + active tool-routing prompt hint):** Just talk to your agent — *"let me know when an email from Amazon or Dana's contract arrives"*, *"treat @school.example as VIP"*, *"ignore emails from offers@shop.example"*, *"turn on AI mail header triage"*, *"discover my Google calendars"*, or *"suggest VIP contacts from my recent inbox"*. When `mode: active`, a compact system-prompt routing hint ensures the agent invokes `comms_rules` (even behind Hermes progressive tool search) instead of writing custom IMAP/himalaya watcher scripts or cron jobs.
- **Reliable Asynchronous Delivery & Auto-Resolve (`hermes-lookout-comms:finding`, `:resolve`, `hermes-lookout:ack`):** Durable SQLite-backed delivery tracking, asynchronous acknowledgements (`hermes-lookout:ack`), idempotent per-operation delivery IDs, and bounded exponential retry backoff improve resilience to transient Core unloads, restarts, and missing acknowledgements. Mail auto-resolve runs only after an error-free, complete snapshot for that exact account/folder (preserving partial IMAP results on backend fallback, treating missing `SEARCH` responses as incomplete, and handling missing or changed IMAP `UIDVALIDITY` epochs conservatively).

### Acting on an Alert (Creating Calendar Events, Tasks, or Replies)

Because `hermes-lookout-comms` is **strictly read-only by design**, it never sends mail, marks messages read, or modifies your calendar on its own. When an alert arrives in Telegram via [`hermes-lookout`](https://github.com/Cesarus85/hermes-lookout), five one-tap buttons let you decide what happens next:

- **`💬 Handle`** — Hands the alert to your assistant in chat so you can say *"Add this to my calendar tomorrow at 4 PM"*, *"Read the full email and check the time"*, or *"Draft a reply"*. Your assistant waits for your confirmation before executing any write action.
- **`⏰ 2h`** / **`🌅 Tomorrow`** — Snooze silently (0 tokens) for 2 hours or until tomorrow at 08:00.
- **`✓ Done`** — Dismiss this single alert once (0 tokens).
- **`🚫 Decline`** — Close the alert and remember the topic for 30 days so similar alerts are suppressed automatically (0 tokens).

---

## Supported Backends (macOS & Linux)

### Email (`mail.backend: auto | himalaya | gog | imap` + optional Realtime `IMAP IDLE`)
- **Realtime Mode (`/comms realtime on`, RFC 2177 `IMAP IDLE` + fail-open RFC 2971 `IMAP ID`):** Keeps a sleeping TLS connection open using **`EXAMINE INBOX`** (read-only enforced by the IMAP server), enabling OS-level TCP Keepalive (`SO_KEEPALIVE`) and non-poisoning `select.select` + `SSLSocket.pending()` waiting (Python 3.9–3.14). IMAP IDLE provides near-real-time detection with reconnect handling, `UIDNEXT` verification, fail-open RFC 2971 client `ID`, and periodic fallback scans while using zero polling and zero LLM tokens while idle. Detection latency and coverage depend on server behavior, connectivity, configured scan limits (`max_messages`), and mailbox activity. Works with standard IMAP providers (Gmail, Fastmail, iCloud, GMX, Posteo, Proton Bridge, Office 365 with IMAP, self-hosted Dovecot/Cyrus) via Hermes profile secrets (`LOOKOUT_IMAP_*`, plus optional per-account `LOOKOUT_IMAP_*_<ACCOUNT>` overrides and legacy `PROACTIVE_IMAP_*` fallback).
- **`imap` *(recommended for macOS & headless Linux — zero extra CLI tools)*:** Pure Python stdlib `imaplib.IMAP4_SSL` + `BODY.PEEK`. Configure credentials in your Hermes profile secrets (resolved strictly via `agent.secret_scope.get_secret`):
  ```dotenv
  LOOKOUT_IMAP_HOST=imap.example.com
  LOOKOUT_IMAP_USER=you@example.com
  LOOKOUT_IMAP_PASSWORD=your-app-password
  ```
- **`himalaya`:** Uses `himalaya envelope list --output json --quiet`. Supports a single account (`/comms mail account <name>`) or **multiple accounts in parallel** (`/comms mail accounts add <name>`, adding `[account]` tags on findings).
- **`gog`:** Uses `gog gmail search --gmail-no-send --enable-commands=gmail.search`.

### Calendar (`calendar.backend: auto | google_oauth | ics | gog`)
- **`google_oauth` *(Hermes-managed OAuth, strictly `calendar.readonly`)*:** Declared under `oauth:` in `plugin.yaml` and executed via Hermes's official `credentialed_provider_request("google-calendar", "GET", ...)`. Hermes signs in, stores, and refreshes the grant in `auth.json` — this plugin never receives or holds any OAuth token. Set your Google Cloud OAuth client ID/secret in Hermes profile secrets (`LOOKOUT_GOOGLE_CLIENT_ID`, `LOOKOUT_GOOGLE_CLIENT_SECRET`) and sign in once:
  ```bash
  hermes auth add hermes-lookout-comms:google-calendar
  ```
  Supports **multiple calendars** and built-in read-only auto-discovery (`/comms calendar discover`) for shared Family or Team calendars.
- **`ics` *(works anywhere with zero OAuth setup)*:** Pure-stdlib RFC 5545 parser for local `.ics` files or a private read-only `https://` ICS URL in Hermes profile secrets (Google Calendar secret ICS link, iCloud, Nextcloud, Outlook). Supports bounded recurrence expansion (`DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`, `BYDAY`, `BYMONTH`, `BYMONTHDAY`, `EXDATE`, `RECURRENCE-ID`) and surfaces an explicit incomplete-coverage warning whenever unsupported RFC 5545 recurrence combinations appear (never inventing dates):
  ```dotenv
  LOOKOUT_CALENDAR_ICS_URL="https://calendar.google.com/calendar/ical/..."
  ```
- **`gog`:** Uses `gog calendar events --enable-commands=calendar.events`.

---

## Quick Installation

```bash
# Install from the official Hermes Plugin Catalog
hermes plugins install hermes-lookout-comms

# Or install the Complete Pack (hermes-lookout + hermes-lookout-comms) with pinned SHAs
hermes plugins pack install https://raw.githubusercontent.com/Cesarus85/hermes-lookout-comms/main/hermes-pack-comms.yaml
```

### Quick Start in Chat

```text
/comms doctor                        # Verify detected email & calendar backends + event bridge
/comms mail account personal         # Optional: select a Himalaya account (if not default)
/comms warmup                        # Optional: suggest recurring human VIP candidates (read-only, 0 tokens)
/comms scan                          # Run a safe read-only preview scan in shadow mode
/comms inbox                         # Review recorded local findings
/comms mode active                   # Forward findings & auto-resolves to hermes-lookout
/comms realtime on                   # Enable near-real-time IMAP IDLE (EXAMINE INBOX, read-only)
/comms triage on                     # Optional: enable Stage 2 headers-only AI triage (default off)
```

---

## Command Reference

### In-Chat Slash Commands (`/comms`) & CLI (`hermes comms ...`)

| Command | Description |
| --- | --- |
| `/comms status` | Show mode, backends, accounts, VIP/Ignore counts, Stage 2 triage state, calendars & IMAP IDLE |
| `/comms mode <off\|shadow\|active>` | Switch operating mode (`active` forwards findings & resolves to `hermes-lookout`) |
| `/comms scan` | Trigger an immediate read-only Mail & Calendar scan (shows filter & AI triage stats) |
| `/comms inbox [clear]` | List or clear locally recorded findings |
| `/comms warmup [limit]` | Suggest recurring human VIP candidates from recent envelope headers (read-only, 0 tokens) |
| `/comms triage <on\|off\|status\|limit <1..20>\|privacy <on\|off>\|clear-cache>` | Toggle or configure optional Stage 2 headers-only AI mail triage & privacy gate (default `off`, privacy gate `on`) |
| `/comms realtime <on\|off\|status>` | Toggle or inspect RFC 2177 `IMAP IDLE` realtime watching |
| `/comms vip [list\|add <addr>\|remove <addr>\|clear]` | Manage VIP senders (always pass through as `[HIGH]`) |
| `/comms ignore [list\|add <addr>\|remove <addr>\|clear]` | Manage ignored senders (always dropped) |
| `/comms mail <on\|off\|account <name>>` | Toggle email scanning or switch single account |
| `/comms mail accounts [list\|add <name>\|remove <name>\|clear]` | Monitor multiple email accounts in parallel (adds `[account]` tags & per-account IDLE) |
| `/comms calendar <on\|off\|list\|add <id>\|remove <id>\|discover>` | Manage calendars or discover readable Google Calendars via read-only GET |
| `/comms interval <hours>` | Set fallback polling interval (`0.25` to `168` hours, default `0.5` = 30 min; whole-hour intervals `>= 1h` run via Hermes's native `idle_task` honoring `min_idle_hours`, while sub-hour and fractional-hour intervals such as `0.5h` or `1.5h` run on exact cadence via the background poller because Hermes exposes no sub-hour idle-time API) |
| `/comms health [status\|threshold <0..50>\|reset]` | Inspect per-source degraded failure counters (`mail`, `calendar`, `ai_triage`) and configure the consecutive-failure alert threshold (default `3`, auto-heals on recovery) |
| `/comms doctor` | Verify detected backends, source health, Stage 2 `ctx.llm` readiness, read-only guarantees & zero-residue status |

### Security & Data Disclosure

| Surface | Scope & Guarantees |
| --- | --- |
| **Local files written** | Strictly `<HERMES_HOME>/plugin-data/hermes-lookout-comms/comms.db` (`0700`/`0600`) and `plugins.entries.hermes-lookout-comms` inside `<HERMES_HOME>/config.yaml`. Never mutates `SOUL.md`, `MEMORY.md`, `cron/jobs.json`, or `auth.json`. |
| **Credentials & transport** | Resolves `LOOKOUT_IMAP_*` and `LOOKOUT_CALENDAR_ICS_URL` strictly via Hermes's profile-scoped `agent.secret_scope.get_secret` (multiplex-safe on background threads). Google Calendar OAuth uses Hermes's managed `oauth:` grant (`credentialed_provider_request`, `calendar.readonly` scope). All `IMAP4_SSL` sockets enforce `ssl.create_default_context()` certificate & hostname verification; remote ICS fetches enforce `https://` and refuse cross-host or scheme-downgrade redirects. Never reads `.env`, `auth.json`, third-party CLI configs, keychains, or token files directly. |
| **External permissions** | **Strictly read-only:** `IMAP EXAMINE INBOX` / `BODY.PEEK`, `himalaya envelope list`, `gog --gmail-no-send`, HTTP `GET` to Google Calendar v3 (`www.googleapis.com`) or configured `https://` `.ics` URLs. Never fetches email bodies, never sets `\Seen`, never sends mail, never edits calendar events. |
| **Optional Stage 2 AI triage** | **Off by default (`0` tokens).** When opted in (`/comms triage on`), sends **only** sanitized `From` + `Subject` headers of remaining ambiguous human emails through Hermes's host-owned `ctx.llm` facade (cached 30 days in `comms.db`, bounded per-scan cap on uncached candidates and provider calls, fail-open). With `mail.triage_privacy_gate: true` (default), sensitive banking/IBAN/PIN/password/medical headers never enter Stage 2 (including previously cached entries). |
| **Sensitive payload disclosure** | Sensitive Stage 1/Stage 2 findings (including security incidents containing verification codes) keep full detail locally in `/comms inbox`, while event payloads emitted to `hermes-lookout` redact raw sensitive subjects, senders, and inline codes (`sensitive: true`) to prevent them from entering automatic chat/gateway model context. |
| **Clean removal** | `hermes comms teardown --purge` deletes `plugin-data/hermes-lookout-comms/` completely. |

### Upgrade & Backward Compatibility

- **In-place SQLite upgrades:** Existing SQLite databases are upgraded in place through additive migrations (delivery state tracking, durable `pending_resolves` / `completed_resolves`, account/folder/event provenance, and privacy flags) designed to preserve existing findings, VIP/Ignore/Watch rules, source-health information, and Stage 2 triage cache entries.
- **Conservative legacy provenance:** Accountless pre-upgrade findings are never merged across unrelated accounts on matching subject + local UID alone; unambiguous re-identifications preserve existing fingerprints and `hermes-lookout` linkages.
- **Companion pairing:** Pairs seamlessly with `hermes-lookout` (`v1.2.4` recommended for full asynchronous `hermes-lookout:ack` delivery and resolve confirmation) and continues working standalone when `hermes-lookout` is not installed.

### Clean Uninstall (Zero Residue)

```bash
hermes comms teardown --purge
hermes plugins remove hermes-lookout-comms
```

---

## Running Tests

```bash
python3 -W error -m unittest discover -s tests -v
```

*(Note: Both English and German email subjects, appointment keywords, invitation formats, and optional Stage 2 header triage are supported out of the box.)*
