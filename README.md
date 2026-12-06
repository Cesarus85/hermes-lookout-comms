# hermes-proactive-comms

A strictly **read-only Email & Calendar companion plugin** for **[Hermes Agent](https://github.com/NousResearch/hermes-agent)** and [`hermes-proactive`](https://github.com/Cesarus85/hermes-proactive) — bundled with the ready-to-install **Proactivity + Mail + Calendar Plugin Pack** (`hermes-pack-comms.yaml`).

Get near-instant alerts for genuinely important emails (via **RFC 2177 `IMAP IDLE`** with zero polling and zero LLM tokens while idle) and cross-source **Mail ↔ Calendar conflict detection**, without ever risking accidental sends, read-flag changes, or calendar edits.

---

## Security & Zero-Residue Guarantees

- **Strictly read-only by design:**
  - **Never sends, drafts, deletes, or moves emails.**
  - **Never sets the `\Seen` flag** — uses `IMAP EXAMINE INBOX` (server-enforced read-only), `IMAP BODY.PEEK`, `himalaya envelope list`, and `gog --gmail-no-send --enable-commands=gmail.search`.
  - **Never creates, edits, or deletes calendar events** — `google_oauth` performs strictly HTTP `GET` requests and keeps OAuth token refreshes purely in RAM (never rewriting `google_token.json`).
- **Zero-residue & profile-isolated:** Never touches `SOUL.md`, `MEMORY.md`, `cron/jobs.json`, `google_token.json`, or unrelated `config.yaml` keys. All plugin state lives solely in `<HERMES_HOME>/plugin-data/hermes-proactive-comms/comms.db`.
- **Zero external Python dependencies:** 100% Python standard library. Passes `hermes plugins validate` with `security scan — safe` and `no core override`.
- **Safe default (`shadow` mode):** Collects findings locally (`/comms inbox`) first; only forwards events over Hermes's official plugin event bus (`hermes-proactive-comms:finding` & `:resolve`) after you run `/comms mode active`.

---

## Supported Backends (macOS & Linux)

### Email (`mail.backend: auto | himalaya | gog | imap` + optional Realtime `IMAP IDLE`)
- **Realtime Mode (`/comms realtime on`, RFC 2177 `IMAP IDLE`):** Keeps a single sleeping TLS connection open using **`EXAMINE INBOX`** (read-only enforced by the IMAP server). Uses **0 polling and 0 LLM tokens while idle** and reacts within ~2–5 seconds when a new email arrives. Works with any standard IMAP provider (Gmail, Fastmail, iCloud, GMX, Posteo, Proton Bridge, Office 365 with IMAP, self-hosted Dovecot/Cyrus) via either `PROACTIVE_IMAP_*` env vars or existing `himalaya` accounts.
- **`imap` *(recommended for headless Linux servers — zero extra CLI tools)*:** Pure Python stdlib `imaplib.IMAP4_SSL` + `BODY.PEEK`. Credentials are read solely from `<HERMES_HOME>/.env`:
  ```dotenv
  PROACTIVE_IMAP_HOST=imap.example.com
  PROACTIVE_IMAP_USER=you@example.com
  PROACTIVE_IMAP_PASSWORD=your-app-password
  ```
- **`himalaya`:** Uses `himalaya envelope list --output json --quiet`. Supports a single account (`/comms mail account <name>`) or **multiple accounts in parallel** (`/comms mail accounts add <name>`, including one `IMAP IDLE` watcher per account and `[account]` tags on findings).
- **`gog`:** Uses `gog gmail search --gmail-no-send --enable-commands=gmail.search`.

### Calendar (`calendar.backend: auto | google_oauth | ics | gog`)
- **`google_oauth`:** Auto-discovers `<HERMES_HOME>/google_token.json` (e.g. from the `google-workspace` skill), refreshes expired access tokens strictly in memory, and reads events via HTTP `GET` only. Supports **multiple calendars** and built-in read-only auto-discovery (`/comms calendar discover`) for shared Family or Team calendars.
- **`ics` *(works anywhere with zero OAuth setup)*:** Pure-stdlib RFC 5545 parser for local `.ics` files or a private read-only `https://` ICS URL in `<HERMES_HOME>/.env` (Google Calendar secret ICS link, iCloud, Nextcloud, Outlook):
  ```dotenv
  PROACTIVE_CALENDAR_ICS_URL="https://calendar.google.com/calendar/ical/..."
  ```
- **`gog`:** Uses `gog calendar events --enable-commands=calendar.events`.

---

## What Gets Detected (`v0.3.1`, 0 LLM tokens, deterministic)

1. **Mail ↔ Calendar Clash Detection:** Spots unread emails mentioning a reschedule or cancellation (`rescheduled`, `cancelled`, `moved to`, `verschoben`, `abgesagt`) that match an upcoming calendar event.
2. **Smart Calendar-Invite Cross-Check:** Compares invitation emails (*"Invitation: …"*, *"Updated Invitation: …"*, *"Einladung: …"*) against loaded calendar events (date-aware):
   - Already in your calendar **and accepted** (`responseStatus == "accepted"`) → **skipped** (zero duplicate noise).
   - Already in your calendar, still **unconfirmed** (`needsAction` / `tentative`) → kept with tailored hint *"Already on your calendar — just review or RSVP if needed."*
3. **Calendar Overlaps & Tight Buffers:** Flags timed events on the same day that overlap or leave less than `min_buffer_minutes` (default `15` min) between them.
4. **Important Upcoming Events (next 24h):** Flights, doctors, deadlines, interviews, or events with an explicit location trigger a timely preparation prompt.
5. **VIP & Ignore Senders + Strict Newsletter Filter:**
   - `/comms vip add <address/domain>` — VIP senders **always** pass through even without urgent subject keywords (labeled `VIP Mail: …`).
   - `/comms ignore add <address/domain>` — Ignored senders are dropped everywhere, even on urgent subjects.
   - Bulk/newsletter/noreply spam is filtered automatically while keeping critical transactional alerts (flights, invoices, bookings, delivery alerts).
6. **Automatic Auto-Resolve (`hermes-proactive-comms:resolve`):** As soon as a notified email is read/archived or a notified calendar event ends, `hermes-proactive-comms` signals `hermes-proactive` to automatically close (`resolved`) the matching inbox item — fail-safe: mail auto-resolve runs only after an error-free scan and guards against `max_messages` truncation.

---

## One-Command Installation (Complete Pack)

Install **both** `hermes-proactive` and `hermes-proactive-comms` together with pinned commit SHAs:

```bash
hermes plugins pack install https://raw.githubusercontent.com/Cesarus85/hermes-proactive-comms/main/hermes-pack-comms.yaml
```

### Quick Start in Chat

```text
/comms doctor                        # Verify detected email & calendar backends + event bridge
/comms mail account personal         # Optional: select a Himalaya account (if not default)
/comms scan                          # Run a safe read-only preview scan in shadow mode
/comms inbox                         # Review recorded local findings
/comms mode active                   # Forward findings & auto-resolves to hermes-proactive
/comms realtime on                   # Enable near-instant IMAP IDLE (EXAMINE INBOX, read-only)
```

---

## Command Reference

### In-Chat Slash Commands (`/comms`)

| Command | Description |
| --- | --- |
| `/comms status` | Show active mode, backends, accounts, VIP/Ignore counts, calendars & IMAP IDLE status |
| `/comms mode <off\|shadow\|active>` | Switch operating mode (`active` forwards findings & resolves to `hermes-proactive`) |
| `/comms scan` | Trigger an immediate read-only Mail & Calendar scan |
| `/comms inbox [clear]` | List or clear locally recorded findings |
| `/comms realtime <on\|off\|status>` | Toggle or inspect RFC 2177 `IMAP IDLE` realtime watching |
| `/comms vip [list\|add <addr>\|remove <addr>\|clear]` | Manage VIP senders (always pass through) |
| `/comms ignore [list\|add <addr>\|remove <addr>\|clear]` | Manage ignored senders (always dropped) |
| `/comms mail <on\|off\|account <name>>` | Toggle email scanning or switch single account |
| `/comms mail accounts [list\|add <name>\|remove <name>\|clear]` | Monitor multiple email accounts in parallel (adds `[account]` tags & per-account IDLE) |
| `/comms calendar <on\|off\|list\|add <id>\|remove <id>\|discover>` | Manage calendars or discover readable Google Calendars via read-only GET |
| `/comms interval <hours>` | Set fallback polling interval (`0.25` to `168` hours, default `0.5` = 30 min) |
| `/comms doctor` | Verify detected backends, read-only guarantees & zero-residue status |

### Clean Uninstall (Zero Residue)

```bash
hermes comms teardown --purge
hermes plugins remove hermes-proactive-comms
```

---

## Running Tests

```bash
python3 -W error -m unittest discover -s tests -v
```

*(Note: Both English and German email subjects, appointment keywords, and invitation formats are supported out of the box.)*
