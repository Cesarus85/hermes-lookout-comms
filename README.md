# hermes-proactive-comms

Streng **read-only** E-Mail- & Kalender-Companion-Plugin für **Hermes Agent** und [`hermes-proactive`](https://github.com/Cesarus85/hermes-proactive) – inkl. komplettem **Proactivity + Mail + Kalender Plugin-Pack** (`hermes-pack-comms.yaml`).

## Sicherheits- & Zero-Residue-Garantien

* **Streng read-only:** Sendet niemals Mails, setzt **niemals** das `\Seen`-Flag (`himalaya envelope list`, `IMAP BODY.PEEK`, `gog --gmail-no-send`), erstellt/ändert/löscht niemals Kalender-Termine.
* **Spurlos abschaltbar:** Verändert niemals `SOUL.md`, `MEMORY.md`, `cron/jobs.json` oder fremde `config.yaml`-Sektionen. Isolierter Zustand ausschließlich in `<HERMES_HOME>/plugin-data/hermes-proactive-comms/comms.db`.
* **Startet sicher im `shadow`-Modus:** Sammelt Funde erst lokal (`/comms inbox`) und leitet erst nach `/comms mode active` über den offiziellen Hermes-Event-Bus (`hermes-proactive-comms:finding`) an `hermes-proactive` weiter (dort greifen automatisch `/proact declines`, Ruhezeiten, Tageslimit und Telegram-/Desktop-Zustellung).

## Unterstützte Backends (überall nutzbar)

* **E-Mail (`mail.backend: auto | himalaya | gog | imap`):**
  * `himalaya` (`envelope list --output json`)
  * `gog` (`gmail search --gmail-no-send --enable-commands=gmail.search`)
  * `imap` (reine Python-Standardbibliothek `imaplib.IMAP4_SSL` + `BODY.PEEK`, Zugangsdaten nur über `.env`: `PROACTIVE_IMAP_HOST`, `PROACTIVE_IMAP_USER`, `PROACTIVE_IMAP_PASSWORD`)
* **Kalender (`calendar.backend: auto | google_oauth | ics | gog`):**
  * `google_oauth` (erkennt automatisch `<HERMES_HOME>/google_token.json` mit Calendar-Scope, führt Token-Refresh ausschließlich im RAM durch — ändert `google_token.json` niemals — und ruft streng nur HTTP `GET` auf Google Calendar API v3 auf)
  * `ics` (reiner stdlib RFC-5545-Parser für lokale `.ics`-Dateien oder read-only HTTPS-ICS-Feed über `.env`: `PROACTIVE_CALENDAR_ICS_URL` — klappt mit Google Calendar, iCloud, Nextcloud, Outlook!)
  * `gog` (`calendar events --enable-commands=calendar.events`)

## Was erkannt wird (0 LLM-Tokens, deterministisch)

1. **Mail ↔ Kalender Abgleich:** Ungelesene Mail erwähnt Verschiebung/Absage (`verschoben`, `abgesagt`, `rescheduled`, `cancelled`) zu einem bevorstehenden Kalender-Termin.
2. **Termin-Überschneidungen & knapper Puffer:** Zwei Termine am selben Tag überschneiden sich oder haben weniger als `min_buffer_minutes` (Default 15 Min.) Puffer.
3. **Wichtige Termine in den nächsten 24 h:** Reisen, Arzt, Deadlines oder Termine mit Ort → rechtzeitiger Vorbereitungs-Hinweis.
4. **Wichtige ungelesene Mails (mit hartem Newsletter-/NoReply-Filter):** Rechnungen, Mahnungen, Fristen, Buchungen, Rückrufe/Antwort-Bitten – Werbung und normale Newsletter bleiben stumm.

## Ein-Befehl-Installation (Komplett-Pack: Proaktivität + E-Mail + Kalender)

```bash
hermes plugins pack install https://raw.githubusercontent.com/Cesarus85/hermes-proactive-comms/main/hermes-pack-comms.yaml
```

## Steuerung & Rückbau

```text
/comms doctor          # Prüft erkannte E-Mail-/Kalender-Backends & Event-Bridge
/comms scan            # Einmaliger Read-Only-Test-Scan
/comms inbox           # Gespeicherte Funde ansehen
/comms mode active     # Aktiviert die Weiterleitung an hermes-proactive
/comms off             # Sofort stummschalten
```

```bash
# Vollständiger spurloser Rückbau
hermes comms teardown --purge
hermes plugins remove hermes-proactive-comms
```
