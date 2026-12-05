# hermes-proactive-comms

Streng **read-only** E-Mail- & Kalender-Companion-Plugin für **Hermes Agent** und [`hermes-proactive`](https://github.com/Cesarus85/hermes-proactive) – inkl. komplettem **Proactivity + Mail + Kalender Plugin-Pack** (`hermes-pack-comms.yaml`).

## Sicherheits- & Zero-Residue-Garantien

* **Streng read-only:** Sendet niemals Mails, setzt **niemals** das `\Seen`-Flag (`himalaya envelope list`, `IMAP BODY.PEEK`, `gog --gmail-no-send`), erstellt/ändert/löscht niemals Kalender-Termine (`google_oauth` ruft ausschließlich HTTP `GET` auf und lässt `google_token.json` unverändert).
* **Spurlos abschaltbar:** Verändert niemals `SOUL.md`, `MEMORY.md`, `cron/jobs.json`, `google_token.json` oder fremde `config.yaml`-Sektionen. Isolierter Zustand ausschließlich in `<HERMES_HOME>/plugin-data/hermes-proactive-comms/comms.db`.
* **Null externe Python-Abhängigkeiten:** Reine Python-Standardbibliothek, besteht `hermes plugins validate` mit `security scan — safe` und `no core override`.
* **Startet sicher im `shadow`-Modus:** Sammelt Funde erst lokal (`/comms inbox`) und leitet erst nach `/comms mode active` über den offiziellen Hermes-Event-Bus (`hermes-proactive-comms:finding` & `:resolve`) an `hermes-proactive` weiter (dort greifen automatisch `/proact declines`, Ruhezeiten, Snooze, Tageslimit und Telegram-/App-Zustellung).

## Unterstützte Backends (plattformunabhängig auf macOS & Linux)

* **E-Mail (`mail.backend: auto | himalaya | gog | imap` + optional Echtzeit `IMAP IDLE`):**
  * **Echtzeit-Modus (`/comms realtime on`, RFC 2177 `IMAP IDLE`):** Hält eine einzelne, schlafende TLS-Verbindung per **`EXAMINE INBOX`** (serverseitig garantiert read-only!) offen — **0 Polling, 0 LLM-Tokens**, reagiert innerhalb von ~2–5 Sekunden bei neuer Mail (klappt mit Gmail, GMX, iCloud, Fastmail, Posteo, Strato usw. über `PROACTIVE_IMAP_*` oder bestehende `himalaya`-Accounts).
  * `imap` *(empfohlen auf fremden/headless Servern — null Zusatz-Tools nötig)*: reine Python-Standardbibliothek `imaplib.IMAP4_SSL` + `BODY.PEEK`. Zugangsdaten ausschließlich über `<HERMES_HOME>/.env`:
    ```dotenv
    PROACTIVE_IMAP_HOST=imap.example.com
    PROACTIVE_IMAP_USER=you@example.com
    PROACTIVE_IMAP_PASSWORD=app-password
    ```
  * `himalaya` (`envelope list --output json --quiet`; Einzel-Account via `/comms mail account <name>` oder mehrere Konten parallel via `/comms mail accounts add <name>`, Funde werden dann mit `[account]` markiert)
  * `gog` (`gmail search --gmail-no-send --enable-commands=gmail.search`)
* **Kalender (`calendar.backend: auto | google_oauth | ics | gog`):**
  * `ics` *(funktioniert überall ohne OAuth-App)*: reiner stdlib RFC-5545-Parser für lokale `.ics`-Dateien oder eine read-only HTTPS-ICS-URL in `<HERMES_HOME>/.env` (Google Calendar Privatadresse, iCloud, Nextcloud, Outlook):
    ```dotenv
    PROACTIVE_CALENDAR_ICS_URL="https://calendar.google.com/calendar/ical/..."
    ```
  * `google_oauth`: erkennt automatisch `<HERMES_HOME>/google_token.json` (z. B. vom `google-workspace`-Skill), führt Token-Refresh ausschließlich im RAM durch und ruft streng nur HTTP `GET` auf Google Calendar API v3 auf (inkl. Multi-Kalender & `/comms calendar discover` für geteilte Familienkalender).
  * `gog` (`calendar events --enable-commands=calendar.events`)

## Was erkannt wird (`v0.3.0`, 0 LLM-Tokens, deterministisch, Default alle 30 Min.)

1. **Mail ↔ Kalender Abgleich:** Ungelesene Mail erwähnt Verschiebung/Absage (`verschoben`, `abgesagt`, `rescheduled`, `cancelled`) zu einem bevorstehenden Kalender-Termin.
2. **Smart-Kalender-Einladungs-Check:** Einladungs-Mails (*„Einladung: …“*, *„Aktualisierte Einladung: …“*) werden mit den geladenen Google-Kalender-Terminen abgeglichen — bereits zugesagte Termine (`accepted`) erzeugen **keine** doppelte Meldung; bereits eingetragene, aber noch offene Termine erhalten den Hinweis *„Steht bereits im Kalender — ggf. nur noch zusagen oder prüfen.“*
3. **Termin-Überschneidungen & knapper Puffer:** Zwei Termine am selben Tag überschneiden sich oder haben weniger als `min_buffer_minutes` (Default 15 Min.) Puffer.
4. **Wichtige Termine in den nächsten 24 h:** Reisen, Arzt, Deadlines oder Termine mit Ort → rechtzeitiger Vorbereitungs-Hinweis.
5. **VIP- & Ignore-Absender + harte Newsletter-Filterung:** Per `/comms vip add <adresse/domain>` kommen ausgewählte Absender immer durch (auch ohne Betreff-Keywords); `/comms ignore add <adresse/domain>` blendet Störer dauerhaft aus.
6. **Automatisches Aufräumen (Auto-Resolve):** Sobald eine gemeldete Mail gelesen wurde oder ein gemeldeter Kalendertermin vorbei ist, meldet `hermes-proactive-comms:resolve` dies an `hermes-proactive` (fail-safe: nur bei fehlerfreiem Scan) und schließt den offenen Inbox-Eintrag automatisch (`resolved`).

## Ein-Befehl-Installation (Komplett-Pack: Proaktivität + E-Mail + Kalender)

```bash
hermes plugins pack install https://raw.githubusercontent.com/Cesarus85/hermes-proactive-comms/main/hermes-pack-comms.yaml
```

### Schnellstart nach der Installation

```text
/comms doctor              # Prüft erkannte E-Mail-/Kalender-Backends & Event-Bridge
/comms mail account gmail  # Optional: himalaya-Account wählen (wenn nicht Default)
/comms scan                # Einmaliger Read-Only-Test-Scan im sicheren shadow-Modus
/comms inbox               # Gespeicherte Funde prüfen
/comms mode active         # Weiterleitung an hermes-proactive scharfschalten
```

## Steuerung & Rückbau

```text
/comms status                          # Status, Backends, Accounts, VIP/Ignore & IMAP IDLE
/comms realtime on|off                 # Echtzeit-Mail via IMAP IDLE (EXAMINE INBOX, read-only)
/comms vip add|remove|list|clear       # VIP-Absender (kommen immer durch)
/comms ignore add|remove|list|clear    # Absender dauerhaft ausblenden
/comms mail accounts add|remove|list   # Mehrere Mail-Konten parallel scannen
/comms calendar discover|add|remove    # Weitere Kalender (z. B. Familienkalender) einbinden
/comms interval 0.5                    # Fallback-Intervall anpassen (0.25h bis 168h)
/comms inbox [clear]
/comms off                             # Sofort stummschalten
```

```bash
# Vollständiger spurloser Rückbau
hermes comms teardown --purge
hermes plugins remove hermes-proactive-comms
```

## Tests ausführen

```bash
python3 -W error -m unittest discover -s tests -v
```
